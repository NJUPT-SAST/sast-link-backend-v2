package adminhandler

import (
	"net/http"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/errcode"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/adminclient"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/middleware"
)

// newOwnerRouter mounts the owner surface with a principal of the given role and
// a passthrough owner gate, so the handlers are what is under test; the role gate
// itself is exercised in cmd/api's route tests.
func newOwnerRouter(t *testing.T, service ClientService, role string) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	injectPrincipal := func(c *gin.Context) {
		middleware.SetPrincipal(c, middleware.Principal{UserID: 42, Role: role, JTI: "jti-42", ClientID: "console"})
		c.Next()
	}
	allow := func(c *gin.Context) { c.Next() }
	RegisterOwnerRoutes(r, Handler{Clients: service}, OwnerGates{
		RequireAuth: injectPrincipal, RequireReadScope: allow, RequireWriteScope: allow, RequireOwner: allow,
	})
	return r
}

func TestRegisterOwnerRoutesRejectsIncompleteGates(t *testing.T) {
	gin.SetMode(gin.TestMode)
	defer func() {
		if recover() == nil {
			t.Fatal("RegisterOwnerRoutes mounted with a nil gate; want a panic at boot")
		}
	}()
	allow := func(c *gin.Context) { c.Next() }
	RegisterOwnerRoutes(gin.New(), Handler{}, OwnerGates{RequireAuth: allow, RequireReadScope: allow, RequireWriteScope: allow})
}

func TestOwnedClientWritesCarryThePrincipalAsExpectedOwner(t *testing.T) {
	for _, route := range []struct {
		method, path, body string
		assert             func(t *testing.T, f *fakeClients)
	}{
		{http.MethodPut, "/user/oauth-clients/5", `{"client_name":"renamed"}`, func(t *testing.T, f *fakeClients) {
			if f.updateInput.ExpectedOwner == nil || *f.updateInput.ExpectedOwner != 42 {
				t.Fatalf("ExpectedOwner = %v, want 42", f.updateInput.ExpectedOwner)
			}
			if f.updateInput.AdminUserID != 42 || f.updateInput.ActorClientID != "console" {
				t.Fatalf("audit identity = %d/%q, want 42/console", f.updateInput.AdminUserID, f.updateInput.ActorClientID)
			}
		}},
		{http.MethodPost, "/user/oauth-clients/5/rotate-secret", "", func(t *testing.T, f *fakeClients) {
			if f.rotateSecretInput.ExpectedOwner == nil || *f.rotateSecretInput.ExpectedOwner != 42 {
				t.Fatalf("ExpectedOwner = %v, want 42", f.rotateSecretInput.ExpectedOwner)
			}
		}},
		{http.MethodDelete, "/user/oauth-clients/5", "", func(t *testing.T, f *fakeClients) {
			if f.deleteInput.ExpectedOwner == nil || *f.deleteInput.ExpectedOwner != 42 {
				t.Fatalf("ExpectedOwner = %v, want 42", f.deleteInput.ExpectedOwner)
			}
		}},
	} {
		service := &fakeClients{
			updateResult:       &adminclient.UpdateClientResult{},
			rotateSecretResult: &adminclient.RotateClientSecretResult{ClientSecret: "new-secret"},
			deleteResult:       &adminclient.DeleteClientResult{},
		}
		router := newOwnerRouter(t, service, "lecturer")
		recorder := doRequest(t, router, route.method, route.path, jsonContentType, route.body)
		if recorder.Code != http.StatusOK {
			t.Fatalf("%s %s: status = %d, want 200: %s", route.method, route.path, recorder.Code, recorder.Body.String())
		}
		route.assert(t, service)
	}
}

// scopes and owner_user_id have no field on the owner's request type, so the
// strict decoder refuses them before the service runs: a scope grant and an
// ownership change are console decisions the owner surface cannot express.
func TestOwnedClientUpdateRefusesConsoleOnlyFields(t *testing.T) {
	for _, body := range []string{
		`{"client_name":"x","scopes":["openid"]}`,
		`{"client_name":"x","owner_user_id":7}`,
	} {
		service := &fakeClients{}
		router := newOwnerRouter(t, service, "lecturer")
		recorder := doRequest(t, router, http.MethodPut, "/user/oauth-clients/5", jsonContentType, body)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("body %s: status = %d, want 400: %s", body, recorder.Code, recorder.Body.String())
		}
		if code := decodeEnvelope(t, recorder).Code; code != errcode.CodeBadRequest {
			t.Fatalf("body %s: code = %d, want %d", body, code, errcode.CodeBadRequest)
		}
		if service.updateCalls != 0 {
			t.Fatalf("body %s: the service was reached despite the strict decoder", body)
		}
	}
}

func TestOwnedClientReadsAreScopedToThePrincipal(t *testing.T) {
	service := &fakeClients{listResult: []adminclient.Client{sampleClient()}}
	router := newOwnerRouter(t, service, "lecturer")

	recorder := doRequest(t, router, http.MethodGet, "/user/oauth-clients", "", "")
	if recorder.Code != http.StatusOK || service.ownedListOwner != 42 {
		t.Fatalf("list: status = %d owner = %d, want 200/42", recorder.Code, service.ownedListOwner)
	}
	if !strings.Contains(recorder.Body.String(), `"owner_user_id"`) {
		t.Fatalf("list response omits owner_user_id: %s", recorder.Body.String())
	}

	recorder = doRequest(t, router, http.MethodGet, "/user/oauth-clients/9", "", "")
	if recorder.Code != http.StatusOK || service.ownedGetID != 9 || service.ownedGetOwner != 42 {
		t.Fatalf("get: status = %d id/owner = %d/%d, want 200/9/42", recorder.Code, service.ownedGetID, service.ownedGetOwner)
	}
}

// A segment that names no client answers 404 before any lookup; the service
// answers 404 for a registration someone else owns, so the two are one shape.
func TestOwnedClientRoutesAnswerNotFoundForBadIDsAndForeignRows(t *testing.T) {
	service := &fakeClients{updateErr: adminclient.ErrNotFound}
	router := newOwnerRouter(t, service, "lecturer")

	recorder := doRequest(t, router, http.MethodPut, "/user/oauth-clients/not-an-id", jsonContentType, `{"client_name":"x"}`)
	if recorder.Code != http.StatusNotFound || service.updateCalls != 0 {
		t.Fatalf("bad id: status = %d calls = %d, want 404/0: %s", recorder.Code, service.updateCalls, recorder.Body.String())
	}

	recorder = doRequest(t, router, http.MethodGet, "/user/oauth-clients/9", "", "")
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("foreign row: status = %d, want 404: %s", recorder.Code, recorder.Body.String())
	}
}

// The console's create and update requests accept owner_user_id, and the list
// carries it back out.
func TestConsoleClientRequestsCarryOwnerUserID(t *testing.T) {
	service := &fakeClients{createResult: &adminclient.CreateClientResult{Client: sampleClient()}}
	router := newRouter(t, service)
	recorder := doRequest(t, router, http.MethodPost, "/admin/oauth-clients", jsonContentType,
		`{"client_name":"x","client_type":"third_party","redirect_uris":["https://a.test/cb"],"grant_types":["authorization_code"],"scopes":["openid"],"owner_user_id":7}`)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", recorder.Code, recorder.Body.String())
	}
	if service.createInput.OwnerUserID == nil || *service.createInput.OwnerUserID != 7 {
		t.Fatalf("OwnerUserID = %v, want 7", service.createInput.OwnerUserID)
	}

	service = &fakeClients{updateResult: &adminclient.UpdateClientResult{}}
	router = newRouter(t, service)
	recorder = doRequest(t, router, http.MethodPut, "/admin/oauth-clients/5", jsonContentType, `{"owner_user_id":7}`)
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", recorder.Code, recorder.Body.String())
	}
	if service.updateInput.OwnerUserID == nil || *service.updateInput.OwnerUserID != 7 || service.updateInput.ExpectedOwner != nil {
		t.Fatalf("OwnerUserID/ExpectedOwner = %v/%v, want 7/nil", service.updateInput.OwnerUserID, service.updateInput.ExpectedOwner)
	}
}

const jsonContentType = "application/json"
