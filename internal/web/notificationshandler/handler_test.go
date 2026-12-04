package notificationshandler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/errcode"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/notificationsettings"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/middleware"
)

type fakeService struct {
	statusResult *notificationsettings.Status
	statusErr    error
	statusUserID int64
	updateResult *notificationsettings.Status
	updateErr    error
	updateInput  notificationsettings.UpdateInput
}

func (s *fakeService) Status(_ context.Context, userID int64) (*notificationsettings.Status, error) {
	s.statusUserID = userID
	return s.statusResult, s.statusErr
}

func (s *fakeService) Update(_ context.Context, input notificationsettings.UpdateInput) (*notificationsettings.Status, error) {
	s.updateInput = input
	return s.updateResult, s.updateErr
}

// newTestRouter mounts the handler with middleware that injects the principal,
// so the routes are reachable without the real authenticator.
func newTestRouter(h Handler, userID int64) *gin.Engine {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	authMiddleware := func(c *gin.Context) {
		if userID > 0 {
			middleware.SetPrincipal(c, middleware.Principal{UserID: userID, ClientID: "sast-link-web"})
		}
		c.Next()
	}
	RegisterRoutes(router, h, Gates{
		RequireAuth:       authMiddleware,
		RequireReadScope:  func(c *gin.Context) { c.Next() },
		RequireWriteScope: func(c *gin.Context) { c.Next() },
		RequireAdmin:      func(c *gin.Context) { c.Next() },
	})
	return router
}

func decodeEnvelope(t *testing.T, body string) (int, string, map[string]any) {
	t.Helper()
	var envelope struct {
		Code    int            `json:"code"`
		Message string         `json:"message"`
		Data    map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(body), &envelope); err != nil {
		t.Fatalf("decode envelope %q: %v", body, err)
	}
	return envelope.Code, envelope.Message, envelope.Data
}

func TestRegisterRoutesPanicsWithoutEveryGate(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("RegisterRoutes without the admin gate did not panic")
		}
	}()
	RegisterRoutes(gin.New(), Handler{}, Gates{
		RequireAuth:       func(c *gin.Context) { c.Next() },
		RequireReadScope:  func(c *gin.Context) { c.Next() },
		RequireWriteScope: func(c *gin.Context) { c.Next() },
	})
}

func TestStatusReturnsThePreferenceWithAnEligibleListThatIsNeverNull(t *testing.T) {
	service := &fakeService{statusResult: &notificationsettings.Status{
		TicketCreated: true, Email: "admin@njupt.edu.cn", EligibleEmails: nil,
	}}
	router := newTestRouter(Handler{Service: service}, 7)

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/user/notification-settings", nil))

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", recorder.Code, recorder.Body)
	}
	if service.statusUserID != 7 {
		t.Fatalf("status asked for user %d, want the principal", service.statusUserID)
	}
	code, _, data := decodeEnvelope(t, recorder.Body.String())
	if code != 0 || data["ticket_created"] != true || data["email"] != "admin@njupt.edu.cn" {
		t.Fatalf("envelope = %d %v", code, data)
	}
	if eligible, ok := data["eligible_emails"].([]any); !ok || len(eligible) != 0 {
		t.Fatalf("eligible_emails = %v, want an empty array rather than null", data["eligible_emails"])
	}
}

func TestUpdatePassesThePrincipalAndTheChangeThrough(t *testing.T) {
	service := &fakeService{updateResult: &notificationsettings.Status{TicketCreated: true, Email: "admin@njupt.edu.cn"}}
	router := newTestRouter(Handler{Service: service}, 7)

	body := `{"ticket_created":true,"email":"admin@njupt.edu.cn"}`
	request := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/user/notification-settings", strings.NewReader(body))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d, body %s", recorder.Code, recorder.Body)
	}
	input := service.updateInput
	if input.UserID != 7 || !input.TicketCreated || input.Email != "admin@njupt.edu.cn" {
		t.Fatalf("input = %+v", input)
	}
	if input.ActorClientID != "sast-link-web" {
		t.Fatalf("actor client = %q, want the principal\u0027s azp", input.ActorClientID)
	}
}

// A body without ticket_created is a 400 rather than a silent "off": a client
// that forgets the field must not disable the notice by omission.
func TestUpdateRefusesABodyWithoutTheSwitch(t *testing.T) {
	service := &fakeService{}
	router := newTestRouter(Handler{Service: service}, 7)

	request := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/user/notification-settings", strings.NewReader(`{"email":"admin@njupt.edu.cn"}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body %s", recorder.Code, recorder.Body)
	}
	if service.updateInput.UserID != 0 {
		t.Fatalf("the service was called with %+v, want nothing reached it", service.updateInput)
	}
}

func TestUpdateSurfacesAnIneligibleMailboxAs400WithTheRule(t *testing.T) {
	service := &fakeService{updateErr: &notificationsettings.Error{
		Kind: notificationsettings.KindInvalidInput, Code: errcode.CodeBadRequest,
		Message: notificationsettings.ErrEmailNotEligible.Message,
	}}
	router := newTestRouter(Handler{Service: service}, 7)

	request := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/user/notification-settings", strings.NewReader(`{"ticket_created":true,"email":"x@y"}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body %s", recorder.Code, recorder.Body)
	}
	code, message, _ := decodeEnvelope(t, recorder.Body.String())
	if code != errcode.CodeBadRequest || message != notificationsettings.ErrEmailNotEligible.Message {
		t.Fatalf("envelope = %d %q", code, message)
	}
}

func TestUpdateKeepsAStorageFailureOpaque(t *testing.T) {
	service := &fakeService{updateErr: errors.New("db down")}
	router := newTestRouter(Handler{Service: service}, 7)

	request := httptest.NewRequestWithContext(context.Background(), http.MethodPut, "/user/notification-settings", strings.NewReader(`{"ticket_created":false}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, request)

	if recorder.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, body %s", recorder.Code, recorder.Body)
	}
	if strings.Contains(recorder.Body.String(), "db down") {
		t.Fatalf("body leaks the cause: %s", recorder.Body)
	}
}
