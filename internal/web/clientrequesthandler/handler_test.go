package clientrequesthandler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/errcode"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/adminclient"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/middleware"
)

type fakeRequestService struct {
	submitResult   *adminclient.Request
	submitInput    adminclient.SubmitRequestInput
	submitErr      error
	claimResult    *adminclient.ClaimResult
	claimInput     adminclient.ClaimRequestInput
	claimErr       error
	approveResult  *adminclient.ApproveResult
	approveInput   adminclient.ReviewRequestInput
	approveErr     error
	rejectResult   *adminclient.Request
	rejectEnqueued bool
	rejectInput    adminclient.ReviewRequestInput
	rejectErr      error
	resendResult   *adminclient.ReviewResult
	resendInput    adminclient.ReviewRequestInput
	resendErr      error
	listFilter     adminclient.RequestQueueFilter
	listResult     *adminclient.RequestPage
	getID          int64
	getOwnedID     int64
	getOwnedUser   int64
}

func (f *fakeRequestService) SubmitRequest(_ context.Context, input adminclient.SubmitRequestInput) (*adminclient.Request, error) {
	f.submitInput = input
	if f.submitErr != nil {
		return nil, f.submitErr
	}
	if f.submitResult != nil {
		return f.submitResult, nil
	}
	return &adminclient.Request{ID: 1, Status: model.OAuthClientRequestStatusPending}, nil
}

func (f *fakeRequestService) ListMyRequests(_ context.Context, requester int64) ([]adminclient.Request, error) {
	f.getOwnedUser = requester
	return []adminclient.Request{{ID: 1, RequesterID: requester, Status: model.OAuthClientRequestStatusApproved, Scopes: []string{"openid"}, ClientType: model.ClientTypeThirdParty}}, nil
}

func (f *fakeRequestService) GetMyRequest(_ context.Context, requestID, requester int64) (*adminclient.Request, error) {
	f.getOwnedID, f.getOwnedUser = requestID, requester
	return &adminclient.Request{ID: requestID, RequesterID: requester, Status: model.OAuthClientRequestStatusRejected, RejectReason: "nope"}, nil
}

func (f *fakeRequestService) ClaimSecret(_ context.Context, input adminclient.ClaimRequestInput) (*adminclient.ClaimResult, error) {
	f.claimInput = input
	if f.claimErr != nil {
		return nil, f.claimErr
	}
	if f.claimResult != nil {
		return f.claimResult, nil
	}
	return &adminclient.ClaimResult{ClientID: "approved", ClientSecret: "one-time"}, nil
}

func (f *fakeRequestService) ListRequests(_ context.Context, filter adminclient.RequestQueueFilter) (*adminclient.RequestPage, error) {
	f.listFilter = filter
	if f.listResult != nil {
		return f.listResult, nil
	}
	return &adminclient.RequestPage{Requests: []adminclient.Request{}, Total: 0, Page: 1, PageSize: 20}, nil
}

func (f *fakeRequestService) GetRequest(_ context.Context, requestID int64) (*adminclient.Request, error) {
	f.getID = requestID
	return &adminclient.Request{ID: requestID, Status: model.OAuthClientRequestStatusPending}, nil
}

func (f *fakeRequestService) ApproveRequest(_ context.Context, input adminclient.ReviewRequestInput) (*adminclient.ApproveResult, error) {
	f.approveInput = input
	if f.approveErr != nil {
		return nil, f.approveErr
	}
	if f.approveResult != nil {
		return f.approveResult, nil
	}
	return &adminclient.ApproveResult{Request: adminclient.Request{ID: input.RequestID, Status: model.OAuthClientRequestStatusApproved, ClientType: model.ClientTypeThirdParty, SecretPending: true}}, nil
}

func (f *fakeRequestService) RejectRequest(_ context.Context, input adminclient.ReviewRequestInput) (*adminclient.RejectResult, error) {
	f.rejectInput = input
	if f.rejectErr != nil {
		return nil, f.rejectErr
	}
	rejected := &adminclient.Request{ID: input.RequestID, Status: model.OAuthClientRequestStatusRejected, RejectReason: input.RejectReason}
	if f.rejectResult != nil {
		rejected = f.rejectResult
	}
	return &adminclient.RejectResult{Request: *rejected, NotifyEnqueued: f.rejectEnqueued}, nil
}

func (f *fakeRequestService) ResendRequestNotification(_ context.Context, input adminclient.ReviewRequestInput) (*adminclient.ReviewResult, error) {
	f.resendInput = input
	if f.resendErr != nil {
		return nil, f.resendErr
	}
	if f.resendResult != nil {
		return f.resendResult, nil
	}
	return &adminclient.ReviewResult{NotifyEnqueued: true}, nil
}

func newRouter(t *testing.T, service RequestService, role string) *gin.Engine {
	t.Helper()
	gin.SetMode(gin.TestMode)
	r := gin.New()
	injectPrincipal := func(c *gin.Context) {
		middleware.SetPrincipal(c, middleware.Principal{UserID: 42, Role: role, JTI: "jti-42", ClientID: "console"})
		c.Next()
	}
	allow := func(c *gin.Context) { c.Next() }
	h := Handler{Requests: service}
	RegisterUserRoutes(r, h, UserGates{RequireAuth: injectPrincipal, RequireReadScope: allow, RequireWriteScope: allow, RequireApplicant: allow})
	RegisterAdminRoutes(r, h, AdminGates{RequireAuth: injectPrincipal, RequireReadScope: allow, RequireWriteScope: allow, RequireAdmin: allow})
	return r
}

func do(t *testing.T, r *gin.Engine, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var reader *strings.Reader
	if body != "" {
		reader = strings.NewReader(body)
	} else {
		reader = strings.NewReader("")
	}
	request := httptest.NewRequestWithContext(context.Background(), method, path, reader)
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	recorder := httptest.NewRecorder()
	r.ServeHTTP(recorder, request)
	return recorder
}

type envelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data"`
}

func decode(t *testing.T, recorder *httptest.ResponseRecorder) envelope {
	t.Helper()
	var body envelope
	if err := json.Unmarshal(recorder.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %q: %v", recorder.Body.String(), err)
	}
	return body
}

// The applicant is the principal, and the request cannot name an owner, a
// client_id or a status: those are decided on approval.
func TestSubmitBindsTheApplicantAndRefusesConsoleOnlyFields(t *testing.T) {
	service := &fakeRequestService{}
	router := newRouter(t, service, "lecturer")
	recorder := do(t, router, http.MethodPost, "/user/oauth-client-requests",
		`{"client_name":"x","client_type":"third_party","redirect_uris":["https://a.test/cb"],"grant_types":["authorization_code"],"scopes":["openid"]}`)
	if recorder.Code != http.StatusCreated {
		t.Fatalf("status = %d, want 201: %s", recorder.Code, recorder.Body.String())
	}
	if service.submitInput.RequesterID != 42 || service.submitInput.ActorClientID != "console" {
		t.Fatalf("applicant = %d/%q, want 42/console", service.submitInput.RequesterID, service.submitInput.ActorClientID)
	}
	if !strings.Contains(recorder.Body.String(), `"status":"pending"`) {
		t.Fatalf("response = %s", recorder.Body.String())
	}
	for _, body := range []string{
		`{"client_name":"x","client_type":"third_party","redirect_uris":["https://a.test/cb"],"grant_types":["authorization_code"],"scopes":["openid"],"owner_user_id":7}`,
		`{"client_name":"x","client_type":"third_party","redirect_uris":["https://a.test/cb"],"grant_types":["authorization_code"],"scopes":["openid"],"status":"approved"}`,
	} {
		recorder = do(t, router, http.MethodPost, "/user/oauth-client-requests", body)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("body %s: status = %d, want 400", body, recorder.Code)
		}
	}
}

func TestClaimReturnsTheSecretOnceWithNoStore(t *testing.T) {
	service := &fakeRequestService{}
	router := newRouter(t, service, "lecturer")
	recorder := do(t, router, http.MethodPost, "/user/oauth-client-requests/5/claim", "")
	if recorder.Code != http.StatusOK || recorder.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status = %d cache-control = %q, want 200/no-store: %s", recorder.Code, recorder.Header().Get("Cache-Control"), recorder.Body.String())
	}
	if service.claimInput.RequestID != 5 || service.claimInput.RequesterID != 42 {
		t.Fatalf("claim input = %+v", service.claimInput)
	}
	if !strings.Contains(recorder.Body.String(), `"client_secret":"one-time"`) {
		t.Fatalf("response = %s", recorder.Body.String())
	}
	// A bad id names no request; the applicant surface answers 404 for it.
	recorder = do(t, router, http.MethodPost, "/user/oauth-client-requests/nope/claim", "")
	if recorder.Code != http.StatusNotFound {
		t.Fatalf("bad id: status = %d, want 404", recorder.Code)
	}
}

// The service's request-specific outcomes map to their own statuses: a verdict
// conflict is 422 with the ticket code, the throttle is 429 with Retry-After,
// and the console-only grant is 403.
func TestServiceOutcomesMapToStatuses(t *testing.T) {
	for _, test := range []struct {
		name       string
		err        error
		status     int
		code       int
		retryAfter string
	}{
		{"reviewed", adminclient.ErrRequestReviewed, http.StatusUnprocessableEntity, errcode.CodeRequestReviewed, ""},
		{"ineligible", adminclient.ErrRequesterIneligible, http.StatusUnprocessableEntity, errcode.CodeValidationFailed, ""},
		{"pending cap", adminclient.ErrPendingRequestsLimit, http.StatusUnprocessableEntity, errcode.CodeValidationFailed, ""},
		{"not found", adminclient.ErrRequestNotFound, http.StatusNotFound, errcode.CodeClientRequestNotFound, ""},
		{"throttled", &adminclient.Error{Kind: adminclient.KindRateLimited, Code: errcode.CodeRateLimited, Message: "请求过于频繁", RetryAfter: 90 * time.Second}, http.StatusTooManyRequests, errcode.CodeRateLimited, "90"},
		{"console-only grant", adminclient.ErrProtectedClient, http.StatusForbidden, errcode.CodeForbidden, ""},
		{"invalid input", adminclient.ErrInvalidInput, http.StatusBadRequest, errcode.CodeBadRequest, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			service := &fakeRequestService{submitErr: test.err}
			router := newRouter(t, service, "lecturer")
			recorder := do(t, router, http.MethodPost, "/user/oauth-client-requests",
				`{"client_name":"x","client_type":"third_party","redirect_uris":["https://a.test/cb"],"grant_types":["authorization_code"],"scopes":["openid"]}`)
			if recorder.Code != test.status || decode(t, recorder).Code != test.code {
				t.Fatalf("status/code = %d/%d, want %d/%d: %s", recorder.Code, decode(t, recorder).Code, test.status, test.code, recorder.Body.String())
			}
			if got := recorder.Header().Get("Retry-After"); got != test.retryAfter {
				t.Fatalf("Retry-After = %q, want %q", got, test.retryAfter)
			}
		})
	}
}

// An untyped error is a 500 that names no cause.
func TestUntypedErrorsAreOpaque(t *testing.T) {
	service := &fakeRequestService{submitErr: errors.New("pq: connection reset")}
	router := newRouter(t, service, "lecturer")
	recorder := do(t, router, http.MethodPost, "/user/oauth-client-requests",
		`{"client_name":"x","client_type":"third_party","redirect_uris":["https://a.test/cb"],"grant_types":["authorization_code"],"scopes":["openid"]}`)
	if recorder.Code != http.StatusInternalServerError || strings.Contains(recorder.Body.String(), "connection reset") {
		t.Fatalf("status = %d body = %s", recorder.Code, recorder.Body.String())
	}
}

func TestAdminQueueParsesStatusAndPaging(t *testing.T) {
	service := &fakeRequestService{}
	router := newRouter(t, service, "admin")
	recorder := do(t, router, http.MethodGet, "/admin/oauth-client-requests?status=pending&page=2&page_size=50", "")
	if recorder.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", recorder.Code, recorder.Body.String())
	}
	if service.listFilter.Status == nil || *service.listFilter.Status != model.OAuthClientRequestStatusPending ||
		service.listFilter.Page != 2 || service.listFilter.PageSize != 50 {
		t.Fatalf("filter = %+v", service.listFilter)
	}
	if !strings.Contains(recorder.Body.String(), `"total":0,"page":1,"page_size":20`) {
		t.Fatalf("page echo = %s", recorder.Body.String())
	}
	// A misspelt status is rejected rather than read as "no filter".
	recorder = do(t, router, http.MethodGet, "/admin/oauth-client-requests?status=pendng", "")
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("bad status: %d, want 400", recorder.Code)
	}
}

func TestReviewRoutesCarryTheReviewerAndTheReason(t *testing.T) {
	service := &fakeRequestService{}
	router := newRouter(t, service, "admin")
	recorder := do(t, router, http.MethodPost, "/admin/oauth-client-requests/5/approve", "")
	if recorder.Code != http.StatusCreated || service.approveInput.RequestID != 5 || service.approveInput.AdminUserID != 42 {
		t.Fatalf("approve: status = %d input = %+v", recorder.Code, service.approveInput)
	}
	if !strings.Contains(recorder.Body.String(), `"secret_pending":true`) || strings.Contains(recorder.Body.String(), "client_secret") {
		t.Fatalf("approve response must carry no secret: %s", recorder.Body.String())
	}
	recorder = do(t, router, http.MethodPost, "/admin/oauth-client-requests/5/reject", "{}")
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("reject without reason: status = %d, want 400", recorder.Code)
	}
	recorder = do(t, router, http.MethodPost, "/admin/oauth-client-requests/5/reject", `{"reject_reason":"改用 https"}`)
	if recorder.Code != http.StatusOK || service.rejectInput.RejectReason != "改用 https" {
		t.Fatalf("reject: status = %d input = %+v", recorder.Code, service.rejectInput)
	}
	recorder = do(t, router, http.MethodGet, "/admin/oauth-client-requests/9", "")
	if recorder.Code != http.StatusOK || service.getID != 9 {
		t.Fatalf("get: status = %d id = %d", recorder.Code, service.getID)
	}
}

func TestApplicantReadsAreScopedToThePrincipal(t *testing.T) {
	service := &fakeRequestService{}
	router := newRouter(t, service, "lecturer")
	recorder := do(t, router, http.MethodGet, "/user/oauth-client-requests", "")
	if recorder.Code != http.StatusOK || service.getOwnedUser != 42 {
		t.Fatalf("list: status = %d requester = %d", recorder.Code, service.getOwnedUser)
	}
	if strings.Contains(recorder.Body.String(), "client_ip") {
		t.Fatalf("list leaked client_ip: %s", recorder.Body.String())
	}
	recorder = do(t, router, http.MethodGet, "/user/oauth-client-requests/7", "")
	if recorder.Code != http.StatusOK || service.getOwnedID != 7 || service.getOwnedUser != 42 {
		t.Fatalf("get: status = %d id/user = %d/%d", recorder.Code, service.getOwnedID, service.getOwnedUser)
	}
}

// Both verdicts report whether the applicant's email made it into the queue,
// next to the request's own fields, which stay at the top level.
func TestVerdictsCarryNotifyEnqueued(t *testing.T) {
	service := &fakeRequestService{rejectEnqueued: true}
	service.approveResult = &adminclient.ApproveResult{
		Request:        adminclient.Request{ID: 5, Status: model.OAuthClientRequestStatusApproved},
		NotifyEnqueued: true,
	}
	router := newRouter(t, service, "admin")

	recorder := do(t, router, http.MethodPost, "/admin/oauth-client-requests/5/approve", "")
	if body := recorder.Body.String(); recorder.Code != http.StatusCreated || !strings.Contains(body, `"notify_enqueued":true`) || !strings.Contains(body, `"status":"approved"`) {
		t.Fatalf("approve: status = %d body = %s", recorder.Code, body)
	}
	recorder = do(t, router, http.MethodPost, "/admin/oauth-client-requests/5/reject", `{"reject_reason":"改用 https"}`)
	if body := recorder.Body.String(); recorder.Code != http.StatusOK || !strings.Contains(body, `"notify_enqueued":true`) || !strings.Contains(body, `"reject_reason":"改用 https"`) {
		t.Fatalf("reject: status = %d body = %s", recorder.Code, body)
	}
}

func TestResendNotificationCarriesTheReviewerAndTheOutcome(t *testing.T) {
	service := &fakeRequestService{}
	router := newRouter(t, service, "admin")

	recorder := do(t, router, http.MethodPost, "/admin/oauth-client-requests/7/resend-notification", "")
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"notify_enqueued":true`) {
		t.Fatalf("resend: status = %d body = %s", recorder.Code, recorder.Body.String())
	}
	if service.resendInput.RequestID != 7 || service.resendInput.AdminUserID != 42 || service.resendInput.ActorClientID != "console" {
		t.Fatalf("resend input = %+v, want the reviewer and the request", service.resendInput)
	}
	// A pending request has nothing to send: 422/42200.
	service.resendErr = &adminclient.Error{Kind: adminclient.KindStateConflict, Code: errcode.CodeValidationFailed, Message: adminclient.ErrRequestNotReviewed.Message}
	recorder = do(t, router, http.MethodPost, "/admin/oauth-client-requests/7/resend-notification", "")
	if recorder.Code != http.StatusUnprocessableEntity || decode(t, recorder).Code != errcode.CodeValidationFailed {
		t.Fatalf("resend of a pending request: status = %d body = %s", recorder.Code, recorder.Body.String())
	}
}

// The backlog filter is tri-state like the alumni queue's: absent, true, false,
// and a typo is a 400 rather than a silent "no filter".
func TestAdminQueueParsesTheNotifiedFilter(t *testing.T) {
	service := &fakeRequestService{}
	router := newRouter(t, service, "admin")

	recorder := do(t, router, http.MethodGet, "/admin/oauth-client-requests?notified=false", "")
	if recorder.Code != http.StatusOK || service.listFilter.Notified == nil || *service.listFilter.Notified {
		t.Fatalf("notified=false: status = %d filter = %+v", recorder.Code, service.listFilter)
	}
	recorder = do(t, router, http.MethodGet, "/admin/oauth-client-requests", "")
	if recorder.Code != http.StatusOK || service.listFilter.Notified != nil {
		t.Fatalf("absent: status = %d filter = %+v, want no filter", recorder.Code, service.listFilter)
	}
	recorder = do(t, router, http.MethodGet, "/admin/oauth-client-requests?notified=flase", "")
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("misspelt notified: status = %d, want 400", recorder.Code)
	}
}
