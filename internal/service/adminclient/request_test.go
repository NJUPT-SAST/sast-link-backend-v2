package adminclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/auth"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/errcode"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/ticketnotify"
)

// fakeRequests is an in-memory request store with the transaction semantics the
// repository enforces: one verdict per request, one claim per approved
// confidential client, and the applicant's eligibility re-read at approval.
type fakeRequests struct {
	rows       map[int64]*model.OAuthClientRequest
	nextID     int64
	clients    map[int64]*model.OAuthClient
	nextClient int64
	users      map[int64]model.User
	err        error
	approved   *model.OAuthClient
}

func newFakeRequests() *fakeRequests {
	return &fakeRequests{rows: map[int64]*model.OAuthClientRequest{}, clients: map[int64]*model.OAuthClient{}, users: map[int64]model.User{}, nextID: 1, nextClient: 100}
}

func (f *fakeRequests) seed(request *model.OAuthClientRequest) *model.OAuthClientRequest {
	request.ID = f.nextID
	f.nextID++
	if request.Status == "" {
		request.Status = model.OAuthClientRequestStatusPending
	}
	if request.CreatedAt.IsZero() {
		request.CreatedAt = testNow
	}
	request.UpdatedAt = request.CreatedAt
	stored := *request
	f.rows[request.ID] = &stored
	return &stored
}

func (f *fakeRequests) Create(_ context.Context, request *model.OAuthClientRequest) error {
	f.seed(request)
	return nil
}

func (f *fakeRequests) Get(_ context.Context, id int64) (*model.OAuthClientRequest, error) {
	row, ok := f.rows[id]
	if !ok || id <= 0 {
		return nil, repository.ErrNotFound
	}
	copy := *row
	return &copy, nil
}

func (f *fakeRequests) GetOwnedByRequester(_ context.Context, id, requester int64) (*model.OAuthClientRequest, error) {
	row, ok := f.rows[id]
	if !ok || id <= 0 || row.RequesterID != requester {
		return nil, repository.ErrNotFound
	}
	copy := *row
	return &copy, nil
}

func (f *fakeRequests) ListByRequester(_ context.Context, requester int64) ([]model.OAuthClientRequest, error) {
	var mine []model.OAuthClientRequest
	for id := f.nextID - 1; id >= 1; id-- {
		if row, ok := f.rows[id]; ok && row.RequesterID == requester {
			mine = append(mine, *row)
		}
	}
	return mine, nil
}

func (f *fakeRequests) List(_ context.Context, filter repository.OAuthClientRequestFilter) ([]model.OAuthClientRequest, int64, error) {
	var page []model.OAuthClientRequest
	for id := f.nextID - 1; id >= 1; id-- {
		row, ok := f.rows[id]
		if !ok {
			continue
		}
		if filter.Status != nil && row.Status != *filter.Status {
			continue
		}
		page = append(page, *row)
	}
	return page, int64(len(page)), nil
}

func (f *fakeRequests) CountPendingByRequester(_ context.Context, requester int64) (int64, error) {
	if f.err != nil {
		return 0, f.err
	}
	var count int64
	for _, row := range f.rows {
		if row.RequesterID == requester && row.Status == model.OAuthClientRequestStatusPending {
			count++
		}
	}
	return count, nil
}

func (f *fakeRequests) ApproveRequest(_ context.Context, params repository.ApproveRequestParams) (*model.OAuthClientRequest, error) {
	row, ok := f.rows[params.RequestID]
	if !ok {
		return nil, repository.ErrNotFound
	}
	if row.Status != model.OAuthClientRequestStatusPending {
		return nil, repository.ErrStateConflict
	}
	user, ok := f.users[row.RequesterID]
	if !ok || user.State == model.UserStateDeleted || !roleAllowedForTest(params.OwnerRoles, user.Role) {
		return nil, repository.ErrRequesterIneligible
	}
	params.Client.ID = f.nextClient
	f.nextClient++
	stored := *params.Client
	f.clients[params.Client.ID] = &stored
	f.approved = &stored
	row.Status = model.OAuthClientRequestStatusApproved
	row.CreatedClientPK = &params.Client.ID
	reviewer := params.ReviewerID
	row.ReviewedBy = &reviewer
	reviewedAt := params.Now
	row.ReviewedAt = &reviewedAt
	copy := *row
	return &copy, nil
}

func (f *fakeRequests) RejectRequest(_ context.Context, id, reviewer int64, reason string, now time.Time) (*model.OAuthClientRequest, error) {
	row, ok := f.rows[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	if row.Status != model.OAuthClientRequestStatusPending {
		return nil, repository.ErrStateConflict
	}
	row.Status = model.OAuthClientRequestStatusRejected
	row.RejectReason = reason
	row.ReviewedBy = &reviewer
	row.ReviewedAt = &now
	copy := *row
	return &copy, nil
}

func (f *fakeRequests) ClaimSecret(_ context.Context, id, requester int64, now time.Time, hash string) (*model.OAuthClient, error) {
	row, ok := f.rows[id]
	if !ok || row.RequesterID != requester {
		return nil, repository.ErrNotFound
	}
	if row.Status != model.OAuthClientRequestStatusApproved || row.ClaimedAt != nil || row.CreatedClientPK == nil {
		return nil, repository.ErrStateConflict
	}
	client, ok := f.clients[*row.CreatedClientPK]
	if !ok {
		return nil, repository.ErrNotFound
	}
	if client.ClientSecretHash != nil {
		return nil, repository.ErrSecretAlreadyClaimed
	}
	client.ClientSecretHash = &hash
	active := true
	client.IsActive = &active
	row.ClaimedAt = &now
	copy := *client
	return &copy, nil
}

func roleAllowedForTest(allowed []model.UserRole, role model.UserRole) bool {
	for _, candidate := range allowed {
		if candidate == role {
			return true
		}
	}
	return false
}

type fakeLimiter struct {
	allowed    bool
	retryAfter time.Duration
	err        error
	calls      int
}

func (f *fakeLimiter) Allow(context.Context, string, string) (LimitResult, error) {
	f.calls++
	return LimitResult{Allowed: f.allowed, RetryAfter: f.retryAfter}, f.err
}

func newRequestHarness(t *testing.T) (*RequestService, *fakeRequests, *fakeClients, *fakeAudit, *fakeLimiter) {
	t.Helper()
	requests := newFakeRequests()
	clients := &fakeClients{}
	auditLog := &fakeAudit{}
	limiter := &fakeLimiter{allowed: true}
	service := &RequestService{
		Requests:          requests,
		Clients:           clients,
		Audit:             auditLog,
		Secrets:           auth.ClientSecretHasher{},
		NewClientID:       func() (string, error) { return "approved-client-id", nil },
		Limiter:           limiter,
		Clock:             testClock{value: testNow},
		ProtectedClientID: testProtectedClientID,
	}
	return service, requests, clients, auditLog, limiter
}

func validSubmission() SubmitRequestInput {
	return SubmitRequestInput{
		ClientName:   "活动报名页",
		Description:  "部门活动报名与签到",
		ClientType:   string(model.ClientTypeThirdParty),
		RedirectURIs: []string{"https://events.example.test/cb"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
		Scopes:       []string{"openid", "profile", "user:read"},
		RequesterID:  lecturerUserID,
	}
}

func TestSubmitRequestStoresTheValidatedSnapshot(t *testing.T) {
	service, requests, _, auditLog, limiter := newRequestHarness(t)
	created, err := service.SubmitRequest(context.Background(), validSubmission())
	if err != nil {
		t.Fatalf("SubmitRequest() error = %v", err)
	}
	stored := requests.rows[created.ID]
	if stored.Status != model.OAuthClientRequestStatusPending || stored.RequesterID != lecturerUserID {
		t.Fatalf("stored = %+v", stored)
	}
	// Canonical order from the shared grant validator, normalized scopes.
	if stored.GrantTypes[0] != grantAuthorizationCode || stored.Scopes[0] != "openid" {
		t.Fatalf("grant_types = %v, scopes = %v; want canonical order", stored.GrantTypes, stored.Scopes)
	}
	if limiter.calls != 1 || len(auditLog.entries) != 1 || auditLog.entries[0].Action != actionSubmitRequest {
		t.Fatalf("limiter calls = %d, audit = %v", limiter.calls, auditLog.entries)
	}
}

// The admin scopes are the operator's to grant, never an applicant's to ask for;
// the user scopes may be asked for.
func TestSubmitRequestRefusesAdminScopes(t *testing.T) {
	service, requests, _, _, _ := newRequestHarness(t)
	for _, scopes := range [][]string{{"openid", "admin:read"}, {"openid", "admin:write"}} {
		input := validSubmission()
		input.Scopes = scopes
		if _, err := service.SubmitRequest(context.Background(), input); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("scopes %v: error = %v, want ErrInvalidInput", scopes, err)
		}
	}
	if len(requests.rows) != 0 {
		t.Fatal("a refused submission was stored")
	}
}

// Registry validators apply unchanged: the same inputs the console refuses are
// refused here.
func TestSubmitRequestSharesTheRegistryValidators(t *testing.T) {
	service, _, _, _, _ := newRequestHarness(t)
	for name, mutate := range map[string]func(in *SubmitRequestInput){
		"empty name":        func(in *SubmitRequestInput) { in.ClientName = "  " },
		"http non-loopback": func(in *SubmitRequestInput) { in.RedirectURIs = []string{"http://evil.test/cb"} },
		"no code grant":     func(in *SubmitRequestInput) { in.GrantTypes = []string{"refresh_token"} },
		"no openid":         func(in *SubmitRequestInput) { in.Scopes = []string{"profile"} },
		"bad type":          func(in *SubmitRequestInput) { in.ClientType = "internal" },
		"long description":  func(in *SubmitRequestInput) { in.Description = string(make([]byte, maxDescriptionLength+1)) },
	} {
		input := validSubmission()
		mutate(&input)
		if _, err := service.SubmitRequest(context.Background(), input); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("%s: error = %v, want ErrInvalidInput", name, err)
		}
	}
}

func TestSubmitRequestIsThrottledPerApplicantAndCappedOnPending(t *testing.T) {
	service, _, _, _, limiter := newRequestHarness(t)
	limiter.allowed = false
	limiter.retryAfter = 2 * time.Minute
	_, err := service.SubmitRequest(context.Background(), validSubmission())
	var typed *Error
	if !errors.As(err, &typed) || typed.Kind != KindRateLimited || typed.Code != errcode.CodeRateLimited || typed.RetryAfter != 2*time.Minute {
		t.Fatalf("error = %+v, want a 429 carrying Retry-After", err)
	}
	// Fail-open: an unreachable limiter lets the submission through.
	limiter.allowed = true
	limiter.err = errors.New("redis down")
	if _, err := service.SubmitRequest(context.Background(), validSubmission()); err != nil {
		t.Fatalf("limiter outage: error = %v, want the submission allowed", err)
	}
	// The pending cap compounds with the limiter.
	for i := 0; i < int(service.maxPending())-1; i++ {
		if _, err := service.SubmitRequest(context.Background(), validSubmission()); err != nil {
			t.Fatalf("fill pending %d: error = %v", i, err)
		}
	}
	if _, err := service.SubmitRequest(context.Background(), validSubmission()); !errors.Is(err, ErrPendingRequestsLimit) {
		t.Fatalf("over cap: error = %v, want ErrPendingRequestsLimit", err)
	}
}

// Approval creates the client with the applicant as owner, inactive and without
// a hash for a confidential client, and records two audit rows: the verdict and
// the registry's create.
func TestApproveRequestRegistersTheClientForTheApplicant(t *testing.T) {
	service, requests, clients, auditLog, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())
	clients.listed = []model.OAuthClient{}

	result, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID})
	if err != nil {
		t.Fatalf("ApproveRequest() error = %v", err)
	}
	approved := requests.approved
	if approved.ClientID != "approved-client-id" || approved.OwnerUserID == nil || *approved.OwnerUserID != lecturerUserID {
		t.Fatalf("approved client = %+v", approved)
	}
	if approved.IsActive == nil || *approved.IsActive || approved.ClientSecretHash != nil {
		t.Fatalf("a confidential approval must be inactive and secret-less until claimed: %+v", approved)
	}
	if result.Request.ClientID == nil || *result.Request.ClientID != "approved-client-id" || !result.Request.SecretPending {
		t.Fatalf("result = %+v, want the client_id and a pending secret", result.Request)
	}
	if len(auditLog.entries) != 3 ||
		auditLog.entries[1].Action != actionApproveReview || auditLog.entries[2].Action != actionCreateClient {
		t.Fatalf("audit = %v, want submit, verdict, create", auditLog.entries)
	}
	var detail map[string]any
	_ = json.Unmarshal(auditLog.entries[2].Detail, &detail)
	if detail["via"] != "request" || detail["owner_user_id"] != float64(lecturerUserID) || detail["user_scope"] != true {
		t.Fatalf("create detail = %v", detail)
	}
}

// A public client needs no secret, so approval activates it outright and the
// request never reports a pending secret.
func TestApproveRequestActivatesAFirstPartyClient(t *testing.T) {
	service, requests, clients, _, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	input := validSubmission()
	input.ClientType = string(model.ClientTypeFirstParty)
	input.Scopes = []string{"openid"}
	submitted, _ := service.SubmitRequest(context.Background(), input)
	clients.listed = []model.OAuthClient{}
	result, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID})
	if err != nil {
		t.Fatalf("ApproveRequest() error = %v", err)
	}
	if requests.approved.IsActive == nil || !*requests.approved.IsActive || result.Request.SecretPending {
		t.Fatalf("first_party approval = %+v / %+v", requests.approved, result.Request)
	}
}

// The snapshot is re-validated at decision time, so a request whose scopes
// became invalid is refused and left pending for the reviewer to reject.
func TestApproveRequestRevalidatesTheSnapshot(t *testing.T) {
	service, requests, clients, _, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())
	requests.rows[submitted.ID].Scopes = model.StringArray{"openid", "admin:read"}
	clients.listed = []model.OAuthClient{}
	if _, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("error = %v, want ErrInvalidInput", err)
	}
	if requests.rows[submitted.ID].Status != model.OAuthClientRequestStatusPending {
		t.Fatal("the refused approval changed the verdict")
	}
}

// A user scope is a capability grant: only the console may approve a request
// carrying one, exactly as only the console may register a client with one.
func TestApproveRequestWithUserScopeNeedsTheConsole(t *testing.T) {
	service, requests, clients, _, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())
	clients.listed = []model.OAuthClient{}
	_, err := service.ApproveRequest(context.Background(), ReviewRequestInput{
		RequestID: submitted.ID, AdminUserID: adminUserID, ActorClientID: "ops-delegate",
	})
	if !errors.Is(err, ErrProtectedClient) {
		t.Fatalf("error = %v, want ErrProtectedClient", err)
	}
}

// A double-clicked approve answers reviewed, and an applicant who lost the owner
// role since submitting answers ineligible with the verdict unwritten.
func TestApproveRequestGuardsVerdictAndApplicant(t *testing.T) {
	service, requests, clients, _, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())
	clients.listed = []model.OAuthClient{}
	if _, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID}); err != nil {
		t.Fatalf("first approval: error = %v", err)
	}
	if _, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID}); !errors.Is(err, ErrRequestReviewed) {
		t.Fatalf("second approval: error = %v, want ErrRequestReviewed", err)
	}
	second, _ := service.SubmitRequest(context.Background(), validSubmission())
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleMember}
	if _, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: second.ID, AdminUserID: adminUserID}); !errors.Is(err, ErrRequesterIneligible) {
		t.Fatalf("ineligible applicant: error = %v, want ErrRequesterIneligible", err)
	}
	if requests.rows[second.ID].Status != model.OAuthClientRequestStatusPending {
		t.Fatal("the ineligible approval wrote a verdict")
	}
	if _, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: 999, AdminUserID: adminUserID}); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("unknown request: error = %v, want ErrNotFound", err)
	}
}

func TestRejectRequestRequiresAReasonAndIsOneShot(t *testing.T) {
	service, _, _, auditLog, _ := newRequestHarness(t)
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())
	if _, err := service.RejectRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("missing reason: error = %v, want ErrInvalidInput", err)
	}
	rejected, err := service.RejectRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID, RejectReason: " 回调地址不是 https "})
	if err != nil {
		t.Fatalf("RejectRequest() error = %v", err)
	}
	if rejected.Request.Status != model.OAuthClientRequestStatusRejected || rejected.Request.RejectReason != "回调地址不是 https" {
		t.Fatalf("rejected = %+v, want the trimmed reason", rejected.Request)
	}
	if _, err := service.RejectRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID, RejectReason: "again"}); !errors.Is(err, ErrRequestReviewed) {
		t.Fatalf("second rejection: error = %v, want ErrRequestReviewed", err)
	}
	last := auditLog.entries[len(auditLog.entries)-1]
	if last.Action != actionRejectReview {
		t.Fatalf("audit action = %q, want %q", last.Action, actionRejectReview)
	}
	// A control character in a reason is a 400 from the shared field rule, not a
	// PostgreSQL error on the way in.
	third, _ := service.SubmitRequest(context.Background(), validSubmission())
	if _, err := service.RejectRequest(context.Background(), ReviewRequestInput{RequestID: third.ID, AdminUserID: adminUserID, RejectReason: "a\x00b"}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("control-char reason: error = %v, want ErrInvalidInput", err)
	}
}

// The claim is the applicant's one-time secret: it activates the client,
// writes the hash, stamps the request, and never exposes the plaintext to the
// audit. A second claim, a foreign requester and a public client all answer
// reviewed.
func TestClaimSecretIsOneTimeAndActivatesTheClient(t *testing.T) {
	service, requests, clients, auditLog, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())
	clients.listed = []model.OAuthClient{}
	if _, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID}); err != nil {
		t.Fatalf("ApproveRequest() error = %v", err)
	}

	if _, err := service.ClaimSecret(context.Background(), ClaimRequestInput{RequestID: submitted.ID, RequesterID: adminUserID}); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("foreign claim: error = %v, want ErrNotFound", err)
	}
	claimed, err := service.ClaimSecret(context.Background(), ClaimRequestInput{RequestID: submitted.ID, RequesterID: lecturerUserID})
	if err != nil {
		t.Fatalf("ClaimSecret() error = %v", err)
	}
	client := requests.clients[*requests.rows[submitted.ID].CreatedClientPK]
	if client.ClientSecretHash == nil || client.IsActive == nil || !*client.IsActive || requests.rows[submitted.ID].ClaimedAt == nil {
		t.Fatalf("client after claim = %+v, request = %+v", client, requests.rows[submitted.ID])
	}
	if client.ClientSecretHash != nil && *client.ClientSecretHash == claimed.ClientSecret {
		t.Fatal("the stored hash equals the plaintext")
	}
	for _, entry := range auditLog.entries {
		if entry.Detail != nil && containsString(entry.Detail, claimed.ClientSecret) {
			t.Fatal("the plaintext secret reached the audit trail")
		}
	}
	if _, err := service.ClaimSecret(context.Background(), ClaimRequestInput{RequestID: submitted.ID, RequesterID: lecturerUserID}); !errors.Is(err, ErrRequestReviewed) {
		t.Fatalf("second claim: error = %v, want ErrRequestReviewed", err)
	}

	// A public client has nothing to claim.
	input := validSubmission()
	input.ClientType = string(model.ClientTypeFirstParty)
	input.Scopes = []string{"openid"}
	public, _ := service.SubmitRequest(context.Background(), input)
	if _, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: public.ID, AdminUserID: adminUserID}); err != nil {
		t.Fatalf("public approval: error = %v", err)
	}
	if _, err := service.ClaimSecret(context.Background(), ClaimRequestInput{RequestID: public.ID, RequesterID: lecturerUserID}); !errors.Is(err, ErrRequestReviewed) {
		t.Fatalf("public claim: error = %v, want ErrRequestReviewed", err)
	}
}

func containsString(detail model.JSONB, needle string) bool {
	return len(detail) > 0 && len(needle) > 0 && bytes.Contains(detail, []byte(needle))
}

func TestListAndGetRequestsResolveClientIDs(t *testing.T) {
	service, requests, clients, _, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())
	clients.listed = []model.OAuthClient{}
	if _, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID}); err != nil {
		t.Fatalf("ApproveRequest() error = %v", err)
	}
	clients.listed = []model.OAuthClient{*requests.approved}
	mine, listErr := service.ListMyRequests(context.Background(), lecturerUserID)
	if listErr != nil || len(mine) != 1 || mine[0].ClientID == nil || *mine[0].ClientID != "approved-client-id" {
		t.Fatalf("ListMyRequests() = %+v, %v", mine, listErr)
	}
	if _, err := service.GetMyRequest(context.Background(), submitted.ID, adminUserID); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("GetMyRequest(foreign) error = %v, want ErrNotFound", err)
	}
	pending := model.OAuthClientRequestStatusPending
	page, err := service.ListRequests(context.Background(), RequestQueueFilter{Status: &pending})
	if err != nil || page.Total != 0 {
		t.Fatalf("ListRequests(pending) = %+v, %v", page, err)
	}
	page, pageErr := service.ListRequests(context.Background(), RequestQueueFilter{})
	if pageErr != nil || page.Total != 1 || page.Page != 1 || page.PageSize != 20 {
		t.Fatalf("ListRequests() = %+v, %v", page, listErr)
	}
	// A deleted client leaves client_id nil rather than failing the listing.
	delete(requests.clients, *requests.rows[submitted.ID].CreatedClientPK)
	clients.listed = nil
	mine, _ = service.ListMyRequests(context.Background(), lecturerUserID)
	if len(mine) != 1 || mine[0].ClientID != nil {
		t.Fatalf("after client deletion = %+v, want client_id nil", mine)
	}
}

// A user-scoped token acting for the applicant cannot take the one-time secret:
// the claim is a console-session mutation like every other owner write.
func TestClaimSecretRequiresConsoleSession(t *testing.T) {
	service, requests, clients, auditLog, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())
	clients.listed = []model.OAuthClient{}
	if _, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID}); err != nil {
		t.Fatalf("ApproveRequest() error = %v", err)
	}
	if _, err := service.ClaimSecret(context.Background(), ClaimRequestInput{
		RequestID: submitted.ID, RequesterID: lecturerUserID, ActorClientID: "user-scoped-app",
	}); !errors.Is(err, ErrProtectedClient) {
		t.Fatalf("delegated claim: error = %v, want ErrProtectedClient", err)
	}
	if requests.rows[submitted.ID].ClaimedAt != nil {
		t.Fatal("the refused claim stamped the request")
	}
	// The refusal is audited like every other, naming the rule.
	if last := auditLog.entries[len(auditLog.entries)-1]; last.Success == nil || *last.Success || last.ErrCode == nil || *last.ErrCode != ErrProtectedClient.Code {
		t.Fatalf("refused claim audit = %+v, want a failed row with the protected code", last)
	}
}

// Once the approved client is deleted there is nothing left to claim: the list
// stops advertising a pending secret and the claim names the deletion.
func TestClaimAfterClientDeletionIsReviewed(t *testing.T) {
	service, requests, clients, _, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())
	clients.listed = []model.OAuthClient{}
	if _, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID}); err != nil {
		t.Fatalf("ApproveRequest() error = %v", err)
	}
	// Deleting the client clears the ticket's reference (FK ON DELETE SET NULL).
	delete(requests.clients, *requests.rows[submitted.ID].CreatedClientPK)
	clients.listed = nil
	requests.rows[submitted.ID].CreatedClientPK = nil
	mine, _ := service.ListMyRequests(context.Background(), lecturerUserID)
	if mine[0].SecretPending {
		t.Fatalf("secret_pending stayed true after the client was deleted: %+v", mine[0])
	}
	if _, err := service.ClaimSecret(context.Background(), ClaimRequestInput{RequestID: submitted.ID, RequesterID: lecturerUserID}); !errors.Is(err, ErrRequestReviewed) {
		t.Fatalf("claim after deletion: error = %v, want ErrRequestReviewed", err)
	}
}

// Submitting with a control character in the description is refused up front.
func TestSubmitRequestRefusesControlCharactersInDescription(t *testing.T) {
	service, _, _, _, _ := newRequestHarness(t)
	input := validSubmission()
	input.Description = "line\u0085break"
	if _, err := service.SubmitRequest(context.Background(), input); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("error = %v, want ErrInvalidInput", err)
	}
	input.Description = "two\nlines\tand a tab"
	if _, err := service.SubmitRequest(context.Background(), input); err != nil {
		t.Fatalf("newline and tab are allowed: error = %v", err)
	}
}

// A stored application tells the subscribed administrators, naming the applicant
// and the client. The applicant's name is a courtesy: a lookup that fails still
// sends the notice, by id.
func TestSubmitRequestHandsOffTheTicketNotice(t *testing.T) {
	service, _, _, _, _ := newRequestHarness(t)
	notifier := &fakeTicketNotifier{}
	service.Notifier = notifier
	service.Users = fakeRequestUsers{contacts: map[int64]repository.UserContact{lecturerUserID: {LoginEmail: "lecturer@njupt.edu.cn", Name: "李四"}}}
	if _, err := service.SubmitRequest(context.Background(), validSubmission()); err != nil {
		t.Fatalf("SubmitRequest() error = %v", err)
	}
	job := notifier.jobs[0]
	if job.Kind != ticketnotify.KindClientRequest || job.Applicant != "李四" || job.Detail != "活动报名页" {
		t.Fatalf("job = %+v, want the applicant and the client name", job)
	}

	service.Users = fakeRequestUsers{err: errors.New("db down")}
	service.Notifier = notifier
	if _, err := service.SubmitRequest(context.Background(), validSubmission()); err != nil {
		t.Fatalf("SubmitRequest() with a failed name lookup error = %v", err)
	}
	if got := notifier.jobs[1].Applicant; got != fmt.Sprintf("用户 #%d", lecturerUserID) {
		t.Fatalf("applicant = %q, want the id form when the name is unavailable", got)
	}
}

// The verdict email is queued after the verdict commits, addressed to the
// applicant's login email and carrying what the approval produced.
func TestApproveRequestQueuesTheVerdictEmail(t *testing.T) {
	service, requests, clients, _, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	clients.listed = []model.OAuthClient{}
	notifier := &fakeResultNotifier{}
	service.ResultNotifier = notifier
	service.Users = fakeRequestUsers{contacts: map[int64]repository.UserContact{
		lecturerUserID: {LoginEmail: "lecturer@njupt.edu.cn", Name: "李四"},
	}}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())

	result, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID})
	if err != nil {
		t.Fatalf("ApproveRequest() error = %v", err)
	}
	if !result.NotifyEnqueued || len(notifier.jobs) != 1 {
		t.Fatalf("enqueued = %v, jobs = %d, want one queued verdict email", result.NotifyEnqueued, len(notifier.jobs))
	}
	job := notifier.jobs[0]
	if job.RequestID != submitted.ID || job.Recipient != "lecturer@njupt.edu.cn" || job.Name != "李四" ||
		!job.Approved || job.ClientID != "approved-client-id" || !job.SecretPending || !job.Confidential {
		t.Fatalf("job = %+v, want the applicant\u0027s login email and the approval\u0027s facts", job)
	}
}

func TestRejectRequestQueuesTheVerdictEmail(t *testing.T) {
	service, _, _, _, _ := newRequestHarness(t)
	notifier := &fakeResultNotifier{}
	service.ResultNotifier = notifier
	service.Users = fakeRequestUsers{contacts: map[int64]repository.UserContact{
		lecturerUserID: {LoginEmail: "lecturer@njupt.edu.cn", Name: "李四"},
	}}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())

	result, err := service.RejectRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID, RejectReason: "回调地址不是 https"})
	if err != nil {
		t.Fatalf("RejectRequest() error = %v", err)
	}
	if !result.NotifyEnqueued || result.Request.Status != model.OAuthClientRequestStatusRejected {
		t.Fatalf("result = %+v, want the rejected request and a queued email", result)
	}
	job := notifier.jobs[0]
	if job.Approved || job.RejectReason != "回调地址不是 https" || job.SecretPending || job.ClientID != "" {
		t.Fatalf("job = %+v, want the rejection with its reason", job)
	}
}

// A full queue does not fail the verdict; the reviewer learns it as
// notify_enqueued=false and can resend.
func TestVerdictWithAFullQueueReportsNotEnqueued(t *testing.T) {
	service, requests, clients, _, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	clients.listed = []model.OAuthClient{}
	service.ResultNotifier = &fakeResultNotifier{full: true}
	service.Users = fakeRequestUsers{contacts: map[int64]repository.UserContact{
		lecturerUserID: {LoginEmail: "lecturer@njupt.edu.cn", Name: "李四"},
	}}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())

	result, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID})
	if err != nil || result.NotifyEnqueued || result.Request.ClientID == nil {
		t.Fatalf("result = %+v, err = %v, want the approval to stand with notify_enqueued false", result, err)
	}
}

// An applicant who cannot be looked up gets no email, and the verdict still
// stands: the reviewer sees notify_enqueued=false and can resend later.
func TestVerdictEmailIsSkippedWhenTheApplicantCannotBeReached(t *testing.T) {
	service, requests, clients, _, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	clients.listed = []model.OAuthClient{}
	notifier := &fakeResultNotifier{}
	service.ResultNotifier = notifier
	service.Users = fakeRequestUsers{err: errors.New("db down")}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())

	result, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID})
	if err != nil || result.NotifyEnqueued || len(notifier.jobs) != 0 {
		t.Fatalf("result = %+v, err = %v, jobs = %d, want nothing queued", result, err, len(notifier.jobs))
	}
}

func TestResendRequestNotification(t *testing.T) {
	service, requests, clients, auditLog, _ := newRequestHarness(t)
	requests.users[lecturerUserID] = model.User{Role: model.UserRoleLecturer}
	clients.listed = []model.OAuthClient{}
	notifier := &fakeResultNotifier{}
	service.ResultNotifier = notifier
	service.Users = fakeRequestUsers{contacts: map[int64]repository.UserContact{
		lecturerUserID: {LoginEmail: "lecturer@njupt.edu.cn", Name: "李四"},
	}}
	submitted, _ := service.SubmitRequest(context.Background(), validSubmission())
	pendingResend := auditLog.entries[len(auditLog.entries)-1]

	// A pending request has no verdict to send.
	if _, err := service.ResendRequestNotification(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID}); !errors.Is(err, ErrRequestNotReviewed) {
		t.Fatalf("resend on a pending request error = %v, want ErrRequestNotReviewed", err)
	}
	if len(notifier.jobs) != 0 {
		t.Fatalf("jobs = %d, want nothing queued for a pending request", len(notifier.jobs))
	}
	if last := auditLog.entries[len(auditLog.entries)-1]; last.Action != actionResendResult || *last.Success || last.ErrCode == nil || *last.ErrCode != errcode.CodeValidationFailed {
		t.Fatalf("audit = %+v, want a failed resend row with 42200", last)
	}
	_ = pendingResend

	if _, err := service.ApproveRequest(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID}); err != nil {
		t.Fatalf("ApproveRequest() error = %v", err)
	}
	// The resend resolves the client's public identifier through the registry,
	// as the listing does.
	clients.findResult = &model.OAuthClient{ID: *requests.rows[submitted.ID].CreatedClientPK, ClientID: "approved-client-id"}
	before := len(notifier.jobs)
	result, err := service.ResendRequestNotification(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID})
	if err != nil || !result.NotifyEnqueued || len(notifier.jobs) != before+1 {
		t.Fatalf("resend = %+v, err = %v, jobs = %d, want the verdict email re-queued", result, err, len(notifier.jobs))
	}
	if job := notifier.jobs[before]; job.ClientID != "approved-client-id" || !job.SecretPending {
		t.Fatalf("resent job = %+v, want the approval\u0027s facts resolved again", job)
	}
	if last := auditLog.entries[len(auditLog.entries)-1]; last.Action != actionResendResult || !*last.Success {
		t.Fatalf("audit = %+v, want a successful resend row", last)
	}
	var resendDetail map[string]any
	_ = json.Unmarshal(auditLog.entries[len(auditLog.entries)-1].Detail, &resendDetail)
	if resendDetail["notify_enqueued"] != true || resendDetail["client_name"] != "活动报名页" {
		t.Fatalf("resend detail = %v, want the outcome recorded", resendDetail)
	}

	// The approved client has since been deleted: nothing to name, nothing to
	// send, and the reviewer is told so rather than handed a false success.
	clients.findResult = nil
	result, err = service.ResendRequestNotification(context.Background(), ReviewRequestInput{RequestID: submitted.ID, AdminUserID: adminUserID})
	if err != nil || result.NotifyEnqueued || len(notifier.jobs) != before+1 {
		t.Fatalf("resend after the client was deleted = %+v, err = %v, jobs = %d, want nothing queued", result, err, len(notifier.jobs))
	}
	_ = json.Unmarshal(auditLog.entries[len(auditLog.entries)-1].Detail, &resendDetail)
	if resendDetail["notify_enqueued"] != false {
		t.Fatalf("audit detail = %v, want the unqueued outcome on record", resendDetail)
	}

	// Missing request: 40404, audited.
	if _, err := service.ResendRequestNotification(context.Background(), ReviewRequestInput{RequestID: 9999, AdminUserID: adminUserID}); !errors.Is(err, ErrRequestNotFound) {
		t.Fatalf("resend of a missing request error = %v, want ErrRequestNotFound", err)
	}
}
