package adminclient

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/auth"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/scope"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/ticketnotify"
)

type fakeClients struct {
	listed  []model.OAuthClient
	listErr error

	created    *model.OAuthClient
	createErr  error
	nextID     int64
	findResult *model.OAuthClient
	findErr    error

	updateFields            map[string]any
	updateRevoked           bool
	updateEntries           []model.BlacklistEntry
	updateRefresh           int64
	updateErr               error
	updateCalls             int
	updateExpectedUpdatedAt time.Time
	updateExpectedOwner     *int64
	ownedLookups            int
	ownedLookupOwner        int64

	deleteEntries       []model.BlacklistEntry
	deleteRefresh       int64
	deleteErr           error
	deleteID            int64
	deleteCalls         int
	deleteExpectedOwner *int64
}

// fakeUsers is the owner directory: a map of user id to role and state.
type fakeUsers struct {
	users map[int64]model.User
	err   error
}

func (f fakeUsers) RoleStateOf(_ context.Context, userID int64) (model.UserRole, model.UserState, error) {
	if f.err != nil {
		return "", "", f.err
	}
	user, ok := f.users[userID]
	if !ok {
		return "", "", repository.ErrNotFound
	}
	return user.Role, user.State, nil
}

func (f *fakeClients) List(_ context.Context) ([]model.OAuthClient, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.listed, nil
}

func (f *fakeClients) CountClients(_ context.Context) (repository.ClientCountSummary, error) {
	return repository.ClientCountSummary{}, nil
}

func (f *fakeClients) Create(_ context.Context, client *model.OAuthClient) error {
	if f.createErr != nil {
		return f.createErr
	}
	if f.nextID == 0 {
		f.nextID = 7
	}
	client.ID = f.nextID
	f.created = client
	return nil
}

func (f *fakeClients) FindByID(_ context.Context, _ int64) (*model.OAuthClient, error) {
	if f.findErr != nil {
		return nil, f.findErr
	}
	if f.findResult == nil {
		return nil, repository.ErrNotFound
	}
	return f.findResult, nil
}

// ListByOwner and FindOwnedByID answer from the single findResult when it is
// owned by the caller; the owner-surface tests set findResult.OwnerUserID.
func (f *fakeClients) ListByOwner(_ context.Context, owner int64) ([]model.OAuthClient, error) {
	if f.findResult != nil && f.findResult.OwnerUserID != nil && *f.findResult.OwnerUserID == owner {
		return []model.OAuthClient{*f.findResult}, nil
	}
	return nil, nil
}

func (f *fakeClients) FindOwnedByID(_ context.Context, id, owner int64) (*model.OAuthClient, error) {
	f.ownedLookups++
	f.ownedLookupOwner = owner
	if f.findResult != nil && f.findResult.OwnerUserID != nil && *f.findResult.OwnerUserID == owner {
		f.findResult.ID = id
		return f.findResult, nil
	}
	return nil, repository.ErrNotFound
}

func (f *fakeClients) UpdateAndRevoke(
	_ context.Context,
	_ int64,
	expectedOwner *int64,
	fields map[string]any,
	revokeTokens bool,
	_ time.Time,
	expectedUpdatedAt time.Time,
) ([]model.BlacklistEntry, int64, error) {
	f.updateCalls++
	f.updateFields = fields
	f.updateRevoked = revokeTokens
	f.updateExpectedUpdatedAt = expectedUpdatedAt
	f.updateExpectedOwner = expectedOwner
	if f.updateErr != nil {
		return nil, 0, f.updateErr
	}
	if !revokeTokens {
		return nil, 0, nil
	}
	return f.updateEntries, f.updateRefresh, nil
}

func (f *fakeClients) DeleteAndRevoke(
	_ context.Context,
	id int64,
	expectedOwner *int64,
	_ time.Time,
) ([]model.BlacklistEntry, int64, error) {
	f.deleteCalls++
	f.deleteID = id
	f.deleteExpectedOwner = expectedOwner
	if f.deleteErr != nil {
		return nil, 0, f.deleteErr
	}
	return f.deleteEntries, f.deleteRefresh, nil
}

type fakeBlacklist struct {
	jtis []string
	err  error
}

func (f *fakeBlacklist) DeleteAuthStates(_ context.Context, jtis []string) error {
	f.jtis = jtis
	return f.err
}

type fakeAudit struct {
	entries []*model.AuditLog
	err     error
}

func (f *fakeAudit) Create(_ context.Context, entry *model.AuditLog) error {
	f.entries = append(f.entries, entry)
	return f.err
}

type testClock struct {
	value time.Time
}

func (c testClock) Now() time.Time { return c.value }

var testNow = time.Date(2026, 7, 22, 10, 0, 0, 0, time.UTC)

type harness struct {
	service   Service
	clients   *fakeClients
	blacklist *fakeBlacklist
	audit     *fakeAudit
}

// Directory users the tests name as owners. adminUserID is the acting console
// administrator in every existing test, so it must be a valid default owner.
const (
	adminUserID    = 99
	lecturerUserID = 7
	memberUserID   = 8
	closedUserID   = 9
	unknownUserID  = 1000
)

func directory() fakeUsers {
	return fakeUsers{users: map[int64]model.User{
		adminUserID:    {Role: model.UserRoleAdmin},
		lecturerUserID: {Role: model.UserRoleLecturer},
		memberUserID:   {Role: model.UserRoleMember},
		closedUserID:   {Role: model.UserRoleLecturer, State: model.UserStateDeleted},
	}}
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	clients := &fakeClients{}
	blacklist := &fakeBlacklist{}
	auditLog := &fakeAudit{}
	return &harness{
		service: Service{
			Clients:           clients,
			Blacklist:         blacklist,
			Audit:             auditLog,
			Secrets:           auth.ClientSecretHasher{},
			Users:             directory(),
			NewClientID:       func() (string, error) { return "generated-client-id", nil },
			Clock:             testClock{value: testNow},
			ProtectedClientID: testProtectedClientID,
		},
		clients:   clients,
		blacklist: blacklist,
		audit:     auditLog,
	}
}

func validCreateInput() CreateClientInput {
	return CreateClientInput{
		ClientName:   "Test App",
		ClientType:   "third_party",
		RedirectURIs: []string{"https://app.test/callback"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
		Scopes:       []string{"openid", "profile"},
		AdminUserID:  99,
		ClientIP:     "203.0.113.7",
		UserAgent:    "console",
	}
}

// testProtectedClientID stands in for INTERNAL_OAUTH_CLIENT_ID: the built-in
// client the internal session flow resolves through an is_active filter.
const testProtectedClientID = "sast-link-web"

// protectedClient is the built-in registration, which must survive the admin API.
func protectedClient(id int64) *model.OAuthClient {
	client := activeClient(id)
	client.ClientID = testProtectedClientID
	client.ClientType = model.ClientTypeFirstParty
	// The built-in client is public: no secret, as the seed registers it.
	client.ClientSecretHash = nil
	return client
}

// activeClient is a registered confidential client, which by construction
// carries a secret hash.
func activeClient(id int64) *model.OAuthClient {
	active := true
	hash := "$argon2id$existing"
	return &model.OAuthClient{
		ID:               id,
		ClientID:         "existing-client",
		ClientSecretHash: &hash,
		ClientName:       "Existing",
		ClientType:       model.ClientTypeThirdParty,
		RedirectURIs:     model.StringArray{"https://existing.test/cb"},
		GrantTypes:       model.StringArray{"authorization_code"},
		Scopes:           model.StringArray{"openid"},
		IsActive:         &active,
	}
}

// delegatedClient holds administrative capability. It is identified by its scopes,
// not by its client_id: that is the invariant this package now enforces, so a
// fixture keyed on a known name would be testing a rule the code no longer has.
func delegatedClient(id int64) *model.OAuthClient {
	client := activeClient(id)
	client.ClientID = "some-ops-tool"
	client.Scopes = model.StringArray{"openid", scope.AdminRead, scope.AdminWrite}
	return client
}

// firstPartyClient is a public registration that is not the built-in one, so the
// first-party admin-scope refusal can be exercised without the protected-client guard
// answering first.
func firstPartyClient(id int64) *model.OAuthClient {
	client := activeClient(id)
	client.ClientID = "some-first-party-app"
	client.ClientType = model.ClientTypeFirstParty
	// A public client is registered without a secret.
	client.ClientSecretHash = nil
	return client
}

func boolPointer(value bool) *bool { return &value }

// assertKind fails unless err is a typed error of the wanted kind.
func assertKind(t *testing.T, err error, want Kind) {
	t.Helper()
	var typed *Error
	if !errors.As(err, &typed) {
		t.Fatalf("error = %v, want a typed *Error", err)
	}
	if typed.Kind != want {
		t.Fatalf("error kind = %q, want %q (message %q)", typed.Kind, want, typed.Message)
	}
}

// fakeTicketNotifier captures the new-ticket notices handed off to the administrators.
type fakeTicketNotifier struct {
	jobs []ticketnotify.Job
}

func (f *fakeTicketNotifier) EnqueueTicketCreated(job ticketnotify.Job) bool {
	f.jobs = append(f.jobs, job)
	return true
}

// fakeRequestUsers answers the applicant lookup the notices make.
type fakeRequestUsers struct {
	contacts map[int64]repository.UserContact
	err      error
}

func (f fakeRequestUsers) ContactsByIDs(_ context.Context, ids []int64) (map[int64]repository.UserContact, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.contacts, nil
}

// fakeResultNotifier captures the verdict emails handed to the worker.
type fakeResultNotifier struct {
	full bool
	jobs []RequestNotificationJob
}

func (f *fakeResultNotifier) EnqueueRequestResult(job RequestNotificationJob) bool {
	if f.full {
		return false
	}
	f.jobs = append(f.jobs, job)
	return true
}
