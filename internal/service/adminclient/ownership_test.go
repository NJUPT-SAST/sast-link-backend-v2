package adminclient

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
)

func int64ptr(v int64) *int64 { return &v }

func ownedCreateInput() CreateClientInput {
	return CreateClientInput{
		ClientName:    "Lecturer portal",
		ClientType:    string(model.ClientTypeThirdParty),
		RedirectURIs:  []string{"https://portal.example.test/cb"},
		GrantTypes:    []string{"authorization_code"},
		Scopes:        []string{"openid", "profile"},
		AdminUserID:   adminUserID,
		ActorClientID: "",
	}
}

// The owner defaults to the acting administrator and the row carries it.
func TestCreateClientDefaultsOwnerToTheAdministrator(t *testing.T) {
	h := newHarness(t)
	result, err := h.service.CreateClient(context.Background(), ownedCreateInput())
	if err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}
	if result.Client.OwnerUserID == nil || *result.Client.OwnerUserID != adminUserID {
		t.Fatalf("OwnerUserID = %v, want %d", result.Client.OwnerUserID, adminUserID)
	}
	if h.clients.created == nil || h.clients.created.OwnerUserID == nil || *h.clients.created.OwnerUserID != adminUserID {
		t.Fatalf("stored row owner = %v, want %d", h.clients.created.OwnerUserID, adminUserID)
	}
}

// A named owner is checked against the directory on the way in: the role must be
// an owner role and the account must be live, so a stored row never names
// someone who may not hold a client.
func TestCreateClientValidatesNamedOwner(t *testing.T) {
	for _, test := range []struct {
		name   string
		owner  int64
		want   *Error
		wantOK bool
	}{
		{name: "lecturer", owner: lecturerUserID, wantOK: true},
		{name: "member refused", owner: memberUserID, want: ErrInvalidInput},
		{name: "closed account refused", owner: closedUserID, want: ErrInvalidInput},
		{name: "unknown user not found", owner: unknownUserID, want: ErrOwnerNotFound},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHarness(t)
			input := ownedCreateInput()
			input.OwnerUserID = int64ptr(test.owner)
			result, err := h.service.CreateClient(context.Background(), input)
			if test.wantOK {
				if err != nil || *result.Client.OwnerUserID != test.owner {
					t.Fatalf("CreateClient() = %v, %v; want owner %d", result, err, test.owner)
				}
				return
			}
			var typed *Error
			if !errors.As(err, &typed) || typed.Code != test.want.Code {
				t.Fatalf("CreateClient() error = %v, want code %d", err, test.want.Code)
			}
			if h.clients.created != nil {
				t.Fatal("a refused owner still produced a row")
			}
		})
	}
}

// An owner-directory outage on a create is an internal error, never a silent
// default to the administrator.
func TestCreateClientFailsClosedWithoutDirectory(t *testing.T) {
	h := newHarness(t)
	h.service.Users = nil
	if _, err := h.service.CreateClient(context.Background(), ownedCreateInput()); !errors.Is(err, ErrInternal) {
		t.Fatalf("CreateClient() error = %v, want ErrInternal", err)
	}
}

func ownedRow() *model.OAuthClient {
	active := true
	owner := int64(lecturerUserID)
	return &model.OAuthClient{
		ID: 5, ClientID: "owned", ClientName: "Owned", ClientType: model.ClientTypeThirdParty,
		RedirectURIs: model.StringArray{"https://portal.example.test/cb"},
		GrantTypes:   model.StringArray{"authorization_code"},
		Scopes:       model.StringArray{"openid"},
		IsActive:     &active,
		OwnerUserID:  &owner,
	}
}

// The owner surface cannot express a scope grant or an ownership change: the
// request is refused on its shape, before any row is read.
func TestOwnerUpdateRefusesScopeAndOwnerFields(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = ownedRow()
	scopes := []string{"openid", "user:read"}
	for _, input := range []UpdateClientInput{
		{ClientPK: 5, ExpectedOwner: int64ptr(lecturerUserID), Scope: &scopes, AdminUserID: lecturerUserID},
		{ClientPK: 5, ExpectedOwner: int64ptr(lecturerUserID), OwnerUserID: int64ptr(adminUserID), AdminUserID: lecturerUserID},
	} {
		if _, err := h.service.UpdateClient(context.Background(), input); !errors.Is(err, ErrInvalidInput) {
			t.Fatalf("UpdateClient() error = %v, want ErrInvalidInput", err)
		}
	}
	if h.clients.updateCalls != 0 {
		t.Fatalf("update calls = %d, want 0", h.clients.updateCalls)
	}
}

// An owner's update is resolved through the owner-scoped lookup and the write
// carries the owner into the transaction, so a registration reassigned in the
// gap cannot be written.
func TestOwnerUpdateIsScopedByOwner(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = ownedRow()
	name := "Renamed"
	result, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, ExpectedOwner: int64ptr(lecturerUserID), ClientName: &name, AdminUserID: lecturerUserID,
	})
	if err != nil {
		t.Fatalf("UpdateClient() error = %v", err)
	}
	if result == nil || h.clients.updateExpectedOwner == nil || *h.clients.updateExpectedOwner != lecturerUserID {
		t.Fatalf("write owner = %v, want %d", h.clients.updateExpectedOwner, lecturerUserID)
	}
	if h.clients.ownedLookups != 1 || h.clients.ownedLookupOwner != lecturerUserID {
		t.Fatalf("owner lookup = %d for %d, want 1 for %d", h.clients.ownedLookups, h.clients.ownedLookupOwner, lecturerUserID)
	}
	// And the audit row names the owner-surface action, not the console one.
	if len(h.audit.entries) != 1 || h.audit.entries[0].Action != actionOwnerUpdateClient {
		t.Fatalf("audit = %v, want one %q row", h.audit.entries, actionOwnerUpdateClient)
	}
}

// Someone else's registration answers not found on every owner-surface write,
// and nothing reaches the repository's write path.
func TestOwnerWritesAnswerNotFoundForForeignRows(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = ownedRow() // owned by the lecturer; the caller is the admin acting as owner
	admin := int64(adminUserID)
	for _, write := range []struct {
		name string
		call func() error
	}{
		{"update", func() error {
			_, err := h.service.UpdateClient(context.Background(), UpdateClientInput{ClientPK: 5, ExpectedOwner: &admin, IsActive: boolptr(false), AdminUserID: admin})
			return err
		}},
		{"rotate", func() error {
			_, err := h.service.RotateClientSecret(context.Background(), RotateClientSecretInput{ClientPK: 5, ExpectedOwner: &admin, AdminUserID: admin})
			return err
		}},
		{"delete", func() error {
			_, err := h.service.DeleteClient(context.Background(), DeleteClientInput{ClientPK: 5, ExpectedOwner: &admin, AdminUserID: admin})
			return err
		}},
	} {
		if err := write.call(); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: error = %v, want ErrNotFound", write.name, err)
		}
	}
	if h.clients.updateCalls != 0 || h.clients.deleteCalls != 0 {
		t.Fatalf("writes reached the repository: update %d delete %d", h.clients.updateCalls, h.clients.deleteCalls)
	}
}

// The console may reassign a client, the owner check runs on the new value, and
// the audit names the change by value.
func TestConsoleUpdateReassignsOwner(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = ownedRow()
	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, OwnerUserID: int64ptr(adminUserID), AdminUserID: adminUserID,
	}); err != nil {
		t.Fatalf("UpdateClient() error = %v", err)
	}
	if got, ok := h.clients.updateFields["owner_user_id"]; !ok || got != int64(adminUserID) {
		t.Fatalf("owner_user_id field = %v (%t), want %d", got, ok, adminUserID)
	}
	last := h.audit.entries[len(h.audit.entries)-1]
	if last.Action != actionUpdateClient || last.Detail == nil {
		t.Fatalf("audit = %v, want a console update with detail", last.Action)
	}
	var detail map[string]any
	if err := json.Unmarshal(last.Detail, &detail); err != nil {
		t.Fatalf("decode audit detail: %v", err)
	}
	if detail["owner_user_id"] != float64(adminUserID) {
		t.Fatalf("audit owner_user_id = %v, want %d", detail["owner_user_id"], adminUserID)
	}

	// A reassignment to someone outside the owner roles is refused before the write.
	h.clients.findResult = ownedRow()
	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, OwnerUserID: int64ptr(memberUserID), AdminUserID: adminUserID,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("reassign to member: error = %v, want ErrInvalidInput", err)
	}
}

// The built-in client belongs to the system: no owner, ever.
func TestConsoleCannotAssignOwnerToProtectedClient(t *testing.T) {
	h := newHarness(t)
	row := ownedRow()
	row.ClientID = testProtectedClientID
	h.clients.findResult = row
	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, OwnerUserID: int64ptr(adminUserID), AdminUserID: adminUserID,
	}); !errors.Is(err, ErrProtectedClient) {
		t.Fatalf("error = %v, want ErrProtectedClient", err)
	}
}

func TestOwnerRotateAndDeleteUseOwnerSurfaceAuditNames(t *testing.T) {
	h := newHarness(t)
	row := ownedRow()
	hash := "$argon2id$fake"
	row.ClientSecretHash = &hash
	h.clients.findResult = row
	if _, err := h.service.RotateClientSecret(context.Background(), RotateClientSecretInput{
		ClientPK: 5, ExpectedOwner: int64ptr(lecturerUserID), AdminUserID: lecturerUserID,
	}); err != nil {
		t.Fatalf("RotateClientSecret() error = %v", err)
	}
	if h.audit.entries[len(h.audit.entries)-1].Action != actionOwnerRotateSecret {
		t.Fatalf("rotate audit action = %q, want %q", h.audit.entries[len(h.audit.entries)-1].Action, actionOwnerRotateSecret)
	}
	h.clients.findResult = row
	if _, err := h.service.DeleteClient(context.Background(), DeleteClientInput{
		ClientPK: 5, ExpectedOwner: int64ptr(lecturerUserID), AdminUserID: lecturerUserID,
	}); err != nil {
		t.Fatalf("DeleteClient() error = %v", err)
	}
	if h.clients.deleteExpectedOwner == nil || *h.clients.deleteExpectedOwner != lecturerUserID {
		t.Fatalf("delete owner = %v, want %d", h.clients.deleteExpectedOwner, lecturerUserID)
	}
	if h.audit.entries[len(h.audit.entries)-1].Action != actionOwnerDeleteClient {
		t.Fatalf("delete audit action = %q, want %q", h.audit.entries[len(h.audit.entries)-1].Action, actionOwnerDeleteClient)
	}
}

// An owner rotates as a console session; a delegated token is refused exactly as
// on the console path.
func TestOwnerRotateRequiresConsoleSession(t *testing.T) {
	h := newHarness(t)
	row := ownedRow()
	hash := "$argon2id$fake"
	row.ClientSecretHash = &hash
	h.clients.findResult = row
	_, err := h.service.RotateClientSecret(context.Background(), RotateClientSecretInput{
		ClientPK: 5, ExpectedOwner: int64ptr(lecturerUserID), AdminUserID: lecturerUserID, ActorClientID: "some-delegate",
	})
	if !errors.Is(err, ErrProtectedClient) {
		t.Fatalf("error = %v, want ErrProtectedClient", err)
	}
}

func TestListAndGetOwnedClientsScopeByOwner(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = ownedRow()
	clients, err := h.service.ListOwnedClients(context.Background(), lecturerUserID)
	if err != nil || len(clients) != 1 || clients[0].ID != 5 {
		t.Fatalf("ListOwnedClients() = %v, %v; want the owned row", clients, err)
	}
	if _, otherErr := h.service.ListOwnedClients(context.Background(), adminUserID); otherErr != nil {
		t.Fatalf("ListOwnedClients(other) error = %v", otherErr)
	}
	client, err := h.service.GetOwnedClient(context.Background(), 5, lecturerUserID)
	if err != nil || client.ClientID != "owned" {
		t.Fatalf("GetOwnedClient() = %v, %v", client, err)
	}
	if _, err := h.service.GetOwnedClient(context.Background(), 5, adminUserID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetOwnedClient(foreign) error = %v, want ErrNotFound", err)
	}
	if _, err := h.service.GetOwnedClient(context.Background(), 0, lecturerUserID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("GetOwnedClient(0) error = %v, want ErrNotFound", err)
	}
}

func TestOwnerDirectoryErrorsMapToInternal(t *testing.T) {
	h := newHarness(t)
	h.service.Users = fakeUsers{err: errors.New("db down")}
	if _, err := h.service.CreateClient(context.Background(), ownedCreateInput()); !errors.Is(err, ErrInternal) {
		t.Fatalf("CreateClient() error = %v, want ErrInternal", err)
	}
}

func boolptr(v bool) *bool { return &v }

// On a client holding a capability scope the owner may only rename: disabling it
// is an operator's kill switch, and re-enabling or re-granting it would undo an
// administrative decision. Deleting removes capability and stays open.
func TestOwnerChangesAnAdminScopedClientByNameOnly(t *testing.T) {
	h := newHarness(t)
	row := ownedRow()
	row.Scopes = model.StringArray{"openid", "admin:read"}
	row.UpdatedAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	h.clients.findResult = row
	owner := int64(lecturerUserID)

	name := "Renamed"
	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, ExpectedOwner: int64ptr(owner), ClientName: &name, AdminUserID: owner,
	}); err != nil {
		t.Fatalf("rename: error = %v", err)
	}
	// The version the write must carry is the owned row's, read through the
	// owner-scoped lookup.
	if !h.clients.updateExpectedUpdatedAt.Equal(row.UpdatedAt) {
		t.Fatalf("expected updated_at = %s, want the owned row's %s", h.clients.updateExpectedUpdatedAt, row.UpdatedAt)
	}

	disabled := false
	uris := []string{"https://elsewhere.example.test/cb"}
	grants := []string{"authorization_code"}
	for _, input := range []UpdateClientInput{
		{ClientPK: 5, ExpectedOwner: int64ptr(owner), IsActive: &disabled, AdminUserID: owner},
		{ClientPK: 5, ExpectedOwner: int64ptr(owner), RedirectURIs: &uris, AdminUserID: owner},
		{ClientPK: 5, ExpectedOwner: int64ptr(owner), GrantTypes: &grants, AdminUserID: owner},
	} {
		h.clients.findResult = row
		if _, err := h.service.UpdateClient(context.Background(), input); !errors.Is(err, ErrProtectedClient) {
			t.Fatalf("admin-scoped edit: error = %v, want ErrProtectedClient", err)
		}
	}
	h.clients.findResult = row
	if _, err := h.service.DeleteClient(context.Background(), DeleteClientInput{
		ClientPK: 5, ExpectedOwner: int64ptr(owner), AdminUserID: owner,
	}); err != nil {
		t.Fatalf("delete of an admin-scoped client by its owner: error = %v", err)
	}
}

// A user:* client is the owner's to maintain like any other registration: those
// scopes reach only the consenting subject's own record, so the admin-scope
// lock does not apply to them.
func TestOwnerMaintainsAUserScopedClient(t *testing.T) {
	h := newHarness(t)
	row := ownedRow()
	row.Scopes = model.StringArray{"openid", "user:read"}
	row.UpdatedAt = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	owner := int64(lecturerUserID)

	disabled := false
	uris := []string{"https://elsewhere.example.test/cb"}
	grants := []string{"authorization_code", "refresh_token"}
	for name, input := range map[string]UpdateClientInput{
		"disable":     {ClientPK: 5, ExpectedOwner: int64ptr(owner), IsActive: &disabled, AdminUserID: owner},
		"callbacks":   {ClientPK: 5, ExpectedOwner: int64ptr(owner), RedirectURIs: &uris, AdminUserID: owner},
		"grant types": {ClientPK: 5, ExpectedOwner: int64ptr(owner), GrantTypes: &grants, AdminUserID: owner},
	} {
		h.clients.findResult = row
		if _, err := h.service.UpdateClient(context.Background(), input); err != nil {
			t.Fatalf("%s: error = %v, want the owner's edit accepted", name, err)
		}
	}
}

// A user-scoped token acting for the owner cannot mutate the owner's clients:
// repointing their callbacks would steer other users's authorization codes, which
// is beyond the reach the user scopes promise. Reads stay open to it.
func TestOwnerMutationsRequireConsoleSession(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = ownedRow()
	owner := int64(lecturerUserID)
	name := "Renamed"
	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, ExpectedOwner: int64ptr(owner), ClientName: &name, AdminUserID: owner, ActorClientID: "user-scoped-app",
	}); !errors.Is(err, ErrProtectedClient) {
		t.Fatalf("delegated update: error = %v, want ErrProtectedClient", err)
	}
	h.clients.findResult = ownedRow()
	if _, err := h.service.DeleteClient(context.Background(), DeleteClientInput{
		ClientPK: 5, ExpectedOwner: int64ptr(owner), AdminUserID: owner, ActorClientID: "user-scoped-app",
	}); !errors.Is(err, ErrProtectedClient) {
		t.Fatalf("delegated delete: error = %v, want ErrProtectedClient", err)
	}
	h.clients.findResult = ownedRow()
	if _, err := h.service.ListOwnedClients(context.Background(), owner); err != nil {
		t.Fatalf("delegated read: error = %v", err)
	}
	if h.clients.updateCalls != 0 || h.clients.deleteCalls != 0 {
		t.Fatalf("delegated writes reached the repository: update %d delete %d", h.clients.updateCalls, h.clients.deleteCalls)
	}
}

// A closed account cannot receive a client, the same as a member cannot.
func TestConsoleReassignToClosedAccountIsRefused(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = ownedRow()
	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, OwnerUserID: int64ptr(closedUserID), AdminUserID: adminUserID,
	}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("error = %v, want ErrInvalidInput", err)
	}
}

// The create audit records the owner that was set, the acting-administrator
// default included.
func TestCreateAuditRecordsResolvedOwner(t *testing.T) {
	h := newHarness(t)
	if _, err := h.service.CreateClient(context.Background(), ownedCreateInput()); err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}
	var detail map[string]any
	if len(h.audit.entries) != 1 || h.audit.entries[0].Action != actionCreateClient {
		t.Fatalf("audit = %v, want one create row", h.audit.entries)
	}
	if err := json.Unmarshal(h.audit.entries[0].Detail, &detail); err != nil {
		t.Fatalf("decode detail: %v", err)
	}
	if detail["owner_user_id"] != float64(adminUserID) {
		t.Fatalf("audit owner_user_id = %v, want %d", detail["owner_user_id"], adminUserID)
	}
}

// A third_party client without a hash is one an approval left for its applicant
// to claim. Activating it would hand the token endpoint a confidential client it
// reads as public, and rotating it is not the way to a first secret.
func TestUnclaimedConfidentialClientStaysInactiveAndUnrotatable(t *testing.T) {
	h := newHarness(t)
	row := ownedRow()
	row.ClientSecretHash = nil
	h.clients.findResult = row
	enabled := true
	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, IsActive: &enabled, AdminUserID: adminUserID,
	}); !errors.Is(err, ErrProtectedClient) {
		t.Fatalf("activate unclaimed: error = %v, want ErrProtectedClient", err)
	}
	if _, err := h.service.RotateClientSecret(context.Background(), RotateClientSecretInput{ClientPK: 5, AdminUserID: adminUserID}); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("rotate unclaimed: error = %v, want ErrInvalidInput", err)
	}
	// Disabling it further, or renaming, remains allowed.
	disabled := false
	name := "Renamed"
	h.clients.findResult = row
	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, IsActive: &disabled, ClientName: &name, AdminUserID: adminUserID,
	}); err != nil {
		t.Fatalf("rename/disable unclaimed: error = %v", err)
	}
}
