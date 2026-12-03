package adminclient

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/auth"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/scope"
)

// A confidential client's secret is returned once in plaintext and stored only as a
// hash. The returned plaintext must verify against what was persisted, or the
// administrator would be handed a secret the token endpoint rejects.
func TestCreateClientIssuesVerifiableSecretForThirdParty(t *testing.T) {
	h := newHarness(t)

	result, err := h.service.CreateClient(context.Background(), validCreateInput())
	if err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}
	if result.ClientSecret == "" {
		t.Fatal("third_party client got no client_secret")
	}
	if h.clients.created.ClientSecretHash == nil {
		t.Fatal("no secret hash was persisted")
	}
	// The plaintext must never be what lands in the column.
	if *h.clients.created.ClientSecretHash == result.ClientSecret {
		t.Fatal("the plaintext secret was stored instead of its hash")
	}
	if err := auth.VerifyClientSecret(result.ClientSecret, *h.clients.created.ClientSecretHash); err != nil {
		t.Fatalf("VerifyClientSecret(returned, stored) error = %v; the issued secret would not authenticate", err)
	}
}

// Capability scopes (admin and user alike) are grantable at registration time, but
// only under the conditions checkCapabilityScopeGrant enforces: a confidential
// (third_party) client, a console actor, and no redirect_uris rewrite in the same
// request. The refresh grant is permitted for both families, because the /admin
// role gate reads the token subject's role from the database — refreshing an
// admin-scoped token never widens who may use it.
func TestCreateClientCapabilityScopeGuards(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		clientType string
		scopes     []string
		actor      string
		wantKind   Kind
	}{
		{
			// A public client authenticates its token request by PKCE alone, so an
			// intercepted authorization code is one barrier short of a credential
			// reaching /user or /admin.
			name: "public client is refused", clientType: "first_party",
			scopes: []string{"openid", scope.AdminWrite}, wantKind: KindInvalidInput,
		},
		{
			// Otherwise a scoped client could register another scoped client, and the
			// set of applications reaching /user or /admin would grow without an
			// operator approving it.
			name: "a scoped actor is refused", clientType: "third_party",
			scopes: []string{"openid", scope.AdminWrite}, actor: "ops-tool-delegate", wantKind: KindProtected,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			h := newHarness(t)
			input := validCreateInput()
			input.ClientType = testCase.clientType
			input.Scopes = testCase.scopes
			input.ActorClientID = testCase.actor

			_, err := h.service.CreateClient(context.Background(), input)
			assertKind(t, err, testCase.wantKind)
			if h.clients.created != nil {
				t.Fatalf("a client was persisted despite the rejection: %#v", h.clients.created)
			}
		})
	}
}

// The console may grant capability scopes — admin and user together — to a
// confidential (third_party) client at registration, refresh permitted and a
// client_secret issued. This is the ordinary shape for an application like SAST
// People: one confidential client, the /admin role gate deciding which users may
// use the admin scopes.
func TestCreateClientAcceptsCapabilityScopeFromConsole(t *testing.T) {
	h := newHarness(t)
	input := validCreateInput()
	input.ClientType = "third_party"
	input.Scopes = []string{"openid", scope.AdminRead, scope.AdminWrite, scope.UserRead, scope.UserWrite}
	input.GrantTypes = []string{"authorization_code", "refresh_token"}

	result, err := h.service.CreateClient(context.Background(), input)
	if err != nil {
		t.Fatalf("CreateClient() error = %v, want success", err)
	}
	if h.clients.created == nil {
		t.Fatal("no client was persisted")
	}
	if !scope.ContainsAdmin([]string(h.clients.created.Scopes)) || !scope.ContainsUser([]string(h.clients.created.Scopes)) {
		t.Fatalf("persisted scopes = %v, want the admin and user scopes", h.clients.created.Scopes)
	}
	if result.ClientSecret == "" {
		t.Fatal("a capability client must be confidential and receive a secret")
	}
	// The audit row has to be findable without joining the row it created.
	if len(h.audit.entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(h.audit.entries))
	}
	if detail := string(h.audit.entries[0].Detail); !strings.Contains(detail, "admin_scope") || !strings.Contains(detail, "user_scope") {
		t.Fatalf("audit detail = %s, want admin_scope and user_scope markers", detail)
	}
}

// A leaked client_secret is a credential incident: the client can rotate it
// without logging its users out (tokens never depended on the secret), and the
// new plaintext is returned exactly once. Rotation is console-only and refused
// for public clients, which have no secret.
func TestRotateClientSecret(t *testing.T) {
	t.Run("rotates a confidential client's secret", func(t *testing.T) {
		h := newHarness(t)
		secret := "sha256-v1$old"
		client := activeClient(5)
		client.ClientSecretHash = &secret
		h.clients.findResult = client

		result, err := h.service.RotateClientSecret(context.Background(), RotateClientSecretInput{
			ClientPK: 5, AdminUserID: 99,
		})
		if err != nil {
			t.Fatalf("RotateClientSecret() error = %v", err)
		}
		if result.ClientSecret == "" {
			t.Fatal("rotated client returned no plaintext secret")
		}
		stored, ok := h.clients.updateFields["client_secret"]
		if !ok || stored == result.ClientSecret {
			t.Fatalf("updateFields = %v, want a stored hash different from the plaintext", h.clients.updateFields)
		}
		if h.clients.updateRevoked {
			t.Fatal("rotation revoked tokens; the secret never affected token validity")
		}
		if len(h.audit.entries) != 1 || h.audit.entries[0].Action != "admin_oauth_client_rotate_secret" {
			t.Fatalf("audit entries = %+v, want one rotate-secret row", h.audit.entries)
		}
	})

	t.Run("refuses a public client", func(t *testing.T) {
		h := newHarness(t)
		h.clients.findResult = firstPartyClient(5)

		_, err := h.service.RotateClientSecret(context.Background(), RotateClientSecretInput{ClientPK: 5, AdminUserID: 99})
		assertKind(t, err, KindInvalidInput)
		assertOneFailedRotateAudit(t, h.audit.entries, ErrInvalidInput.Code)
	})

	t.Run("refuses a non-console actor", func(t *testing.T) {
		h := newHarness(t)
		secret := "sha256-v1$old"
		client := activeClient(5)
		client.ClientSecretHash = &secret
		h.clients.findResult = client

		_, err := h.service.RotateClientSecret(context.Background(), RotateClientSecretInput{
			ClientPK: 5, AdminUserID: 99, ActorClientID: "ops-tool-delegate",
		})
		assertKind(t, err, KindProtected)
		assertOneFailedRotateAudit(t, h.audit.entries, ErrProtectedClient.Code)
	})

	t.Run("returns not-found for an unknown client", func(t *testing.T) {
		h := newHarness(t)
		h.clients.findErr = repository.ErrNotFound

		_, err := h.service.RotateClientSecret(context.Background(), RotateClientSecretInput{ClientPK: 5, AdminUserID: 99})
		assertKind(t, err, KindNotFound)
		// The probe is audited even though the target cannot be named.
		if len(h.audit.entries) != 1 || h.audit.entries[0].Action != "admin_oauth_client_rotate_secret" {
			t.Fatalf("audit entries = %+v, want one rotate-secret row for the probe", h.audit.entries)
		}
	})

	t.Run("audits a failed lookup like every other rejection", func(t *testing.T) {
		h := newHarness(t)
		h.clients.findErr = errors.New("connection refused")

		_, err := h.service.RotateClientSecret(context.Background(), RotateClientSecretInput{ClientPK: 5, AdminUserID: 99})
		assertKind(t, err, KindInternal)
		// An emergency rotation that dies on a database hiccup is exactly when
		// the missing row matters to the trail; the branch is audited like the
		// not-found probe above, with no target to name.
		assertOneFailedRotateAudit(t, h.audit.entries, ErrInternal.Code)
	})
}

// assertOneFailedRotateAudit checks that a refused rotation still lands an audit
// row naming the action and the refusal reason.
func assertOneFailedRotateAudit(t *testing.T, entries []*model.AuditLog, wantCode int) {
	t.Helper()
	if len(entries) != 1 {
		t.Fatalf("audit entries = %d, want one failed rotate-secret row", len(entries))
	}
	entry := entries[0]
	if entry.Action != "admin_oauth_client_rotate_secret" {
		t.Fatalf("audit action = %q, want admin_oauth_client_rotate_secret", entry.Action)
	}
	if entry.Success == nil || *entry.Success {
		t.Fatalf("audit success = %v, want a recorded refusal", entry.Success)
	}
	if entry.ErrCode == nil || *entry.ErrCode != wantCode {
		t.Fatalf("audit err_code = %v, want %d", entry.ErrCode, wantCode)
	}
}

func TestCreateClientWithholdsSecretForFirstParty(t *testing.T) {
	h := newHarness(t)
	input := validCreateInput()
	input.ClientType = "first_party"

	result, err := h.service.CreateClient(context.Background(), input)
	if err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}
	if result.ClientSecret != "" {
		t.Fatal("first_party client was issued a client_secret")
	}
	if h.clients.created.ClientSecretHash != nil {
		t.Fatal("first_party client stored a secret hash, want NULL")
	}
}

// client_id is generated, never taken from the request: an operator-supplied value
// could claim an identifier another client expects to own — including the built-in
// client that the internal API's azp gate is pinned to.
func TestCreateClientGeneratesClientID(t *testing.T) {
	h := newHarness(t)

	result, err := h.service.CreateClient(context.Background(), validCreateInput())
	if err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}
	if result.Client.ClientID != "generated-client-id" {
		t.Fatalf("client_id = %q, want the generated value", result.Client.ClientID)
	}
	// Real generation must be unguessable; the harness stubs it, so check the
	// production generator directly.
	first, err := newClientID()
	if err != nil {
		t.Fatalf("newClientID() error = %v", err)
	}
	second, err := newClientID()
	if err != nil {
		t.Fatalf("newClientID() error = %v", err)
	}
	if first == second || len(first) != 32 {
		t.Fatalf("newClientID() = %q then %q, want distinct 128-bit hex values", first, second)
	}
}

// Grants are stored in canonical order so two registrations listing the same set
// are byte-identical in the database.
func TestCreateClientCanonicalizesGrantTypes(t *testing.T) {
	h := newHarness(t)
	input := validCreateInput()
	input.GrantTypes = []string{"refresh_token", "authorization_code"}

	if _, err := h.service.CreateClient(context.Background(), input); err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}
	stored := []string(h.clients.created.GrantTypes)
	if len(stored) != 2 || stored[0] != "authorization_code" || stored[1] != "refresh_token" {
		t.Fatalf("stored grant types = %v, want canonical order", stored)
	}
}

// Disabling a client must revoke its live tokens. An administrator disabling a
// client expects access to stop now; leaving access tokens valid for up to their
// full hour would contradict the action they just took.
func TestUpdateClientDisablingRevokesTokens(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = activeClient(5)
	h.clients.updateEntries = []model.BlacklistEntry{
		{TokenID: "jti-1", ExpiresAt: testNow.Add(30 * time.Minute)},
		{TokenID: "jti-2", ExpiresAt: testNow.Add(time.Hour)},
	}
	disabled := false

	result, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, IsActive: &disabled, AdminUserID: 99,
	})
	if err != nil {
		t.Fatalf("UpdateClient() error = %v", err)
	}
	if !h.clients.updateRevoked {
		t.Fatal("disabling the client did not request revocation")
	}
	if result.RevokedTokens != 2 {
		t.Fatalf("RevokedTokens = %d, want 2", result.RevokedTokens)
	}
	// The revoked JTIs must reach the auth-state cache for immediate invalidation.
	if len(h.blacklist.jtis) != 2 || !slices.Contains(h.blacklist.jtis, "jti-1") || !slices.Contains(h.blacklist.jtis, "jti-2") {
		t.Fatalf("blacklist jtis = %v, want both JTIs delivered", h.blacklist.jtis)
	}
}

// A client whose access tokens have all expired but still holds a live refresh
// session is cut by a disable just the same, and the count must include the
// refresh family — the reporting contract is identical to DeleteClient's.
func TestUpdateClientDisablingReportsRefreshOnlyRevocation(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = activeClient(5)
	h.clients.updateRefresh = 1
	disabled := false

	result, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, IsActive: &disabled, AdminUserID: 99,
	})
	if err != nil {
		t.Fatalf("UpdateClient() error = %v", err)
	}
	if result.RevokedTokens != 1 {
		t.Fatalf("RevokedTokens = %d, want 1 (the revoked refresh session)", result.RevokedTokens)
	}
	if len(h.blacklist.jtis) != 0 {
		t.Fatalf("auth-state cache invalidation jtis = %v, want empty", h.blacklist.jtis)
	}
	if len(h.audit.entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(h.audit.entries))
	}
	detail := decodeAuditDetail(t, h.audit.entries[0])
	if detail["revoked_tokens"] != float64(1) {
		t.Fatalf("audit detail revoked_tokens = %v, want 1", detail["revoked_tokens"])
	}
}

// Disabling the built-in client is an unrecoverable lockout: session
// .findInternalClient resolves it through an is_active filter, so login, refresh
// and registration all fail afterwards — including for the administrator who would
// undo it — and the same call revokes every internal session token. Rewriting its
// redirect_uris would redirect first-party authorization codes elsewhere. Both must
// be refused, and neither may reach the repository.
func TestUpdateClientRefusesToBreakTheBuiltinClient(t *testing.T) {
	disabled := false
	for _, test := range []struct {
		name  string
		input UpdateClientInput
	}{
		{
			name:  "disable",
			input: UpdateClientInput{ClientPK: 1, IsActive: &disabled, AdminUserID: 99},
		},
		{
			name: "rewrite redirect_uris",
			input: UpdateClientInput{
				ClientPK:     1,
				RedirectURIs: &[]string{"https://attacker.test/cb"},
				AdminUserID:  99,
			},
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHarness(t)
			h.clients.findResult = protectedClient(1)

			_, err := h.service.UpdateClient(context.Background(), test.input)

			assertKind(t, err, KindProtected)
			if h.clients.updateCalls != 0 {
				t.Fatalf("update reached the repository %d times, want 0", h.clients.updateCalls)
			}
			// The refusal is audited: an attempt to disable authentication for everyone is
			// exactly what an operator needs to see afterwards.
			if len(h.audit.entries) != 1 || h.audit.entries[0].Success == nil || *h.audit.entries[0].Success {
				t.Fatalf("audit entries = %+v, want one failed entry", h.audit.entries)
			}
		})
	}
}

// The guard keys on client_id, not the primary key, so ordinary clients are
// untouched — and renaming the built-in one is still allowed, since client_name is
// cosmetic.
// The built-in client's grant_types is console-frozen too: V003 seeds
// authorization_code + refresh_token, the console's own OAuth session renews
// through the refresh grant, and a delegated admin:write token must not be able
// to narrow it away. Refused on the actor-independent protected-client branch,
// like disable and redirect_uris, so console and delegated callers are treated
// alike.
func TestUpdateClientRefusesGrantTypesChangeOnBuiltinClient(t *testing.T) {
	grants := []string{"authorization_code"}
	for _, test := range []struct {
		name  string
		actor string
	}{
		{name: "delegated token", actor: "some-ops-tool"},
		{name: "console session", actor: ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHarness(t)
			h.clients.findResult = protectedClient(1)

			_, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
				ClientPK:      1,
				GrantTypes:    &grants,
				AdminUserID:   99,
				ActorClientID: test.actor,
			})
			assertKind(t, err, KindProtected)
			if h.clients.updateCalls != 0 {
				t.Fatalf("update reached the repository %d times, want 0", h.clients.updateCalls)
			}
		})
	}
}

func TestUpdateClientGuardIsScopedToTheBuiltinClient(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = activeClient(5)
	disabled := false

	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, IsActive: &disabled, AdminUserID: 99,
	}); err != nil {
		t.Fatalf("disabling an ordinary client failed: %v", err)
	}

	renamed := newHarness(t)
	renamed.clients.findResult = protectedClient(1)
	name := "SAST Link Web (renamed)"
	if _, err := renamed.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 1, ClientName: &name, AdminUserID: 99,
	}); err != nil {
		t.Fatalf("renaming the built-in client failed: %v", err)
	}
}

// Registry changes are audited with the acting credential too, so a client created
// by the ops tool is distinguishable from one an administrator registered by hand.
func TestClientAuditRecordsTheActingClient(t *testing.T) {
	const delegated = "ops-tool-delegate"
	for _, test := range []struct {
		name  string
		actor string
		want  string
	}{
		{name: "delegated client", actor: delegated, want: delegated},
		// An empty azp is the console; ProtectedClientID doubles as its identity.
		{name: "console session", actor: "", want: testProtectedClientID},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHarness(t)
			input := validCreateInput()
			input.ActorClientID = test.actor

			if _, err := h.service.CreateClient(context.Background(), input); err != nil {
				t.Fatalf("CreateClient() error = %v", err)
			}
			if len(h.audit.entries) != 1 {
				t.Fatalf("audit entries = %d, want 1", len(h.audit.entries))
			}
			actor := h.audit.entries[0].ActorClientID
			if actor == nil || *actor != test.want {
				t.Fatalf("actor client id = %v, want %q", actor, test.want)
			}
		})
	}
}

// The update door must refuse everything the create door refuses, and it has to
// decide on the MERGED registration rather than on the submitted fields. A guard that
// only inspected the request would be bypassable by splitting a change in two.
func TestUpdateClientAdminScopeGuards(t *testing.T) {
	adminScopes := []string{"openid", scope.AdminWrite}
	userScopes := []string{"openid", scope.UserWrite}
	otherURIs := []string{"https://ops.test/cb"}
	openIDOnly := []string{"openid"}
	userReadClient := func(id int64) *model.OAuthClient {
		client := activeClient(id)
		client.Scopes = model.StringArray{"openid", scope.UserRead}
		return client
	}

	for _, testCase := range []struct {
		name     string
		current  *model.OAuthClient
		input    UpdateClientInput
		wantKind Kind
	}{
		{
			// client_type is absent from UpdateClientInput by design, so the guard has to
			// read it from the stored row. A public client must not end up holding a
			// scope that reaches /user or /admin.
			name:     "granting to a public client is refused",
			current:  firstPartyClient(5),
			input:    UpdateClientInput{ClientPK: 5, Scope: &adminScopes, AdminUserID: 99},
			wantKind: KindInvalidInput,
		},
		{
			// Granting and repointing in one request would collapse two things worth reading
			// separately into a single audit row.
			name:     "granting while rewriting redirect_uris is refused",
			current:  activeClient(5),
			input:    UpdateClientInput{ClientPK: 5, Scope: &adminScopes, RedirectURIs: &otherURIs, AdminUserID: 99},
			wantKind: KindInvalidInput,
		},
		{
			// The user scopes are granted under the same separation, and the rule keys on
			// the scopes the request adds.
			name:     "granting a user scope while rewriting redirect_uris is refused",
			current:  activeClient(5),
			input:    UpdateClientInput{ClientPK: 5, Scope: &userScopes, RedirectURIs: &otherURIs, AdminUserID: 99},
			wantKind: KindInvalidInput,
		},
		{
			// user:read → user:write is a grant the audit row records as one, so it
			// takes its own request like any other.
			name:     "upgrading within the user family while rewriting redirect_uris is refused",
			current:  userReadClient(5),
			input:    UpdateClientInput{ClientPK: 5, Scope: &userScopes, RedirectURIs: &otherURIs, AdminUserID: 99},
			wantKind: KindInvalidInput,
		},
		{
			name:     "a delegated actor may not grant capability scope",
			current:  activeClient(5),
			input:    UpdateClientInput{ClientPK: 5, Scope: &adminScopes, AdminUserID: 99, ActorClientID: "ops-tool-delegate"},
			wantKind: KindProtected,
		},
		{
			name:     "a delegated actor may not edit a capability client at all",
			current:  delegatedClient(5),
			input:    UpdateClientInput{ClientPK: 5, IsActive: boolPointer(true), AdminUserID: 99, ActorClientID: "ops-tool-delegate"},
			wantKind: KindProtected,
		},
		{
			// The built-in client's scopes are asserted at startup, so editing them here is a
			// delayed refusal to boot, recoverable only through the database.
			name:     "the built-in client's scopes are immutable",
			current:  protectedClient(5),
			input:    UpdateClientInput{ClientPK: 5, Scope: &openIDOnly, AdminUserID: 99},
			wantKind: KindProtected,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			h := newHarness(t)
			h.clients.findResult = testCase.current

			_, err := h.service.UpdateClient(context.Background(), testCase.input)
			assertKind(t, err, testCase.wantKind)
			if h.clients.updateCalls != 0 {
				t.Fatalf("update reached the repository %d times, want 0", h.clients.updateCalls)
			}
		})
	}
}

// A row that already carries a user scope is the console's to repoint like any
// other: the callbacks lock is for admin-scoped rows, and the grant rule keys on
// what a request adds, which a callbacks-only rewrite does not.
func TestConsoleRewritesCallbacksOnAUserScopedClient(t *testing.T) {
	h := newHarness(t)
	current := activeClient(5)
	current.Scopes = model.StringArray{"openid", scope.UserRead}
	h.clients.findResult = current
	uris := []string{"https://ops.test/cb"}
	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{ClientPK: 5, RedirectURIs: &uris, AdminUserID: 99}); err != nil {
		t.Fatalf("callbacks rewrite on a user-scoped row: error = %v", err)
	}
	if h.clients.updateRevoked {
		t.Fatalf("a callbacks-only rewrite revoked tokens")
	}
}

func TestUpdateClientRevokesOnCapabilityChange(t *testing.T) {
	for _, testCase := range []struct {
		name       string
		current    *model.OAuthClient
		scopes     []string
		wantRevoke bool
	}{
		{
			// A promoted client already has refresh families in the database; cutting them
			// forces a fresh authorization under the new scope set.
			name: "granting admin scope revokes", current: activeClient(5),
			scopes: []string{"openid", scope.AdminWrite}, wantRevoke: true,
		},
		{
			// An access token carries the scope it was signed with, so without this the
			// narrowed registration leaves credentials asserting a revoked capability.
			name: "narrowing revokes", current: delegatedClient(5),
			scopes: []string{"openid"}, wantRevoke: true,
		},
		{
			// Widening must not revoke: existing tokens do not gain the new scope, so cutting
			// them would log users out for a change that grants them nothing.
			name: "widening does not revoke", current: activeClient(5),
			scopes: []string{"openid", "profile", "email"}, wantRevoke: false,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			h := newHarness(t)
			h.clients.findResult = testCase.current

			if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
				ClientPK: 5, Scope: &testCase.scopes, AdminUserID: 99,
			}); err != nil {
				t.Fatalf("UpdateClient() error = %v", err)
			}
			if h.clients.updateFields == nil {
				t.Fatal("no fields were written")
			}
			if h.clients.updateRevoked != testCase.wantRevoke {
				t.Fatalf("revokeTokens = %v, want %v", h.clients.updateRevoked, testCase.wantRevoke)
			}
		})
	}
}

// The self-service scopes follow the same revoke-on-capability-change rule as the
// admin scopes: newly granting them cuts dormant refresh families, and narrowing
// them cuts tokens asserting a capability the registration no longer holds.
func TestUpdateClientRevokesOnUserScopeCapabilityChange(t *testing.T) {
	userScoped := func(id int64) *model.OAuthClient {
		client := activeClient(id)
		client.Scopes = model.StringArray{"openid", scope.UserRead, scope.UserWrite}
		return client
	}
	for _, testCase := range []struct {
		name       string
		current    *model.OAuthClient
		scopes     []string
		wantRevoke bool
	}{
		{
			// A first-party client gaining self-service access already has refresh families
			// in the database; cutting them forces a fresh authorization under the new scope
			// set, exactly as an admin-scope grant does.
			name: "granting user scope revokes", current: activeClient(5),
			scopes: []string{"openid", scope.UserWrite}, wantRevoke: true,
		},
		{
			name: "narrowing user scope revokes", current: userScoped(5),
			scopes: []string{"openid", scope.UserRead}, wantRevoke: true,
		},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			h := newHarness(t)
			h.clients.findResult = testCase.current

			if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
				ClientPK: 5, Scope: &testCase.scopes, AdminUserID: 99,
			}); err != nil {
				t.Fatalf("UpdateClient() error = %v", err)
			}
			if h.clients.updateFields == nil {
				t.Fatal("no fields were written")
			}
			if h.clients.updateRevoked != testCase.wantRevoke {
				t.Fatalf("revokeTokens = %v, want %v", h.clients.updateRevoked, testCase.wantRevoke)
			}
		})
	}
}

// The delegated client's redirect_uris are as sensitive as the built-in client's: an
// administrative authorization code sent to an operator-chosen host is the whole
// grant, handed over.
func TestUpdateClientRefusesRewritingDelegatedRedirectURIs(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = delegatedClient(7)

	_, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK:     7,
		RedirectURIs: &[]string{"https://attacker.test/cb"},
		AdminUserID:  99,
	})

	assertKind(t, err, KindProtected)
	if h.clients.updateCalls != 0 {
		t.Fatalf("update reached the repository %d times, want 0", h.clients.updateCalls)
	}
}

// Disabling it, unlike the built-in client, must work: it is the kill switch for
// delegated administration, and nothing about running this service depends on the
// ops tool. Renaming stays cosmetic and allowed.
func TestUpdateClientAllowsDisablingAndRenamingDelegatedClient(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = delegatedClient(7)
	disabled := false

	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 7, IsActive: &disabled, AdminUserID: 99,
	}); err != nil {
		t.Fatalf("disabling the delegated client failed: %v", err)
	}

	renamed := newHarness(t)
	renamed.clients.findResult = delegatedClient(7)
	name := "SAST People (ops)"
	if _, err := renamed.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 7, ClientName: &name, AdminUserID: 99,
	}); err != nil {
		t.Fatalf("renaming the delegated client failed: %v", err)
	}
}

// A missing client must still leave an audit trail, or walking primary keys to
// discover which ones exist is invisible afterwards.
func TestUpdateClientAuditsUnknownClient(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = nil
	name := "whatever"

	_, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 999999, ClientName: &name, AdminUserID: 99,
	})

	assertKind(t, err, KindNotFound)
	if len(h.audit.entries) != 1 {
		t.Fatalf("audit entries = %d, want 1 for a probed primary key", len(h.audit.entries))
	}
}

// Revocation follows the true -> false transition, not the submitted value.
// Re-sending is_active=false for an already disabled client must not re-revoke.
func TestUpdateClientDoesNotRevokeWhenAlreadyDisabled(t *testing.T) {
	h := newHarness(t)
	inactive := activeClient(5)
	disabled := false
	inactive.IsActive = &disabled
	h.clients.findResult = inactive

	result, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, IsActive: &disabled, AdminUserID: 99,
	})
	if err != nil {
		t.Fatalf("UpdateClient() error = %v", err)
	}
	if h.clients.updateRevoked || result.RevokedTokens != 0 {
		t.Fatalf("revoked = %v, count = %d; want no revocation for an already disabled client",
			h.clients.updateRevoked, result.RevokedTokens)
	}
}

// Enabling a client, or renaming one, must not revoke anything.
func TestUpdateClientEnablingAndRenamingDoNotRevoke(t *testing.T) {
	for _, test := range []struct {
		name  string
		input UpdateClientInput
	}{
		{"enable", UpdateClientInput{ClientPK: 5, IsActive: boolPtr(true), AdminUserID: 99}},
		{"rename", UpdateClientInput{ClientPK: 5, ClientName: stringPtr("Renamed"), AdminUserID: 99}},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHarness(t)
			h.clients.findResult = activeClient(5)

			result, err := h.service.UpdateClient(context.Background(), test.input)
			if err != nil {
				t.Fatalf("UpdateClient() error = %v", err)
			}
			if h.clients.updateRevoked || result.RevokedTokens != 0 {
				t.Fatalf("revoked = %v for %s, want no revocation", h.clients.updateRevoked, test.name)
			}
		})
	}
}

// A partial update must touch only the submitted columns; anything else would
// overwrite a property the administrator never mentioned.
func TestUpdateClientAppliesOnlySubmittedFields(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = activeClient(5)

	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, ClientName: stringPtr("New Name"), AdminUserID: 99,
	}); err != nil {
		t.Fatalf("UpdateClient() error = %v", err)
	}
	if len(h.clients.updateFields) != 1 || h.clients.updateFields["client_name"] != "New Name" {
		t.Fatalf("update fields = %v, want only client_name", h.clients.updateFields)
	}
}

func TestUpdateClientRejectsEmptyUpdateAndMissingClient(t *testing.T) {
	t.Run("no fields", func(t *testing.T) {
		h := newHarness(t)
		h.clients.findResult = activeClient(5)
		_, err := h.service.UpdateClient(context.Background(), UpdateClientInput{ClientPK: 5, AdminUserID: 99})
		assertKind(t, err, KindInvalidInput)
		if h.clients.updateCalls != 0 {
			t.Fatal("an empty update reached the repository")
		}
	})
	t.Run("missing client", func(t *testing.T) {
		h := newHarness(t)
		h.clients.findErr = repository.ErrNotFound
		_, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
			ClientPK: 404, ClientName: stringPtr("X"), AdminUserID: 99,
		})
		assertKind(t, err, KindNotFound)
	})
	t.Run("non-positive id", func(t *testing.T) {
		h := newHarness(t)
		_, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
			ClientPK: 0, ClientName: stringPtr("X"), AdminUserID: 99,
		})
		assertKind(t, err, KindNotFound)
	})
}

// The update must also reject an invalid redirect list, or an existing client could
// be repointed at a dangerous callback that registration would have refused.
func TestUpdateClientValidatesRedirectURIs(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = activeClient(5)
	uris := []string{"javascript:alert(1)"}

	_, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, RedirectURIs: &uris, AdminUserID: 99,
	})
	assertKind(t, err, KindInvalidInput)
	if h.clients.updateCalls != 0 {
		t.Fatal("a javascript: redirect URI reached the repository")
	}
}

func TestListClientsMapsRowsWithoutSecrets(t *testing.T) {
	h := newHarness(t)
	hash := "sha256-v1$abc"
	stored := activeClient(1)
	stored.ClientSecretHash = &hash
	h.clients.listed = []model.OAuthClient{*stored}

	clients, err := h.service.ListClients(context.Background())
	if err != nil {
		t.Fatalf("ListClients() error = %v", err)
	}
	if len(clients) != 1 || clients[0].ClientID != "existing-client" || !clients[0].IsActive {
		t.Fatalf("clients = %+v, want the mapped active client", clients)
	}
}

func TestListClientsWrapsRepositoryFailure(t *testing.T) {
	h := newHarness(t)
	h.clients.listErr = errors.New("db down")

	_, err := h.service.ListClients(context.Background())
	assertKind(t, err, KindInternal)
}

// The plaintext secret must never reach the audit trail: audit rows are long-lived
// and broadly readable, which is exactly what storing only a hash guards against.
func TestCreateClientAuditOmitsSecret(t *testing.T) {
	h := newHarness(t)

	result, err := h.service.CreateClient(context.Background(), validCreateInput())
	if err != nil {
		t.Fatalf("CreateClient() error = %v", err)
	}
	if len(h.audit.entries) != 1 {
		t.Fatalf("audit entries = %d, want 1", len(h.audit.entries))
	}
	detail := string(h.audit.entries[0].Detail)
	if result.ClientSecret != "" && strings.Contains(detail, result.ClientSecret) {
		t.Fatalf("audit detail %q contains the client secret", detail)
	}
	if h.audit.entries[0].Action != actionCreateClient {
		t.Fatalf("audit action = %q, want %q", h.audit.entries[0].Action, actionCreateClient)
	}
}

func boolPtr(value bool) *bool { return &value }

func stringPtr(value string) *string { return &value }

// A client row that vanished between the read and the write is audited like
// every other rejection — the trail is how an incident review finds the
// concurrent delete that raced the update.
func TestUpdateClientAuditsConcurrentDelete(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = activeClient(5)
	h.clients.updateErr = repository.ErrNotFound

	_, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, AdminUserID: 99, ActorClientID: "ops-tool-delegate",
		ClientName: func() *string { name := "renamed"; return &name }(),
	})
	assertKind(t, err, KindNotFound)
	if len(h.audit.entries) != 1 || h.audit.entries[0].Success == nil || *h.audit.entries[0].Success {
		t.Fatalf("audit entries = %+v, want one failed update row", h.audit.entries)
	}
}

// A registration that moved between the read the guards used and the write is
// reported as a conflict, not retried: re-deciding against the new row would
// apply a verdict the operator never made. The audit row keeps the rejection so
// a reviewer can see which request lost the race.
func TestUpdateClientReportsAConcurrentChange(t *testing.T) {
	h := newHarness(t)
	h.clients.findResult = activeClient(5)
	h.clients.updateErr = repository.ErrStateConflict

	_, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, AdminUserID: 99, ActorClientID: "ops-tool-delegate",
		ClientName: func() *string { name := "renamed"; return &name }(),
	})

	assertKind(t, err, KindStateConflict)
	if len(h.audit.entries) != 1 || h.audit.entries[0].Success == nil || *h.audit.entries[0].Success {
		t.Fatalf("audit entries = %+v, want one failed update row", h.audit.entries)
	}
}

// The version the guards were evaluated against must reach the repository, or
// the CAS is bypassed by the one caller that needs it.
func TestUpdateClientPassesTheVersionItDecidedOn(t *testing.T) {
	h := newHarness(t)
	client := activeClient(5)
	h.clients.findResult = client

	if _, err := h.service.UpdateClient(context.Background(), UpdateClientInput{
		ClientPK: 5, AdminUserID: 99, ClientName: func() *string { name := "renamed"; return &name }(),
	}); err != nil {
		t.Fatalf("UpdateClient() error = %v", err)
	}

	if !h.clients.updateExpectedUpdatedAt.Equal(client.UpdatedAt) {
		t.Fatalf("expected updated_at = %v, want the row's %v: the guards and the write must see the same version",
			h.clients.updateExpectedUpdatedAt, client.UpdatedAt)
	}
}

// A rotation decided against an old registration must not silently overwrite a
// concurrent edit either.
func TestRotateClientSecretReportsAConcurrentChange(t *testing.T) {
	h := newHarness(t)
	secret := "sha256-v1$old"
	client := activeClient(5)
	client.ClientSecretHash = &secret
	client.ClientID = testProtectedClientID
	h.clients.findResult = client
	h.clients.updateErr = repository.ErrStateConflict

	_, err := h.service.RotateClientSecret(context.Background(), RotateClientSecretInput{
		ClientPK: 5, AdminUserID: 99, ActorClientID: testProtectedClientID,
	})

	assertKind(t, err, KindStateConflict)
}
