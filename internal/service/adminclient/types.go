package adminclient

import (
	"context"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
)

// auditResource is the audit_logs.resource value for every action here.
const auditResource = "oauth_client"

// ClientRepository persists OAuth client registrations.
type ClientRepository interface {
	List(ctx context.Context) ([]model.OAuthClient, error)
	// ListByOwner and FindOwnedByID are List / FindByID scoped to an owner, so the
	// owner surface never resolves a row it does not own.
	ListByOwner(ctx context.Context, owner int64) ([]model.OAuthClient, error)
	FindOwnedByID(ctx context.Context, id, owner int64) (*model.OAuthClient, error)
	CountClients(ctx context.Context) (repository.ClientCountSummary, error)
	Create(ctx context.Context, client *model.OAuthClient) error
	// FindByID resolves a client regardless of active state, so the update path can
	// see the current is_active value.
	FindByID(ctx context.Context, id int64) (*model.OAuthClient, error)
	// UpdateAndRevoke applies fields and, when revokeTokens is set, revokes the
	// client's live tokens in the same transaction, returning the access-token
	// entries that still need revocation delivery plus the count of unrevoked
	// refresh tokens that were revoked.
	//
	// expectedOwner, when non-nil, confines the write to the row that owner holds;
	// a row owned by someone else answers ErrNotFound.
	//
	// expectedUpdatedAt is required and must be the updated_at of the row the
	// caller's guards were evaluated against. The repository re-reads the row under
	// a lock and answers ErrStateConflict when it moved, so a guard can never be
	// applied to a row other than the one it decided on.
	UpdateAndRevoke(
		ctx context.Context,
		id int64,
		expectedOwner *int64,
		fields map[string]any,
		revokeTokens bool,
		revokedAt time.Time,
		expectedUpdatedAt time.Time,
	) ([]model.BlacklistEntry, int64, error)
	// DeleteAndRevoke permanently removes a client and revokes its live tokens in
	// the same transaction, returning the access-token entries that still need
	// revocation delivery plus the count of unrevoked refresh tokens that were
	// revoked. The revocation runs before the delete so the still-live JTIs can be
	// enqueued before the ON DELETE CASCADE empties the token tables. expectedOwner
	// as on UpdateAndRevoke.
	DeleteAndRevoke(
		ctx context.Context,
		id int64,
		expectedOwner *int64,
		revokedAt time.Time,
	) ([]model.BlacklistEntry, int64, error)
}

// TokenBlacklist invalidates the auth-state cache entries for revoked access
// tokens. Revocation is authoritative in PostgreSQL; this clears the short-TTL
// cache so the middleware's next request re-checks the database immediately.
type TokenBlacklist interface {
	DeleteAuthStates(ctx context.Context, jtis []string) error
}

// AuditRepository records audit events.
type AuditRepository interface {
	Create(ctx context.Context, entry *model.AuditLog) error
}

// CreateClientInput registers a new client. ClientID is not accepted from the
// caller: it is generated here so nobody can register under a chosen identifier
// and impersonate an existing or future client.
type CreateClientInput struct {
	ClientName   string
	ClientType   string
	RedirectURIs []string
	GrantTypes   []string
	Scopes       []string
	// AdminUserID is the authenticated administrator, for the audit trail.
	AdminUserID int64
	// OwnerUserID names the member responsible for the registration. Nil means the
	// acting administrator. The service refuses an owner outside OwnerRoles or a
	// closed account.
	OwnerUserID *int64
	// ActorClientID is the azp of the token that authorized this call. Empty means a
	// console session, which the audit records as ProtectedClientID.
	ActorClientID string
	ClientIP      string
	UserAgent     string
}

// UpdateClientInput is a partial update; a nil field is left unchanged. The
// immutable properties (client_id, client_type, client_secret) are absent by
// construction rather than validated away, so this type cannot express a change to
// them.
type UpdateClientInput struct {
	ClientPK     int64
	ClientName   *string
	RedirectURIs *[]string
	IsActive     *bool
	GrantTypes   *[]string
	Scope        *[]string
	// OwnerUserID reassigns the registration to another member. Console only: the
	// owner surface cannot express it (see ExpectedOwner).
	OwnerUserID *int64
	AdminUserID int64
	// ExpectedOwner, when non-nil, is the owner-surface mode of this call: the
	// target must be owned by that user, and Scope and OwnerUserID must be absent,
	// because a scope grant and an ownership change are console decisions. The
	// audit row then carries the owner-surface action name.
	ExpectedOwner *int64
	// ActorClientID is the azp of the token that authorized this call. Empty means a
	// console session, which the audit records as ProtectedClientID.
	ActorClientID string
	ClientIP      string
	UserAgent     string
}

// Client is one registration as reported to the console. It deliberately omits the
// secret hash, so the type cannot leak it.
type Client struct {
	ID           int64
	ClientID     string
	ClientName   string
	ClientType   string
	RedirectURIs []string
	GrantTypes   []string
	Scopes       []string
	IsActive     bool
	// OwnerUserID is nil for the built-in client and for registrations that
	// predate ownership.
	OwnerUserID *int64
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// CreateClientResult carries the new registration plus, for a confidential client,
// the one and only plaintext copy of its secret.
type CreateClientResult struct {
	Client Client
	// ClientSecret is empty for a first_party (public) client, which uses PKCE and
	// has no secret. Returned once and never retrievable again: only its hash is
	// stored.
	ClientSecret string
}

// UpdateClientResult reports what the update did.
type UpdateClientResult struct {
	// RevokedTokens counts every token revoked because of this update (a disable,
	// a scope narrowing, or a capability grant): the still-live access tokens plus
	// the unrevoked refresh tokens (one per family).
	RevokedTokens int
}

// RotateClientSecretInput identifies a client whose secret should be reissued.
// A secret is stored only as a hash and can never be read back or edited, so
// rotation is the one supported response to a leaked credential short of
// disabling the client.
type RotateClientSecretInput struct {
	ClientPK int64
	// ExpectedOwner, when non-nil, confines the rotation to the owner's row and
	// records it under the owner-surface action name.
	ExpectedOwner *int64
	// AdminUserID is the authenticated administrator (or owner), for the audit trail.
	AdminUserID int64
	// ActorClientID is the azp of the token that authorized this call. Empty means a
	// console session.
	ActorClientID string
	ClientIP      string
	UserAgent     string
}

// RotateClientSecretResult carries the one and only plaintext copy of the new
// secret, matching CreateClientResult: only its hash is stored.
type RotateClientSecretResult struct {
	ClientSecret string
}

// DeleteClientInput identifies a registration to remove. The built-in client
// (ProtectedClientID) is refused inside the service; everything else — capability
// clients included — is deletable by any administrator, since deleting removes the
// credential and the scope it carried.
type DeleteClientInput struct {
	ClientPK int64
	// ExpectedOwner, when non-nil, confines the deletion to the owner's row and
	// records it under the owner-surface action name.
	ExpectedOwner *int64
	// AdminUserID is the authenticated administrator (or owner), for the audit trail.
	AdminUserID int64
	// ActorClientID is the azp of the token that authorized this call. Empty means a
	// console session.
	ActorClientID string
	ClientIP      string
	UserAgent     string
}

// DeleteClientResult reports what the deletion removed.
type DeleteClientResult struct {
	// RevokedTokens counts every token revoked because the client was deleted:
	// the still-live access tokens plus the unrevoked refresh tokens (one per
	// family). A client holding only a live refresh session — its access token
	// already expired — still reports that its sessions were cut.
	RevokedTokens int
}
