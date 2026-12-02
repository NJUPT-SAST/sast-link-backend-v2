package repository

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
)

// OAuthClientRepository retrieves registered OAuth clients.
type OAuthClientRepository struct {
	database *gorm.DB
}

// NewOAuthClient constructs an OAuthClientRepository backed by database.
func NewOAuthClient(database *gorm.DB) *OAuthClientRepository {
	return &OAuthClientRepository{database: database}
}

// internalClientCache holds the validated built-in client for the process
// lifetime; it is immutable, so no invalidation is ever needed. Third-party
// clients must NOT use this cache — they can be disabled or rescoped live.
var internalClientCache sync.Map // clientID -> *model.OAuthClient

// FindActiveInternalClient finds the built-in first-party client, serving it
// from a process-local cache after the first load. Only call it for the
// internal client.
func (r *OAuthClientRepository) FindActiveInternalClient(ctx context.Context, clientID string) (*model.OAuthClient, error) {
	if cached, ok := internalClientCache.Load(clientID); ok {
		return cached.(*model.OAuthClient), nil
	}
	client, err := r.FindActiveByClientID(ctx, clientID)
	if err != nil {
		return nil, err
	}
	internalClientCache.Store(clientID, client)
	return client, nil
}

// ResetInternalClientCache clears the cached built-in client, for test setup
// after a previous test cached it. Production never needs it — the internal
// client is immutable.
func ResetInternalClientCache() {
	internalClientCache.Clear()
}

// FindActiveByClientID finds an active OAuth client by its public client_id.
func (r *OAuthClientRepository) FindActiveByClientID(ctx context.Context, clientID string) (*model.OAuthClient, error) {
	if clientID == "" {
		return nil, fmt.Errorf("%w: client ID is empty", ErrInvalidArgument)
	}

	var client model.OAuthClient
	err := r.database.WithContext(ctx).
		Where("client_id = ? AND is_active = TRUE", clientID).
		First(&client).Error
	if err == nil {
		return &client, nil
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return nil, fmt.Errorf("find active OAuth client by client ID: %w", err)
}

// FindByID finds a client by primary key regardless of active state, since the
// admin update path must see disabled clients to detect disable transitions.
func (r *OAuthClientRepository) FindByID(ctx context.Context, id int64) (*model.OAuthClient, error) {
	if id <= 0 {
		return nil, fmt.Errorf("%w: client ID must be positive", ErrInvalidArgument)
	}
	var client model.OAuthClient
	err := r.database.WithContext(ctx).Where("id = ?", id).First(&client).Error
	if err == nil {
		return &client, nil
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return nil, fmt.Errorf("find OAuth client by ID: %w", err)
}

// FindOwnedByID is FindByID scoped to an owner: a row owned by someone else is
// indistinguishable from a missing one, so the owner surface never confirms that
// an id exists. owner must be positive.
func (r *OAuthClientRepository) FindOwnedByID(ctx context.Context, id, owner int64) (*model.OAuthClient, error) {
	if owner <= 0 {
		return nil, fmt.Errorf("%w: owner ID must be positive", ErrInvalidArgument)
	}
	var client model.OAuthClient
	err := r.database.WithContext(ctx).Where("id = ? AND owner_user_id = ?", id, owner).First(&client).Error
	if err == nil {
		return &client, nil
	}
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	return nil, fmt.Errorf("find owned OAuth client by ID: %w", err)
}

// ListByOwner returns the registrations an owner is responsible for, disabled
// ones included, ordered by ID like List.
func (r *OAuthClientRepository) ListByOwner(ctx context.Context, owner int64) ([]model.OAuthClient, error) {
	if owner <= 0 {
		return nil, fmt.Errorf("%w: owner ID must be positive", ErrInvalidArgument)
	}
	var clients []model.OAuthClient
	if err := r.database.WithContext(ctx).Where("owner_user_id = ?", owner).Order("id").Find(&clients).Error; err != nil {
		return nil, fmt.Errorf("list owned OAuth clients: %w", err)
	}
	return clients, nil
}

// List returns every registered client, disabled ones included, ordered by ID.
// Deliberately unpaginated — client registrations are an administrative handful,
// not an open-ended collection.
func (r *OAuthClientRepository) List(ctx context.Context) ([]model.OAuthClient, error) {
	var clients []model.OAuthClient
	if err := r.database.WithContext(ctx).Order("id").Find(&clients).Error; err != nil {
		return nil, fmt.Errorf("list OAuth clients: %w", err)
	}
	return clients, nil
}

// Create inserts a new client registration.
// ClientCountSummary carries the overview's two registry numbers without the
// registry itself: counting does not need to decode every client's redirect
// URIs and scopes into memory.
type ClientCountSummary struct {
	Total  int64
	Active int64
}

// CountClients returns the registry's total and active counts in one aggregate.
func (r *OAuthClientRepository) CountClients(ctx context.Context) (ClientCountSummary, error) {
	var summary ClientCountSummary
	err := r.database.WithContext(ctx).Model(&model.OAuthClient{}).
		Select("COUNT(*) AS total, COUNT(*) FILTER (WHERE is_active) AS active").
		Scan(&summary).Error
	if err != nil {
		return summary, fmt.Errorf("count oauth clients: %w", err)
	}
	return summary, nil
}

func (r *OAuthClientRepository) Create(ctx context.Context, client *model.OAuthClient) error {
	if client == nil {
		return fmt.Errorf("%w: client is nil", ErrInvalidArgument)
	}
	if err := r.database.WithContext(ctx).Create(client).Error; err != nil {
		return fmt.Errorf("create OAuth client: %w", err)
	}
	return nil
}

// UpdateAndRevoke applies fields to a client and, when revokeTokens is set,
// revokes every live token issued to it in the same transaction: separating the
// flag flip from the revocation would leave live tokens behind a client the
// console reports as disabled. The returned entries are the still-live access
// JTIs needing revocation delivery (their durable outbox rows are written
// here), and revokedRefresh counts the unrevoked refresh tokens cut.
//
// expectedUpdatedAt is the updated_at of the row the caller's guards were
// evaluated against, and it is required: every decision on this path (protected
// client rules, capability-scope grant, the revocation decision itself) is
// computed from a row read before this transaction opened, so the write has to
// prove that row is still the current one. trg_oauth_clients_updated_at bumps
// updated_at on every update, which makes it the version token. A mismatch
// returns ErrStateConflict rather than retrying: the caller's guards described a
// row that no longer exists, so re-deciding here would apply a verdict the
// operator never made.
//
// expectedOwner, when non-nil, constrains the locked row to that owner inside
// the transaction. The owner surface's read-then-write would otherwise race an
// administrator reassigning the client in between, and a write landing on a row
// the caller no longer owns is exactly what ownership is meant to prevent.
//
// Returns ErrNotFound when the client does not exist (or is not owned by
// expectedOwner), ErrStateConflict when the row changed since it was read, and
// ErrInvalidArgument when expectedUpdatedAt is the zero time.
func (r *OAuthClientRepository) UpdateAndRevoke(
	ctx context.Context,
	id int64,
	expectedOwner *int64,
	fields map[string]any,
	revokeTokens bool,
	revokedAt time.Time,
	expectedUpdatedAt time.Time,
) ([]model.BlacklistEntry, int64, error) {
	if id <= 0 {
		return nil, 0, fmt.Errorf("%w: client ID must be positive", ErrInvalidArgument)
	}
	if len(fields) == 0 {
		return nil, 0, fmt.Errorf("%w: no fields to update", ErrInvalidArgument)
	}
	if expectedUpdatedAt.IsZero() {
		return nil, 0, fmt.Errorf("%w: expected updated_at is required", ErrInvalidArgument)
	}
	if expectedOwner != nil && *expectedOwner <= 0 {
		return nil, 0, fmt.Errorf("%w: owner ID must be positive", ErrInvalidArgument)
	}
	var entries []model.BlacklistEntry
	var revokedRefresh int64
	err := r.database.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		// Re-read the row under a lock before writing. A guard evaluated against a
		// stale row is worth nothing: a delegated token could repoint the
		// redirect_uris of a client that a concurrent console request granted
		// admin:read to in the gap, and that client's authorization codes would then
		// carry a capability scope to a host of the caller's choosing.
		lockQuery := transaction.Clauses(clause.Locking{Strength: "NO KEY UPDATE"}).Where("id = ?", id)
		if expectedOwner != nil {
			lockQuery = lockQuery.Where("owner_user_id = ?", *expectedOwner)
		}
		var locked model.OAuthClient
		lockErr := lockQuery.Take(&locked).Error
		if errors.Is(lockErr, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		if lockErr != nil {
			return fmt.Errorf("lock OAuth client: %w", lockErr)
		}
		if !locked.UpdatedAt.Equal(expectedUpdatedAt) {
			return ErrStateConflict
		}
		// The row is locked and verified, so the update cannot miss: no RowsAffected
		// check is needed, and treating a zero there as ErrNotFound would report the
		// wrong reason for a row this transaction holds.
		if err := transaction.Model(&model.OAuthClient{}).Where("id = ?", id).
			Updates(fields).Error; err != nil {
			return fmt.Errorf("update OAuth client: %w", err)
		}
		if !revokeTokens {
			return nil
		}
		revoked, refreshed, revokeErr := revokeAllByClientInTransaction(transaction, id, revokedAt)
		if revokeErr != nil {
			return revokeErr
		}
		entries = revoked
		revokedRefresh = refreshed
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return entries, revokedRefresh, nil
}

// DeleteAndRevoke permanently removes an OAuth client and, in the same
// transaction, revokes every live token issued to it.
//
// The revocation leg runs before the delete: once the row is gone the CASCADE
// would have emptied the access-token table, so the outbox SELECT must run
// first. The row is deleted only if the revocation leg succeeded, so a partial
// failure cannot leave live tokens behind a client the console reports as gone.
// The returned entries are the still-live access JTIs needing blacklist
// delivery (and auth-state cache invalidation), and revokedRefresh counts the
// unrevoked refresh tokens cut.
//
// Client validation, code deletion and family revocation share one lock order.
// The final parent delete runs after in-flight rotations finish, so their new
// tokens are included in the outbox before FK cascades remove metadata.
//
// expectedOwner has the same meaning as on UpdateAndRevoke: non-nil confines the
// delete to the owner's row, and a client owned by someone else reads as missing.
//
// Returns ErrNotFound when the client does not exist.
func (r *OAuthClientRepository) DeleteAndRevoke(
	ctx context.Context,
	id int64,
	expectedOwner *int64,
	revokedAt time.Time,
) ([]model.BlacklistEntry, int64, error) {
	if id <= 0 {
		return nil, 0, fmt.Errorf("%w: client ID must be positive", ErrInvalidArgument)
	}
	if expectedOwner != nil && *expectedOwner <= 0 {
		return nil, 0, fmt.Errorf("%w: owner ID must be positive", ErrInvalidArgument)
	}
	var entries []model.BlacklistEntry
	var revokedRefresh int64
	err := r.database.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		// Block new grant/code writers and pair validation, but allow an
		// already-running refresh's FK KEY SHARE to finish before family locks.
		lockQuery := transaction.Clauses(clause.Locking{Strength: "NO KEY UPDATE"}).
			Select("id").Where("id = ?", id)
		if expectedOwner != nil {
			lockQuery = lockQuery.Where("owner_user_id = ?", *expectedOwner)
		}
		var client model.OAuthClient
		if err := lockQuery.Take(&client).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return err
		}
		if err := transaction.Where("client_id = ?", id).Delete(&model.OAuthGrant{}).Error; err != nil {
			return err
		}
		if err := transaction.Where("client_id = ?", id).Delete(&model.OAuthAuthorization{}).Error; err != nil {
			return err
		}

		revoked, refreshed, revokeErr := revokeAllByClientInTransaction(transaction, id, revokedAt)
		if revokeErr != nil {
			return revokeErr
		}
		entries = revoked
		revokedRefresh = refreshed
		result := transaction.Delete(&model.OAuthClient{}, "id = ?", id)
		if result.Error != nil {
			return fmt.Errorf("delete OAuth client: %w", result.Error)
		}
		if result.RowsAffected == 0 {
			return ErrNotFound
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return entries, revokedRefresh, nil
}
