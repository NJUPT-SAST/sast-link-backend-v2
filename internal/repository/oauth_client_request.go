package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/validate"
)

// ErrRequesterIneligible is an approval whose applicant may no longer hold a
// client (demoted or closed since submitting). The verdict is left unwritten so
// the reviewer can reject with a reason instead.
var ErrRequesterIneligible = errors.New("repository: requester may not hold a client")

// ErrSecretAlreadyClaimed is a claim against a client that already carries a
// secret: the first claim generated it, and a second must not silently re-key it.
var ErrSecretAlreadyClaimed = errors.New("repository: client secret already claimed")

// OAuthClientRequestRepository persists client registration requests.
type OAuthClientRequestRepository struct {
	database *gorm.DB
}

// NewOAuthClientRequest constructs an OAuthClientRequestRepository.
func NewOAuthClientRequest(database *gorm.DB) *OAuthClientRequestRepository {
	return &OAuthClientRequestRepository{database: database}
}

// OAuthClientRequestFilter narrows the reviewer's queue. Limit and Offset are
// the page, as everywhere else in the console.
type OAuthClientRequestFilter struct {
	Status *model.OAuthClientRequestStatus
	// Notified is tri-state: nil means "do not filter"; the console reads false as
	// the backlog of reviewed requests whose result email has not landed.
	Notified *bool
	Limit    int
	Offset   int
}

func (r *OAuthClientRequestRepository) Create(ctx context.Context, request *model.OAuthClientRequest) error {
	if request == nil {
		return fmt.Errorf("%w: request is nil", ErrInvalidArgument)
	}
	if err := r.database.WithContext(ctx).Create(request).Error; err != nil {
		return fmt.Errorf("create OAuth client request: %w", err)
	}
	return nil
}

func (r *OAuthClientRequestRepository) Get(ctx context.Context, requestID int64) (*model.OAuthClientRequest, error) {
	if requestID <= 0 {
		return nil, fmt.Errorf("%w: request id must be positive", ErrInvalidArgument)
	}
	var request model.OAuthClientRequest
	err := r.database.WithContext(ctx).Where("id = ?", requestID).Take(&request).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get OAuth client request: %w", err)
	}
	return &request, nil
}

// GetOwnedByRequester is Get scoped to the applicant: someone else's request is
// indistinguishable from a missing one.
func (r *OAuthClientRequestRepository) GetOwnedByRequester(ctx context.Context, requestID, requester int64) (*model.OAuthClientRequest, error) {
	if requestID <= 0 || requester <= 0 {
		return nil, fmt.Errorf("%w: ids must be positive", ErrInvalidArgument)
	}
	var request model.OAuthClientRequest
	err := r.database.WithContext(ctx).Where("id = ? AND requester_user_id = ?", requestID, requester).
		Take(&request).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get owned OAuth client request: %w", err)
	}
	return &request, nil
}

// ListByRequester returns an applicant's requests, newest first. Deliberately
// unpaginated: one member's applications are a handful.
func (r *OAuthClientRequestRepository) ListByRequester(ctx context.Context, requester int64) ([]model.OAuthClientRequest, error) {
	if requester <= 0 {
		return nil, fmt.Errorf("%w: requester must be positive", ErrInvalidArgument)
	}
	var requests []model.OAuthClientRequest
	if err := r.database.WithContext(ctx).Where("requester_user_id = ?", requester).
		Order("id DESC").Find(&requests).Error; err != nil {
		return nil, fmt.Errorf("list OAuth client requests by requester: %w", err)
	}
	return requests, nil
}

// List returns one page of the reviewer's queue with the total count.
func (r *OAuthClientRequestRepository) List(ctx context.Context, filter OAuthClientRequestFilter) ([]model.OAuthClientRequest, int64, error) {
	if filter.Limit <= 0 {
		return nil, 0, fmt.Errorf("%w: limit must be positive", ErrInvalidArgument)
	}
	if filter.Limit > validate.MaxPageSize {
		return nil, 0, fmt.Errorf("%w: limit must not exceed %d", ErrInvalidArgument, validate.MaxPageSize)
	}
	if filter.Offset < 0 {
		return nil, 0, fmt.Errorf("%w: offset must not be negative", ErrInvalidArgument)
	}
	query := r.database.WithContext(ctx).Model(&model.OAuthClientRequest{})
	if filter.Status != nil {
		query = query.Where("status = ?", *filter.Status)
	}
	if filter.Notified != nil {
		if *filter.Notified {
			query = query.Where("notified_at IS NOT NULL")
		} else {
			query = query.Where("notified_at IS NULL")
		}
	}
	var total int64
	if err := query.Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("count OAuth client requests: %w", err)
	}
	if total == 0 {
		return []model.OAuthClientRequest{}, 0, nil
	}
	rows := make([]model.OAuthClientRequest, 0, filter.Limit)
	if err := query.Order("id DESC").Limit(filter.Limit).Offset(filter.Offset).Find(&rows).Error; err != nil {
		return nil, 0, fmt.Errorf("list OAuth client requests: %w", err)
	}
	return rows, total, nil
}

// CountPendingByRequester backs the per-applicant cap on open requests.
func (r *OAuthClientRequestRepository) CountPendingByRequester(ctx context.Context, requester int64) (int64, error) {
	if requester <= 0 {
		return 0, fmt.Errorf("%w: requester must be positive", ErrInvalidArgument)
	}
	var count int64
	if err := r.database.WithContext(ctx).Model(&model.OAuthClientRequest{}).
		Where("requester_user_id = ? AND status = ?", requester, model.OAuthClientRequestStatusPending).
		Count(&count).Error; err != nil {
		return 0, fmt.Errorf("count pending OAuth client requests: %w", err)
	}
	return count, nil
}

// ApproveRequestParams is what approval needs: the locked request, the reviewer,
// the registration to create (already validated and assembled by the service,
// with the applicant as owner), and the roles an applicant may hold.
type ApproveRequestParams struct {
	RequestID  int64
	ReviewerID int64
	Now        time.Time
	Client     *model.OAuthClient
	OwnerRoles []model.UserRole
}

// ApproveRequest registers the client and writes the verdict in one transaction:
// a committed client with a pending request invites a second approval that would
// register it again, and a committed verdict with no client leaves the applicant
// holding an approval for nothing. The request row is locked first (a
// double-clicked approve waits, then reads the verdict and answers
// ErrStateConflict); the applicant's role and state are re-read inside the same
// transaction so a demotion or close that landed since submission answers
// ErrRequesterIneligible instead of creating a client for someone who may not
// hold one.
func (r *OAuthClientRequestRepository) ApproveRequest(ctx context.Context, params ApproveRequestParams) (*model.OAuthClientRequest, error) {
	if params.RequestID <= 0 || params.ReviewerID <= 0 {
		return nil, fmt.Errorf("%w: ids must be positive", ErrInvalidArgument)
	}
	if params.Client == nil {
		return nil, fmt.Errorf("%w: client is nil", ErrInvalidArgument)
	}
	var approved model.OAuthClientRequest
	err := r.database.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		request, err := lockPendingClientRequest(transaction, params.RequestID)
		if err != nil {
			return err
		}
		var applicant struct {
			Role  model.UserRole  `gorm:"column:role"`
			State model.UserState `gorm:"column:state"`
		}
		// Shared lock on the applicant's row so a demotion committing after this
		// read cannot race the insert; ticket → user matches the alumni recover
		// order, so the two flows cannot deadlock against each other.
		if err := transaction.Clauses(clause.Locking{Strength: "SHARE"}).Model(&model.User{}).Select("role", "state").
			Where("id = ?", request.RequesterID).Take(&applicant).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrRequesterIneligible
			}
			return fmt.Errorf("read requester role: %w", err)
		}
		if applicant.State == model.UserStateDeleted || !roleAllowed(params.OwnerRoles, applicant.Role) {
			return ErrRequesterIneligible
		}
		if err := transaction.Create(params.Client).Error; err != nil {
			return fmt.Errorf("create approved OAuth client: %w", err)
		}
		result := transaction.Model(&model.OAuthClientRequest{}).Where("id = ?", request.ID).Updates(map[string]any{
			"status":            model.OAuthClientRequestStatusApproved,
			"created_client_pk": params.Client.ID,
			"reviewed_by":       params.ReviewerID,
			"reviewed_at":       params.Now,
			"reject_reason":     "",
		})
		if result.Error != nil {
			return fmt.Errorf("write approval verdict: %w", result.Error)
		}
		if result.RowsAffected != 1 {
			return ErrStateConflict
		}
		request.Status = model.OAuthClientRequestStatusApproved
		request.CreatedClientPK = &params.Client.ID
		request.ReviewedBy = &params.ReviewerID
		reviewedAt := params.Now
		request.ReviewedAt = &reviewedAt
		approved = *request
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &approved, nil
}

// RejectRequest writes a rejection in one transaction behind the same row lock:
// a request already carrying a verdict answers ErrStateConflict.
func (r *OAuthClientRequestRepository) RejectRequest(ctx context.Context, requestID, reviewerID int64, reason string, now time.Time) (*model.OAuthClientRequest, error) {
	if requestID <= 0 || reviewerID <= 0 {
		return nil, fmt.Errorf("%w: ids must be positive", ErrInvalidArgument)
	}
	var rejected model.OAuthClientRequest
	err := r.database.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		request, err := lockPendingClientRequest(transaction, requestID)
		if err != nil {
			return err
		}
		result := transaction.Model(&model.OAuthClientRequest{}).Where("id = ?", request.ID).Updates(map[string]any{
			"status":        model.OAuthClientRequestStatusRejected,
			"reject_reason": reason,
			"reviewed_by":   reviewerID,
			"reviewed_at":   now,
		})
		if result.Error != nil {
			return fmt.Errorf("write rejection verdict: %w", result.Error)
		}
		if result.RowsAffected != 1 {
			return ErrStateConflict
		}
		request.Status = model.OAuthClientRequestStatusRejected
		request.RejectReason = reason
		request.ReviewedBy = &reviewerID
		request.ReviewedAt = &now
		rejected = *request
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &rejected, nil
}

// ClaimSecret is the applicant's one-time generation of the confidential
// client's secret: approval created the client inactive and without a secret,
// and this writes the hash, activates the client and stamps claimed_at in one
// transaction. The request row is locked first, so a second claim waits and
// answers ErrStateConflict; the client row is locked next so an administrator
// edit of the client cannot interleave. secretHash must be the hash of a secret
// the caller generated and still holds in plain text — the plaintext never
// reaches the database.
func (r *OAuthClientRequestRepository) ClaimSecret(ctx context.Context, requestID, requester int64, now time.Time, secretHash string) (*model.OAuthClient, error) {
	if requestID <= 0 || requester <= 0 {
		return nil, fmt.Errorf("%w: ids must be positive", ErrInvalidArgument)
	}
	if secretHash == "" {
		return nil, fmt.Errorf("%w: secret hash is empty", ErrInvalidArgument)
	}
	var claimed model.OAuthClient
	err := r.database.WithContext(ctx).Transaction(func(transaction *gorm.DB) error {
		var request model.OAuthClientRequest
		err := transaction.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ? AND requester_user_id = ?", requestID, requester).
			Take(&request).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("lock OAuth client request: %w", err)
		}
		if request.Status != model.OAuthClientRequestStatusApproved || request.CreatedClientPK == nil {
			return ErrStateConflict
		}
		if request.ClaimedAt != nil {
			return ErrStateConflict
		}
		var client model.OAuthClient
		if err := transaction.Clauses(clause.Locking{Strength: "UPDATE"}).
			Where("id = ?", *request.CreatedClientPK).Take(&client).Error; err != nil {
			if errors.Is(err, gorm.ErrRecordNotFound) {
				return ErrNotFound
			}
			return fmt.Errorf("lock approved OAuth client: %w", err)
		}
		if client.ClientSecretHash != nil {
			return ErrSecretAlreadyClaimed
		}
		if err := transaction.Model(&model.OAuthClient{}).Where("id = ?", client.ID).
			Updates(map[string]any{"client_secret": secretHash, "is_active": true}).Error; err != nil {
			return fmt.Errorf("write claimed client secret: %w", err)
		}
		if err := transaction.Model(&model.OAuthClientRequest{}).Where("id = ?", request.ID).
			Updates(map[string]any{"claimed_at": now}).Error; err != nil {
			return fmt.Errorf("stamp claim: %w", err)
		}
		// Report the row as the transaction leaves it, not as it was read.
		claimed = client
		claimed.ClientSecretHash = &secretHash
		active := true
		claimed.IsActive = &active
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &claimed, nil
}

// DeleteExpiredOAuthClientRequests removes requests reviewed before cutoff,
// measured like every request ticket from reviewed_at. Two rows are never swept:
// a pending one however old, since dropping it would lose someone's application,
// and an approved confidential one whose secret the applicant has not yet
// claimed — the claim is keyed on the ticket, so sweeping it would strand the
// client inactive and hash-less with no way back but delete-and-resubmit. A
// public client has nothing to claim, and an approved ticket whose client was
// deleted has nothing left to claim, so both are swept on time.
func (r *RetentionRepository) DeleteExpiredOAuthClientRequests(ctx context.Context, cutoff time.Time, batchSize int) (int64, error) {
	return r.deleteBatch(ctx, cutoff, batchSize, "reviewed OAuth client requests",
		&model.OAuthClientRequest{}, "oauth_client_requests",
		"status <> ? AND reviewed_at IS NOT NULL AND reviewed_at < ?"+
			" AND NOT (status = 'approved' AND claimed_at IS NULL AND client_type = 'third_party'"+
			" AND created_client_pk IS NOT NULL)",
		model.OAuthClientRequestStatusPending, cutoff)
}

func lockPendingClientRequest(transaction *gorm.DB, requestID int64) (*model.OAuthClientRequest, error) {
	var request model.OAuthClientRequest
	err := transaction.Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("id = ?", requestID).
		Take(&request).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("lock OAuth client request: %w", err)
	}
	if request.Status != model.OAuthClientRequestStatusPending {
		return nil, ErrStateConflict
	}
	return &request, nil
}

func roleAllowed(allowed []model.UserRole, role model.UserRole) bool {
	for _, candidate := range allowed {
		if candidate == role {
			return true
		}
	}
	return false
}

// UnnotifiedRequest is a reviewed request whose result email was never
// attempted, with what the email needs from the rows around it: the applicant's
// login email and name, and the approved client's public identifier.
type UnnotifiedRequest struct {
	ID              int64
	RequesterID     int64                          `gorm:"column:requester_user_id"`
	LoginEmail      string                         `gorm:"column:login_email"`
	Name            string                         `gorm:"column:name"`
	ClientName      string                         `gorm:"column:client_name"`
	ClientType      model.ClientType               `gorm:"column:client_type"`
	Status          model.OAuthClientRequestStatus `gorm:"column:status"`
	RejectReason    string                         `gorm:"column:reject_reason"`
	CreatedClientPK *int64                         `gorm:"column:created_client_pk"`
	ClientID        *string                        `gorm:"column:client_id"`
	ClaimedAt       *time.Time                     `gorm:"column:claimed_at"`
}

// ListUnnotifiedReviewed returns reviewed requests whose result email was never
// attempted, oldest review first, capped at limit and skipping excludeIDs. The
// partial index on (status <> pending, notified_at IS NULL) serves the predicate;
// the exclusion lets a re-queuing process walk a backlog longer than one batch
// without re-listing rows it already queued but has not started sending.
func (r *OAuthClientRequestRepository) ListUnnotifiedReviewed(ctx context.Context, limit int, excludeIDs []int64) ([]UnnotifiedRequest, error) {
	if limit <= 0 {
		return nil, fmt.Errorf("%w: limit must be positive", ErrInvalidArgument)
	}
	query := r.database.WithContext(ctx).
		Table("oauth_client_requests AS r").
		Select("r.id, r.requester_user_id, u.login_email, u.name, r.client_name, r.client_type, r.status, r.reject_reason, r.created_client_pk, c.client_id, r.claimed_at").
		Joins(`JOIN "user" u ON u.id = r.requester_user_id`).
		Joins("LEFT JOIN oauth_clients c ON c.id = r.created_client_pk").
		Where("r.status <> ? AND r.notified_at IS NULL AND r.notify_attempts = 0", model.OAuthClientRequestStatusPending).
		// The id breaks ties among verdicts that share a timestamp, so the sweep
		// walks the backlog in a fixed order.
		Order("r.reviewed_at ASC, r.id ASC")
	if len(excludeIDs) > 0 {
		query = query.Where("r.id NOT IN ?", excludeIDs)
	}
	rows := make([]UnnotifiedRequest, 0, limit)
	if err := query.Limit(limit).Scan(&rows).Error; err != nil {
		return nil, fmt.Errorf("list unnotified reviewed OAuth client requests: %w", err)
	}
	return rows, nil
}

// MarkNotifyAttempt increments the delivery counter before a send is attempted,
// so a process killed mid-send leaves "tried, not confirmed" on the row.
func (r *OAuthClientRequestRepository) MarkNotifyAttempt(ctx context.Context, requestID int64) error {
	if requestID <= 0 {
		return fmt.Errorf("%w: request id must be positive", ErrInvalidArgument)
	}
	if err := r.database.WithContext(ctx).Model(&model.OAuthClientRequest{}).
		Where("id = ?", requestID).
		UpdateColumn("notify_attempts", gorm.Expr("notify_attempts + 1")).Error; err != nil {
		return fmt.Errorf("mark OAuth client request notify attempt: %w", err)
	}
	return nil
}

// MarkNotified records that the result email was accepted by the SMTP server.
func (r *OAuthClientRequestRepository) MarkNotified(ctx context.Context, requestID int64, now time.Time) error {
	if requestID <= 0 {
		return fmt.Errorf("%w: request id must be positive", ErrInvalidArgument)
	}
	if err := r.database.WithContext(ctx).Model(&model.OAuthClientRequest{}).
		Where("id = ?", requestID).
		UpdateColumn("notified_at", now).Error; err != nil {
		return fmt.Errorf("mark OAuth client request notified: %w", err)
	}
	return nil
}
