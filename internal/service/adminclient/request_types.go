package adminclient

import (
	"context"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/auth"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/ticketnotify"
)

// RequestRepository persists client registration requests.
type RequestRepository interface {
	Create(ctx context.Context, request *model.OAuthClientRequest) error
	Get(ctx context.Context, requestID int64) (*model.OAuthClientRequest, error)
	GetOwnedByRequester(ctx context.Context, requestID, requester int64) (*model.OAuthClientRequest, error)
	ListByRequester(ctx context.Context, requester int64) ([]model.OAuthClientRequest, error)
	List(ctx context.Context, filter repository.OAuthClientRequestFilter) ([]model.OAuthClientRequest, int64, error)
	CountPendingByRequester(ctx context.Context, requester int64) (int64, error)
	// ApproveRequest registers the client and writes the verdict in one
	// transaction, answering repository.ErrStateConflict for a request that
	// already carries a verdict and repository.ErrRequesterIneligible when the
	// applicant may no longer hold a client.
	ApproveRequest(ctx context.Context, params repository.ApproveRequestParams) (*model.OAuthClientRequest, error)
	RejectRequest(ctx context.Context, requestID, reviewerID int64, reason string, now time.Time) (*model.OAuthClientRequest, error)
	// ClaimSecret writes the applicant's one-time secret, activates the client
	// and stamps the claim in one transaction.
	ClaimSecret(ctx context.Context, requestID, requester int64, now time.Time, secretHash string) (*model.OAuthClient, error)
}

// LimitResult is one limiter decision.
type LimitResult struct {
	Allowed    bool
	RetryAfter time.Duration
}

// EndpointLimiter throttles the submit endpoint per applicant. Fail-open: an
// unreachable limiter logs and lets the request through, since the pending cap
// and the role gate still bound the damage.
type EndpointLimiter interface {
	Allow(ctx context.Context, endpoint, subject string) (LimitResult, error)
}

// RequestService is the registration-request flow: an eligible member submits
// the registration they want, an administrator approves or rejects, and approval
// creates the client with the applicant as owner. It shares the registry's
// validators and the console's client repository, so a request can ask for
// exactly what the console could register and nothing else.
type RequestService struct {
	Requests RequestRepository
	// Clients resolves approved requests' client_id for listings (the request
	// stores the client's primary key; the applicant needs the public one).
	Clients     ClientRepository
	Audit       AuditRepository
	Secrets     auth.ClientSecretHasher
	NewClientID func() (string, error)
	Limiter     EndpointLimiter
	Clock       Clock
	// ProtectedClientID resolves the console client for the audit trail's
	// actor_client_id and the console-session test on the claim, as on Service.
	ProtectedClientID string
	// MaxPendingPerRequester caps an applicant's open requests. Zero means the
	// default of five.
	MaxPendingPerRequester int64
	// Users resolves the applicant's name for the new-ticket notice. Nil names
	// the applicant by id instead.
	Users RequestUsers
	// Notifier hands the new-ticket notice to the administrators who subscribed
	// to it, and ResultNotifier the verdict email to the applicant. Nil disables
	// either (tests).
	Notifier       ticketnotify.Dispatcher
	ResultNotifier RequestNotificationDispatcher
}

// RequestNotificationJob is one verdict email to deliver.
type RequestNotificationJob struct {
	RequestID int64
	// Recipient is the applicant's login email: an in-app applicant is a live
	// member, so the login address is the one that works.
	Recipient    string
	Name         string
	ClientName   string
	Confidential bool
	Approved     bool
	// ClientID is read on an approval only.
	ClientID string
	// SecretPending is an approval of a confidential client whose secret the
	// applicant has not generated yet.
	SecretPending bool
	RejectReason  string
}

// RequestNotificationDispatcher hands verdict-email work to the background
// worker. Enqueue is non-blocking and returns false when the queue is full,
// which the caller reports as notify_enqueued rather than failing the verdict.
type RequestNotificationDispatcher interface {
	EnqueueRequestResult(job RequestNotificationJob) bool
}

// RequestUsers answers the one question the new-ticket notice asks: who is
// applying. A batch read so the shape matches the registry's other name lookups.
type RequestUsers interface {
	ContactsByIDs(ctx context.Context, ids []int64) (map[int64]repository.UserContact, error)
}

const (
	defaultMaxPendingPerRequester = 5
	maxDescriptionLength          = 500
	maxRejectReasonLength         = 500
	submitLimiterEndpoint         = "oauth-client-request-submit"
)

// SubmitRequestInput is one application.
type SubmitRequestInput struct {
	ClientName   string
	Description  string
	ClientType   string
	RedirectURIs []string
	GrantTypes   []string
	Scopes       []string
	// RequesterID is the authenticated applicant.
	RequesterID int64
	// ActorClientID is the azp of the caller's token; empty means the console.
	ActorClientID string
	ClientIP      string
	UserAgent     string
}

// Request is one request as reported to the applicant or the reviewer. The
// client's public identifier is carried once approval created it, so the
// applicant can wire the integration before claiming the secret.
type Request struct {
	ID              int64
	RequesterID     int64
	ClientName      string
	Description     string
	ClientType      model.ClientType
	RedirectURIs    []string
	GrantTypes      []string
	Scopes          []string
	Status          model.OAuthClientRequestStatus
	RejectReason    string
	CreatedClientPK *int64
	// ClientID is the approved client's public identifier, nil before approval
	// and after that client was deleted.
	ClientID *string
	// SecretPending is true for an approved third_party client whose secret the
	// applicant has not yet generated: the client exists, inactive, until the
	// claim activates it.
	SecretPending bool
	ReviewedAt    *time.Time
	// NotifiedAt and NotifyAttempts are the verdict email's delivery state, as
	// on alumni tickets: the counter moves before each send, the timestamp only
	// after the SMTP server accepts.
	NotifiedAt     *time.Time
	NotifyAttempts int
	CreatedAt      time.Time
	UpdatedAt      time.Time
}

// RequestQueueFilter is the reviewer's list filter.
type RequestQueueFilter struct {
	Status *model.OAuthClientRequestStatus
	// Notified is tri-state: nil means "do not filter"; false is the console's
	// backlog of reviewed requests whose verdict email has not landed.
	Notified *bool
	Page     int
	PageSize int
}

// defaultRequestPageSize matches the console's other queues.
const defaultRequestPageSize = 20

// RequestPage is one page of the queue.
type RequestPage struct {
	Requests []Request
	Total    int64
	Page     int
	PageSize int
}

// ReviewRequestInput is an approve or reject.
type ReviewRequestInput struct {
	RequestID int64
	// RejectReason is required for a rejection and empty for an approval.
	RejectReason string
	// AdminUserID is the reviewer, for the audit trail.
	AdminUserID int64
	// ActorClientID is the azp of the reviewer's token; empty means the console.
	ActorClientID string
	ClientIP      string
	UserAgent     string
}

// ApproveResult is what approval produced: the request with its client_id. It
// carries no secret by construction: a confidential client's secret is generated
// only when the applicant claims it, so the reviewer never holds one.
type ApproveResult struct {
	Request Request
	// NotifyEnqueued answers "did the verdict email make it into the queue", not
	// "was it delivered"; false tells the reviewer to use the resend endpoint.
	NotifyEnqueued bool
}

// RejectResult is the rejected request plus whether its email was queued.
type RejectResult struct {
	Request        Request
	NotifyEnqueued bool
}

// ReviewResult is the outcome of a resend.
type ReviewResult struct {
	NotifyEnqueued bool
}

// ClaimResult is the applicant's one-time secret.
type ClaimResult struct {
	ClientID     string
	ClientSecret string
}

func toRequest(stored *model.OAuthClientRequest, clientID *string) Request {
	// Once the approved client is deleted there is nothing left to claim.
	secretPending := stored.Status == model.OAuthClientRequestStatusApproved &&
		stored.ClaimedAt == nil && stored.CreatedClientPK != nil &&
		stored.ClientType == model.ClientTypeThirdParty
	return Request{
		ID:              stored.ID,
		RequesterID:     stored.RequesterID,
		ClientName:      stored.ClientName,
		Description:     stored.Description,
		ClientType:      stored.ClientType,
		RedirectURIs:    []string(stored.RedirectURIs),
		GrantTypes:      []string(stored.GrantTypes),
		Scopes:          []string(stored.Scopes),
		Status:          stored.Status,
		RejectReason:    stored.RejectReason,
		CreatedClientPK: stored.CreatedClientPK,
		ClientID:        clientID,
		SecretPending:   secretPending,
		ReviewedAt:      stored.ReviewedAt,
		NotifiedAt:      stored.NotifiedAt,
		NotifyAttempts:  stored.NotifyAttempts,
		CreatedAt:       stored.CreatedAt.UTC(),
		UpdatedAt:       stored.UpdatedAt.UTC(),
	}
}
