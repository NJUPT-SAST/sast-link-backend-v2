package adminclient

import (
	"context"
	"errors"
	"log/slog"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/validate"
)

// ListRequests returns one page of the reviewer's queue.
func (s RequestService) ListRequests(ctx context.Context, filter RequestQueueFilter) (*RequestPage, error) {
	if s.Requests == nil {
		return nil, newError(ErrInternal, "申请仓储未配置", nil)
	}
	page, size := filter.Page, filter.PageSize
	if page <= 0 {
		page = 1
	}
	if size <= 0 {
		// The console's other queues page by twenty.
		size = defaultRequestPageSize
	}
	if size > validate.MaxPageSize {
		return nil, newError(ErrInvalidInput, "page_size 超出上限", nil)
	}
	stored, total, err := s.Requests.List(ctx, repository.OAuthClientRequestFilter{
		Status:   filter.Status,
		Notified: filter.Notified,
		Limit:    size,
		Offset:   (page - 1) * size,
	})
	if err != nil {
		return nil, newError(ErrInternal, "查询申请队列失败", err)
	}
	requests, err := s.toRequests(ctx, stored)
	if err != nil {
		return nil, err
	}
	return &RequestPage{Requests: requests, Total: total, Page: page, PageSize: size}, nil
}

// GetRequest returns one request for the reviewer.
func (s RequestService) GetRequest(ctx context.Context, requestID int64) (*Request, error) {
	if s.Requests == nil {
		return nil, newError(ErrInternal, "申请仓储未配置", nil)
	}
	stored, err := s.Requests.Get(ctx, requestID)
	if errors.Is(err, repository.ErrNotFound) || errors.Is(err, repository.ErrInvalidArgument) {
		return nil, newError(ErrRequestNotFound, ErrRequestNotFound.Message, nil)
	}
	if err != nil {
		return nil, newError(ErrInternal, "查询申请失败", err)
	}
	requests, err := s.toRequests(ctx, []model.OAuthClientRequest{*stored})
	if err != nil {
		return nil, err
	}
	return &requests[0], nil
}

// ApproveRequest registers the client the request describes, with the applicant
// as owner, and writes the verdict in one transaction. The stored snapshot is
// re-validated under the rules in force now — a scope that was allowed at
// submission and has since been withdrawn is refused here, with the request left
// pending for the reviewer to reject. A confidential client is created inactive
// and without a secret: the applicant's claim generates it and activates the
// client, so the secret never passes through the reviewer.
func (s RequestService) ApproveRequest(ctx context.Context, input ReviewRequestInput) (*ApproveResult, error) {
	if s.Requests == nil {
		return nil, newError(ErrInternal, "申请仓储未配置", nil)
	}
	if input.RequestID <= 0 {
		return nil, newError(ErrRequestNotFound, ErrRequestNotFound.Message, nil)
	}
	current, err := s.Requests.Get(ctx, input.RequestID)
	if errors.Is(err, repository.ErrNotFound) || errors.Is(err, repository.ErrInvalidArgument) {
		s.auditReview(ctx, input, nil, true, false, ErrNotFound.Code)
		return nil, newError(ErrRequestNotFound, ErrRequestNotFound.Message, nil)
	}
	if err != nil {
		s.auditReview(ctx, input, nil, true, false, ErrInternal.Code)
		return nil, newError(ErrInternal, "查询申请失败", err)
	}
	client, err := s.buildApprovedClient(ctx, current, input)
	if err != nil {
		s.auditReview(ctx, input, current, true, false, errorCode(err))
		return nil, err
	}
	approved, err := s.Requests.ApproveRequest(ctx, repository.ApproveRequestParams{
		RequestID:  input.RequestID,
		ReviewerID: input.AdminUserID,
		Now:        s.now(),
		Client:     client,
		OwnerRoles: OwnerRoles,
	})
	if err != nil {
		s.auditReview(ctx, input, current, true, false, reviewErrorCode(err))
		return nil, reviewError(err)
	}
	s.auditReview(ctx, input, approved, true, true, 0)
	s.auditApprovedClient(ctx, input, client, approved)

	// The verdict has committed; the email follows it out of band, and a queue
	// that cannot take it is reported to the reviewer, never returned as a
	// failed approval.
	job, ready := s.resultJob(ctx, approved, &client.ClientID)
	enqueued := ready && s.enqueueResult(job)
	result := toRequest(approved, &client.ClientID)
	return &ApproveResult{Request: result, NotifyEnqueued: enqueued}, nil
}

// buildApprovedClient re-validates the snapshot and assembles the registration
// approval creates.
func (s RequestService) buildApprovedClient(ctx context.Context, request *model.OAuthClientRequest, input ReviewRequestInput) (*model.OAuthClient, error) {
	snapshot, err := assembleRequest(request.ClientName, request.Description, string(request.ClientType),
		[]string(request.RedirectURIs), []string(request.GrantTypes), []string(request.Scopes), request.RequesterID)
	if err != nil {
		return nil, err
	}
	// The grant rules apply to the reviewer's credential exactly as on a console
	// create: a user scope may only be granted by the console, so a delegated
	// admin token cannot approve a request carrying one.
	if grantErr := s.checkCapabilityScopeGrant(capabilityScopeGrant{
		scopes:        []string(snapshot.Scopes),
		clientType:    snapshot.ClientType,
		actorClientID: input.ActorClientID,
	}); grantErr != nil {
		return nil, grantErr
	}
	clientID, err := s.newClientID()
	if err != nil {
		return nil, newError(ErrInternal, "生成 client_id 失败", err)
	}
	owner := request.RequesterID
	client := &model.OAuthClient{
		ClientID:     clientID,
		ClientName:   snapshot.ClientName,
		ClientType:   snapshot.ClientType,
		RedirectURIs: snapshot.RedirectURIs,
		GrantTypes:   snapshot.GrantTypes,
		Scopes:       snapshot.Scopes,
		OwnerUserID:  &owner,
	}
	if snapshot.ClientType == model.ClientTypeThirdParty {
		// Inactive until the applicant claims a secret: without a hash the token
		// endpoint would read this row as public, and inactivity is what keeps it
		// from being reachable until the claim writes one.
		inactive := false
		client.IsActive = &inactive
		return client, nil
	}
	active := true
	client.IsActive = &active
	return client, nil
}

// checkCapabilityScopeGrant on RequestService delegates to the registry
// service's rule with the same ProtectedClientID, so the console-actor test is
// one implementation.
func (s RequestService) checkCapabilityScopeGrant(grant capabilityScopeGrant) error {
	return Service{ProtectedClientID: s.ProtectedClientID}.checkCapabilityScopeGrant(grant)
}

// RejectRequest records a rejection; the reason is mandatory because it is the
// applicant's only account of what to change.
func (s RequestService) RejectRequest(ctx context.Context, input ReviewRequestInput) (*RejectResult, error) {
	if s.Requests == nil {
		return nil, newError(ErrInternal, "申请仓储未配置", nil)
	}
	if input.RequestID <= 0 {
		return nil, newError(ErrRequestNotFound, ErrRequestNotFound.Message, nil)
	}
	// The shared field rule: required, within the width, free of control
	// characters — the same three refusals the alumni rejection gives, so a NUL
	// byte fails as a 400 here too rather than reaching PostgreSQL.
	reason, refused := validate.RequiredField("reject_reason", input.RejectReason, maxRejectReasonLength)
	if refused != nil {
		switch refused.Reason {
		case validate.ReasonRequired:
			return nil, newError(ErrInvalidInput, "reject_reason 不能为空", nil)
		case validate.ReasonTooLong:
			return nil, newError(ErrInvalidInput, "reject_reason 长度超出限制", nil)
		default:
			return nil, newError(ErrInvalidInput, "reject_reason 含非法字符", nil)
		}
	}
	rejected, err := s.Requests.RejectRequest(ctx, input.RequestID, input.AdminUserID, reason, s.now())
	if err != nil {
		s.auditReview(ctx, input, nil, false, false, reviewErrorCode(err))
		return nil, reviewError(err)
	}
	s.auditReview(ctx, input, rejected, false, true, 0)

	job, ready := s.resultJob(ctx, rejected, nil)
	enqueued := ready && s.enqueueResult(job)
	return &RejectResult{Request: toRequest(rejected, nil), NotifyEnqueued: enqueued}, nil
}

// ResendRequestNotification re-queues the verdict email for a reviewed request;
// the reviewer asks for it when the console shows the applicant was never
// reached. A pending request has no verdict to send and is refused, like the
// alumni resend.
func (s RequestService) ResendRequestNotification(ctx context.Context, input ReviewRequestInput) (*ReviewResult, error) {
	if s.Requests == nil {
		return nil, newError(ErrInternal, "申请仓储未配置", nil)
	}
	current, err := s.Requests.Get(ctx, input.RequestID)
	if errors.Is(err, repository.ErrNotFound) || errors.Is(err, repository.ErrInvalidArgument) {
		s.auditResend(ctx, input, nil, false, ErrRequestNotFound.Code, false)
		return nil, newError(ErrRequestNotFound, ErrRequestNotFound.Message, nil)
	}
	if err != nil {
		s.auditResend(ctx, input, nil, false, ErrInternal.Code, false)
		return nil, newError(ErrInternal, "查询申请失败", err)
	}
	if current.Status == model.OAuthClientRequestStatusPending {
		s.auditResend(ctx, input, current, false, ErrRequestNotReviewed.Code, false)
		return nil, newError(ErrRequestNotReviewed, ErrRequestNotReviewed.Message, nil)
	}
	var clientID *string
	if current.CreatedClientPK != nil {
		if s.Clients == nil {
			s.auditResend(ctx, input, current, false, ErrInternal.Code, false)
			return nil, newError(ErrInternal, "客户端仓储未配置", nil)
		}
		// The client's public identifier lives on the registration; one lookup by
		// key, with a deleted client reading as "nothing to name".
		client, err := s.Clients.FindByID(ctx, *current.CreatedClientPK)
		switch {
		case err == nil && client != nil:
			id := client.ClientID
			clientID = &id
		case errors.Is(err, repository.ErrNotFound):
		default:
			s.auditResend(ctx, input, current, false, ErrInternal.Code, false)
			return nil, newError(ErrInternal, "查询 OAuth 客户端失败", err)
		}
	}
	job, ready := s.resultJob(ctx, current, clientID)
	enqueued := ready && s.enqueueResult(job)
	s.auditResend(ctx, input, current, true, 0, enqueued)
	return &ReviewResult{NotifyEnqueued: enqueued}, nil
}

// resultJob assembles the verdict email from the stored request and the
// applicant's account. ready is false when the applicant cannot be reached at
// all — the account is gone or unreadable — in which case there is nothing to
// queue and the reviewer is told so.
func (s RequestService) resultJob(ctx context.Context, stored *model.OAuthClientRequest, clientID *string) (RequestNotificationJob, bool) {
	job := RequestNotificationJob{
		RequestID:    stored.ID,
		ClientName:   stored.ClientName,
		Confidential: stored.ClientType == model.ClientTypeThirdParty,
		Approved:     stored.Status == model.OAuthClientRequestStatusApproved,
		RejectReason: stored.RejectReason,
		SecretPending: stored.Status == model.OAuthClientRequestStatusApproved &&
			stored.ClaimedAt == nil && stored.CreatedClientPK != nil &&
			stored.ClientType == model.ClientTypeThirdParty,
	}
	if job.Approved && clientID != nil {
		job.ClientID = *clientID
	}
	if job.Approved && job.ClientID == "" {
		// The approved client has since been deleted: an approval with no client
		// to name is not a verdict the applicant can act on, and the mailer would
		// refuse it after counting an attempt.
		return job, false
	}
	if s.Users == nil {
		return job, false
	}
	contacts, err := s.Users.ContactsByIDs(ctx, []int64{stored.RequesterID})
	if err != nil {
		slog.WarnContext(ctx, "client request result email: applicant contact unavailable",
			"request_id", stored.ID, "error", err)
		return job, false
	}
	contact := contacts[stored.RequesterID]
	if contact.LoginEmail == "" {
		return job, false
	}
	job.Recipient = contact.LoginEmail
	job.Name = contact.Name
	return job, true
}

func (s RequestService) enqueueResult(job RequestNotificationJob) bool {
	if s.ResultNotifier == nil {
		return false
	}
	return s.ResultNotifier.EnqueueRequestResult(job)
}

// reviewError maps the repository's transaction outcomes to the request
// surface's typed errors.
func reviewError(err error) error {
	switch {
	case errors.Is(err, repository.ErrNotFound), errors.Is(err, repository.ErrInvalidArgument):
		return newError(ErrRequestNotFound, ErrRequestNotFound.Message, nil)
	case errors.Is(err, repository.ErrStateConflict):
		return newError(ErrRequestReviewed, ErrRequestReviewed.Message, nil)
	case errors.Is(err, repository.ErrRequesterIneligible):
		return newError(ErrRequesterIneligible, ErrRequesterIneligible.Message, nil)
	default:
		return newError(ErrInternal, "处理申请失败", err)
	}
}

func reviewErrorCode(err error) int {
	var typed *Error
	if errors.As(err, &typed) {
		return typed.Code
	}
	return ErrInternal.Code
}
