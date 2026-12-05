package adminclient

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/auth"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/metrics"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/scope"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/ticketnotify"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/validate"
)

// validateDescription bounds the one field the request has that the console
// registration does not. Paragraph breaks and tabs are allowed, so they are
// stripped on a copy before the shared control-character test runs — the same
// test every other text field goes through, not a local copy of it.
func validateDescription(description string) (string, error) {
	trimmed := strings.TrimSpace(description)
	if utf8.RuneCountInString(trimmed) > maxDescriptionLength {
		return "", newError(ErrInvalidInput, "description 长度超出限制", nil)
	}
	flow := strings.NewReplacer("\r", "", "\n", "", "\t", "").Replace(trimmed)
	if validate.HasControlCharacter(flow) {
		return "", newError(ErrInvalidInput, "description 含非法字符", nil)
	}
	return trimmed, nil
}

// validateRequestScopes runs the shared scope gate and then the one rule the
// request surface adds: the admin scopes are the operator's to grant, never an
// applicant's to ask for. The user scopes may be asked for — they carry no
// client-type constraint and only ever act on the subject's own record — and
// approval, performed by the console, is the grant.
func validateRequestScopes(scopes []string) ([]string, error) {
	normalized, err := scope.Normalize(scopes)
	if err != nil {
		return nil, newError(ErrInvalidInput, "scopes 非法，必须包含 openid 且仅含受支持的值", err)
	}
	if scope.ContainsAdmin(normalized) {
		return nil, newError(ErrInvalidInput, "admin scope 不能通过申请授予，请在控制台直接注册", nil)
	}
	return normalized, nil
}

// assembleRequest validates the submission with the registry's own validators and
// builds the row. Called again at approval on the stored snapshot, so the two
// paths cannot drift.
func assembleRequest(clientName, description, clientType string, redirectURIs, grantTypes, scopes []string, requester int64) (*model.OAuthClientRequest, error) {
	name, err := validateClientName(clientName)
	if err != nil {
		return nil, err
	}
	notes, err := validateDescription(description)
	if err != nil {
		return nil, err
	}
	kind, err := validateClientType(clientType)
	if err != nil {
		return nil, err
	}
	uris, err := validateRedirectURIs(redirectURIs)
	if err != nil {
		return nil, err
	}
	grants, err := validateGrantTypes(grantTypes)
	if err != nil {
		return nil, err
	}
	requested, err := validateRequestScopes(scopes)
	if err != nil {
		return nil, err
	}
	return &model.OAuthClientRequest{
		RequesterID:  requester,
		ClientName:   name,
		Description:  notes,
		ClientType:   kind,
		RedirectURIs: uris,
		GrantTypes:   grants,
		Scopes:       model.StringArray(requested),
		Status:       model.OAuthClientRequestStatusPending,
	}, nil
}

func (s RequestService) now() time.Time {
	if s.Clock != nil {
		return s.Clock.Now().UTC()
	}
	return auth.SystemClock.Now().UTC()
}

func (s RequestService) newClientID() (string, error) {
	if s.NewClientID != nil {
		return s.NewClientID()
	}
	return newClientID()
}

func (s RequestService) maxPending() int64 {
	if s.MaxPendingPerRequester > 0 {
		return s.MaxPendingPerRequester
	}
	return defaultMaxPendingPerRequester
}

// SubmitRequest records an application. Throttled per applicant and capped on
// open requests, so a member cannot fill the reviewer's queue; the cap is
// counted after the limiter so the two bounds compound rather than race.
func (s RequestService) SubmitRequest(ctx context.Context, input SubmitRequestInput) (*Request, error) {
	if s.Requests == nil {
		return nil, newError(ErrInternal, "申请仓储未配置", nil)
	}
	subject := strconv.FormatInt(input.RequesterID, 10)
	if err := s.allowSubmit(ctx, subject); err != nil {
		return nil, err
	}
	request, err := assembleRequest(input.ClientName, input.Description, input.ClientType,
		input.RedirectURIs, input.GrantTypes, input.Scopes, input.RequesterID)
	if err != nil {
		s.auditSubmit(ctx, input, nil, false, errorCode(err))
		return nil, err
	}
	request.ClientIP = input.ClientIP
	pending, err := s.Requests.CountPendingByRequester(ctx, input.RequesterID)
	if err != nil {
		s.auditSubmit(ctx, input, nil, false, ErrInternal.Code)
		return nil, newError(ErrInternal, "查询待处理申请失败", err)
	}
	if pending >= s.maxPending() {
		s.auditSubmit(ctx, input, nil, false, ErrPendingRequestsLimit.Code)
		return nil, newError(ErrPendingRequestsLimit, ErrPendingRequestsLimit.Message, nil)
	}
	if err := s.Requests.Create(ctx, request); err != nil {
		s.auditSubmit(ctx, input, nil, false, ErrInternal.Code)
		return nil, newError(ErrInternal, "创建申请失败", err)
	}
	s.auditSubmit(ctx, input, request, true, 0)
	s.notifyTicketCreated(ctx, request)
	result := toRequest(request, nil)
	return &result, nil
}

// notifyTicketCreated tells the subscribed administrators an application has
// landed. Best-effort and after the insert: a name lookup that fails still sends
// the notice, naming the applicant by id — the ticket is in the queue either way.
func (s RequestService) notifyTicketCreated(ctx context.Context, request *model.OAuthClientRequest) {
	if s.Notifier == nil {
		return
	}
	applicant := fmt.Sprintf("用户 #%d", request.RequesterID)
	if s.Users != nil {
		contacts, err := s.Users.ContactsByIDs(ctx, []int64{request.RequesterID})
		if err != nil {
			slog.WarnContext(ctx, "client request notice: applicant name unavailable", "error", err)
		} else if name := contacts[request.RequesterID].Name; name != "" {
			applicant = name
		}
	}
	submittedAt := request.CreatedAt
	if submittedAt.IsZero() {
		submittedAt = s.now()
	}
	if !s.Notifier.EnqueueTicketCreated(ticketnotify.Job{
		Kind:        ticketnotify.KindClientRequest,
		Applicant:   applicant,
		Detail:      request.ClientName,
		SubmittedAt: submittedAt,
	}) {
		slog.WarnContext(ctx, "ticket notice dropped: queue full", "request_id", request.ID)
	}
}

// allowSubmit applies the per-applicant throttle. Fail-open: the limiter is a
// convenience bound on queue flooding, not a security gate, so an outage is
// logged and the submission proceeds under the pending cap.
func (s RequestService) allowSubmit(ctx context.Context, subject string) error {
	if s.Limiter == nil {
		return nil
	}
	decision, err := s.Limiter.Allow(ctx, submitLimiterEndpoint, subject)
	if err != nil {
		// Counted like every other fail-open limiter, so the metric that says
		// "guards silently not enforcing" has no blind spot here.
		metrics.RedisFailOpen(metrics.FailOpenRateLimit)
		slog.WarnContext(ctx, "client request submit limiter unavailable; allowing", "error", err)
		return nil
	}
	if decision.Allowed {
		return nil
	}
	return &Error{Kind: KindRateLimited, Code: ErrRateLimited.Code, Message: ErrRateLimited.Message, RetryAfter: decision.RetryAfter}
}

// ListMyRequests returns the applicant's own requests with their clients' public
// identifiers resolved.
func (s RequestService) ListMyRequests(ctx context.Context, requester int64) ([]Request, error) {
	if s.Requests == nil {
		return nil, newError(ErrInternal, "申请仓储未配置", nil)
	}
	stored, err := s.Requests.ListByRequester(ctx, requester)
	if err != nil {
		return nil, newError(ErrInternal, "查询申请失败", err)
	}
	return s.toRequests(ctx, stored)
}

// GetMyRequest returns one of the applicant's requests; someone else's is
// indistinguishable from a missing one.
func (s RequestService) GetMyRequest(ctx context.Context, requestID, requester int64) (*Request, error) {
	if s.Requests == nil {
		return nil, newError(ErrInternal, "申请仓储未配置", nil)
	}
	stored, err := s.Requests.GetOwnedByRequester(ctx, requestID, requester)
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

// toRequests resolves each approved request's client_id. A deleted client
// leaves the pointer nil, which the applicant reads as "registered, then
// removed".
func (s RequestService) toRequests(ctx context.Context, stored []model.OAuthClientRequest) ([]Request, error) {
	ids := make(map[int64]string)
	for _, request := range stored {
		if request.CreatedClientPK != nil {
			ids[*request.CreatedClientPK] = ""
		}
	}
	if len(ids) > 0 {
		if s.Clients == nil {
			return nil, newError(ErrInternal, "客户端仓储未配置", nil)
		}
		clients, err := s.Clients.List(ctx)
		if err != nil {
			return nil, newError(ErrInternal, "查询 OAuth 客户端失败", err)
		}
		for _, client := range clients {
			if _, wanted := ids[client.ID]; wanted {
				ids[client.ID] = client.ClientID
			}
		}
	}
	result := make([]Request, 0, len(stored))
	for i := range stored {
		var clientID *string
		if pk := stored[i].CreatedClientPK; pk != nil {
			if id, ok := ids[*pk]; ok && id != "" {
				clientID = &id
			}
		}
		result = append(result, toRequest(&stored[i], clientID))
	}
	return result, nil
}
