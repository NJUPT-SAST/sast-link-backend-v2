package adminclient

import (
	"context"
	"strconv"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/scope"
)

// Request-ticket audit actions follow the ticket convention, <kind>_request_<verb>:
// the applicant's carry no admin_ prefix, matching the other /user actions, and
// the reviewer's carry it like every console action.
const (
	actionSubmitRequest = "oauth_client_request_submit"
	actionClaimRequest  = "oauth_client_request_claim"
	actionApproveReview = "admin_oauth_client_request_approve"
	actionRejectReview  = "admin_oauth_client_request_reject"
	actionResendResult  = "oauth_client_request_resend_notification"

	// auditRequestResource is the audit_logs.resource for every request action.
	auditRequestResource = "oauth_client_request"
)

// requestResourceID names the request in the audit trail by its id: the
// applicant chooses the name, and an audit reader needs the row.
func requestResourceID(request *model.OAuthClientRequest) *string {
	if request == nil {
		return nil
	}
	rendered := strconv.FormatInt(request.ID, 10)
	return &rendered
}

// auditor is the registry service's audit writer, which already writes detached
// and handles the detail JSON; the request flow reuses it rather than keeping a
// second copy.
func (s RequestService) auditor() Service {
	return Service{Audit: s.Audit, ProtectedClientID: s.ProtectedClientID, Clock: s.Clock}
}

// auditSubmit records the applicant's submission; refusals included.
func (s RequestService) auditSubmit(ctx context.Context, input SubmitRequestInput, request *model.OAuthClientRequest, success bool, errCode int) {
	detail := map[string]any{
		"client_name": input.ClientName,
		"client_type": input.ClientType,
	}
	if scope.ContainsUser(input.Scopes) {
		detail["user_scope"] = true
	}
	s.auditor().audit(ctx, auditParams{
		AdminUserID:   input.RequesterID,
		ActorClientID: input.ActorClientID,
		Action:        actionSubmitRequest,
		Resource:      auditRequestResource,
		ResourceID:    requestResourceID(request),
		Success:       success,
		ErrCode:       errCode,
		ClientIP:      input.ClientIP,
		UserAgent:     input.UserAgent,
		Detail:        detail,
	})
}

// auditClaim records the applicant's secret claim. The secret itself is never
// written.
func (s RequestService) auditClaim(ctx context.Context, input ClaimRequestInput, request *model.OAuthClientRequest, success bool, errCode int) {
	s.auditor().audit(ctx, auditParams{
		AdminUserID:   input.RequesterID,
		ActorClientID: input.ActorClientID,
		Action:        actionClaimRequest,
		Resource:      auditRequestResource,
		ResourceID:    requestResourceID(request),
		Success:       success,
		ErrCode:       errCode,
		ClientIP:      input.ClientIP,
		UserAgent:     input.UserAgent,
	})
}

// auditReview records the reviewer's verdict attempt. The approval detail
// carries the granted scopes, so the trail says which capability the reviewer
// handed out; a rejection carries the reason.
func (s RequestService) auditReview(ctx context.Context, input ReviewRequestInput, request *model.OAuthClientRequest, approved bool, success bool, errCode int) {
	action := actionRejectReview
	if approved {
		action = actionApproveReview
	}
	detail := map[string]any{}
	if request != nil {
		detail["requester_user_id"] = request.RequesterID
		detail["client_name"] = request.ClientName
		detail["scopes"] = []string(request.Scopes)
		if request.RejectReason != "" {
			detail["reason"] = request.RejectReason
		}
	}
	s.auditor().audit(ctx, auditParams{
		AdminUserID:   input.AdminUserID,
		ActorClientID: input.ActorClientID,
		Action:        action,
		Resource:      auditRequestResource,
		ResourceID:    requestResourceID(request),
		Success:       success,
		ErrCode:       errCode,
		ClientIP:      input.ClientIP,
		UserAgent:     input.UserAgent,
		Detail:        detail,
	})
}

// auditApprovedClient writes the registry's own create row for the client an
// approval registered, so the trail shows who created it and through which
// request — approval does not route through CreateClient.
func (s RequestService) auditApprovedClient(ctx context.Context, input ReviewRequestInput, client *model.OAuthClient, request *model.OAuthClientRequest) {
	detail := map[string]any{
		"client_name":   client.ClientName,
		"client_type":   string(client.ClientType),
		"owner_user_id": client.OwnerUserID,
		"via":           "request",
		"request_id":    request.ID,
	}
	if scope.ContainsUser([]string(client.Scopes)) {
		detail["user_scope"] = true
	}
	s.auditor().audit(ctx, auditParams{
		AdminUserID:   input.AdminUserID,
		ActorClientID: input.ActorClientID,
		Action:        actionCreateClient,
		ResourceID:    &client.ClientID,
		Success:       true,
		ClientIP:      input.ClientIP,
		UserAgent:     input.UserAgent,
		Detail:        detail,
	})
}

// auditResend records a verdict-email resend: the request it concerns and
// whether the email made it into the queue.
// The outcome is part of the row: a resend that found no queue slot or no
// reachable applicant is a success as a request and a failure as a delivery, and
// the audit is where the two are told apart later.
func (s RequestService) auditResend(ctx context.Context, input ReviewRequestInput, request *model.OAuthClientRequest, success bool, errCode int, enqueued bool) {
	detail := map[string]any{"notify_enqueued": enqueued}
	if request != nil {
		detail["requester_user_id"] = request.RequesterID
		detail["client_name"] = request.ClientName
	}
	s.auditor().audit(ctx, auditParams{
		AdminUserID:   input.AdminUserID,
		ActorClientID: input.ActorClientID,
		Action:        actionResendResult,
		Resource:      auditRequestResource,
		ResourceID:    requestResourceID(request),
		Success:       success,
		ErrCode:       errCode,
		ClientIP:      input.ClientIP,
		UserAgent:     input.UserAgent,
		Detail:        detail,
	})
}
