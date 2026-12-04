// Package clientrequesthandler exposes the OAuth client registration request
// flow over HTTP: the applicant's surface under /user and the reviewer's queue
// under /admin.
package clientrequesthandler

import (
	"context"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/errcode"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/adminclient"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/middleware"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/response"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/webutil"
)

// RequestService is the request flow this handler exposes.
type RequestService interface {
	SubmitRequest(ctx context.Context, input adminclient.SubmitRequestInput) (*adminclient.Request, error)
	ListMyRequests(ctx context.Context, requester int64) ([]adminclient.Request, error)
	GetMyRequest(ctx context.Context, requestID, requester int64) (*adminclient.Request, error)
	ClaimSecret(ctx context.Context, input adminclient.ClaimRequestInput) (*adminclient.ClaimResult, error)
	ListRequests(ctx context.Context, filter adminclient.RequestQueueFilter) (*adminclient.RequestPage, error)
	GetRequest(ctx context.Context, requestID int64) (*adminclient.Request, error)
	ApproveRequest(ctx context.Context, input adminclient.ReviewRequestInput) (*adminclient.ApproveResult, error)
	RejectRequest(ctx context.Context, input adminclient.ReviewRequestInput) (*adminclient.RejectResult, error)
	ResendRequestNotification(ctx context.Context, input adminclient.ReviewRequestInput) (*adminclient.ReviewResult, error)
}

// Handler serves both surfaces of the request flow.
type Handler struct {
	Requests RequestService
}

// UserGates are the middleware the applicant's routes are mounted behind. A
// struct for the same reason adminhandler.Gates is: the gates are
// interchangeable-looking handlers a positional parameter would let a wiring
// slip transpose.
type UserGates struct {
	// RequireAuth authenticates through the user-surface gate (RequireUserAuth).
	RequireAuth gin.HandlerFunc
	// RequireReadScope and RequireWriteScope bound what a user-scoped token may
	// do; no-ops for a console session.
	RequireReadScope  gin.HandlerFunc
	RequireWriteScope gin.HandlerFunc
	// RequireApplicant admits exactly adminclient.OwnerRoles: whoever may hold a
	// client may ask for one, and nobody else.
	RequireApplicant gin.HandlerFunc
}

// AdminGates mirror adminhandler.Gates for the reviewer's queue.
type AdminGates struct {
	RequireAuth       gin.HandlerFunc
	RequireReadScope  gin.HandlerFunc
	RequireWriteScope gin.HandlerFunc
	RequireAdmin      gin.HandlerFunc
}

// RegisterUserRoutes mounts the applicant's surface.
func RegisterUserRoutes(r gin.IRouter, h Handler, g UserGates) {
	if g.RequireAuth == nil || g.RequireReadScope == nil || g.RequireWriteScope == nil || g.RequireApplicant == nil {
		panic("clientrequesthandler: every gate in UserGates must be set")
	}
	mine := r.Group("/user/oauth-client-requests", g.RequireAuth)
	mine.POST("", g.RequireWriteScope, g.RequireApplicant, h.Submit)
	mine.GET("", g.RequireReadScope, g.RequireApplicant, h.ListMine)
	mine.GET("/:id", g.RequireReadScope, g.RequireApplicant, h.GetMine)
	mine.POST("/:id/claim", g.RequireWriteScope, g.RequireApplicant, h.Claim)
}

// RegisterAdminRoutes mounts the reviewer's queue. Admin-only like the alumni
// queue: a request names an applicant and what they want to integrate, which is
// not a directory view.
func RegisterAdminRoutes(r gin.IRouter, h Handler, g AdminGates) {
	if g.RequireAuth == nil || g.RequireReadScope == nil || g.RequireWriteScope == nil || g.RequireAdmin == nil {
		panic("clientrequesthandler: every gate in AdminGates must be set")
	}
	queue := r.Group("/admin/oauth-client-requests", g.RequireAuth)
	queue.GET("", g.RequireReadScope, g.RequireAdmin, h.List)
	queue.GET("/:id", g.RequireReadScope, g.RequireAdmin, h.Get)
	queue.POST("/:id/approve", g.RequireWriteScope, g.RequireAdmin, h.Approve)
	queue.POST("/:id/reject", g.RequireWriteScope, g.RequireAdmin, h.Reject)
	queue.POST("/:id/resend-notification", g.RequireWriteScope, g.RequireAdmin, h.ResendNotification)
}

// submitRequest is an application. There is no client_id, owner_user_id or
// status field: the registration is created only on approval, with the
// applicant as owner, and the strict decoder refuses any attempt to supply one.
type submitRequest struct {
	ClientName   string   `json:"client_name" binding:"required"`
	Description  string   `json:"description"`
	ClientType   string   `json:"client_type" binding:"required"`
	RedirectURIs []string `json:"redirect_uris" binding:"required,min=1"`
	GrantTypes   []string `json:"grant_types" binding:"required,min=1"`
	Scopes       []string `json:"scopes" binding:"required,min=1"`
}

// Submit records an application.
func (h Handler) Submit(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	var req submitRequest
	if err := webutil.DecodeStrictJSON(c, &req); err != nil {
		response.Error(c, badRequest())
		return
	}
	created, err := h.Requests.SubmitRequest(c.Request.Context(), adminclient.SubmitRequestInput{
		ClientName:    req.ClientName,
		Description:   req.Description,
		ClientType:    req.ClientType,
		RedirectURIs:  req.RedirectURIs,
		GrantTypes:    req.GrantTypes,
		Scopes:        req.Scopes,
		RequesterID:   principal.UserID,
		ActorClientID: principal.ClientID,
		ClientIP:      c.ClientIP(),
		UserAgent:     c.Request.UserAgent(),
	})
	if err != nil {
		respond(c, err)
		return
	}
	response.Created(c, mapRequest(*created))
}

// ListMine returns the applicant's own requests.
func (h Handler) ListMine(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	mine, err := h.Requests.ListMyRequests(c.Request.Context(), principal.UserID)
	if err != nil {
		respond(c, err)
		return
	}
	response.Ok(c, requestListResponse{Requests: mapRequests(mine)})
}

// GetMine returns one of the applicant's own requests.
func (h Handler) GetMine(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	id, ok := web.ParsePositiveID(c.Param("id"))
	if !ok {
		respond(c, adminclient.ErrRequestNotFound)
		return
	}
	got, err := h.Requests.GetMyRequest(c.Request.Context(), id, principal.UserID)
	if err != nil {
		respond(c, err)
		return
	}
	response.Ok(c, mapRequest(*got))
}

// Claim generates and returns the approved confidential client's secret, once.
// no-store keeps the one-time plaintext out of any cache.
func (h Handler) Claim(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	id, ok := web.ParsePositiveID(c.Param("id"))
	if !ok {
		respond(c, adminclient.ErrRequestNotFound)
		return
	}
	claimed, err := h.Requests.ClaimSecret(c.Request.Context(), adminclient.ClaimRequestInput{
		RequestID:     id,
		RequesterID:   principal.UserID,
		ActorClientID: principal.ClientID,
		ClientIP:      c.ClientIP(),
		UserAgent:     c.Request.UserAgent(),
	})
	if err != nil {
		respond(c, err)
		return
	}
	c.Header("Cache-Control", "no-store")
	response.Ok(c, claimResponse{ClientID: claimed.ClientID, ClientSecret: claimed.ClientSecret})
}

// List returns one page of the reviewer's queue.
func (h Handler) List(c *gin.Context) {
	page, pageSize, err := web.ParsePaging(c)
	if err != nil {
		response.Error(c, badRequest())
		return
	}
	filter := adminclient.RequestQueueFilter{Page: page, PageSize: pageSize}
	notified, err := webutil.ParseOptionalBool(c.Query("notified"))
	if err != nil {
		response.Error(c, badRequest())
		return
	}
	filter.Notified = notified
	if raw := c.Query("status"); raw != "" {
		status := model.OAuthClientRequestStatus(raw)
		if !status.Valid() {
			// A misspelt status must not read as "no filter", which would return
			// the opposite of what was asked.
			response.Error(c, badRequest())
			return
		}
		filter.Status = &status
	}
	result, err := h.Requests.ListRequests(c.Request.Context(), filter)
	if err != nil {
		respond(c, err)
		return
	}
	response.Ok(c, requestPageResponse{
		requestListResponse: requestListResponse{Requests: mapRequests(result.Requests)},
		Total:               result.Total,
		Page:                result.Page,
		PageSize:            result.PageSize,
	})
}

// Get returns one request for the reviewer.
func (h Handler) Get(c *gin.Context) {
	id, ok := web.ParsePositiveID(c.Param("id"))
	if !ok {
		respond(c, adminclient.ErrRequestNotFound)
		return
	}
	got, err := h.Requests.GetRequest(c.Request.Context(), id)
	if err != nil {
		respond(c, err)
		return
	}
	response.Ok(c, mapRequest(*got))
}

// Approve registers the requested client with the applicant as owner and
// records the verdict. The response carries no secret: a confidential client's
// is generated when the applicant claims it.
func (h Handler) Approve(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	id, ok := web.ParsePositiveID(c.Param("id"))
	if !ok {
		respond(c, adminclient.ErrRequestNotFound)
		return
	}
	result, err := h.Requests.ApproveRequest(c.Request.Context(), adminclient.ReviewRequestInput{
		RequestID:     id,
		AdminUserID:   principal.UserID,
		ActorClientID: principal.ClientID,
		ClientIP:      c.ClientIP(),
		UserAgent:     c.Request.UserAgent(),
	})
	if err != nil {
		respond(c, err)
		return
	}
	response.Created(c, verdictResponse{requestDTO: mapRequest(result.Request), NotifyEnqueued: result.NotifyEnqueued})
}

// rejectRequest carries the mandatory reason.
type rejectRequest struct {
	RejectReason string `json:"reject_reason" binding:"required"`
}

// Reject records a rejection; the reason is the applicant's only account of
// what to change.
func (h Handler) Reject(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	id, ok := web.ParsePositiveID(c.Param("id"))
	if !ok {
		respond(c, adminclient.ErrRequestNotFound)
		return
	}
	var req rejectRequest
	if err := webutil.DecodeStrictJSON(c, &req); err != nil {
		response.Error(c, badRequest())
		return
	}
	rejected, err := h.Requests.RejectRequest(c.Request.Context(), adminclient.ReviewRequestInput{
		RequestID:     id,
		RejectReason:  req.RejectReason,
		AdminUserID:   principal.UserID,
		ActorClientID: principal.ClientID,
		ClientIP:      c.ClientIP(),
		UserAgent:     c.Request.UserAgent(),
	})
	if err != nil {
		respond(c, err)
		return
	}
	response.Ok(c, verdictResponse{requestDTO: mapRequest(rejected.Request), NotifyEnqueued: rejected.NotifyEnqueued})
}

// ResendNotification re-queues the verdict email for a reviewed request, for
// the applicant the console shows was never reached.
func (h Handler) ResendNotification(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	id, ok := web.ParsePositiveID(c.Param("id"))
	if !ok {
		respond(c, adminclient.ErrRequestNotFound)
		return
	}
	result, err := h.Requests.ResendRequestNotification(c.Request.Context(), adminclient.ReviewRequestInput{
		RequestID:     id,
		AdminUserID:   principal.UserID,
		ActorClientID: principal.ClientID,
		ClientIP:      c.ClientIP(),
		UserAgent:     c.Request.UserAgent(),
	})
	if err != nil {
		respond(c, err)
		return
	}
	response.Ok(c, notifyResponse{NotifyEnqueued: result.NotifyEnqueued})
}

// respond maps a service error to the envelope. The request surface has its own
// outcomes beyond the registry's (422 verdict conflicts, 429 throttle), so it
// does not reuse the console's client-error mapping.
func respond(c *gin.Context, err error) {
	typed, ok := err.(*adminclient.Error)
	if !ok {
		response.Error(c, internalError())
		return
	}
	status := http.StatusInternalServerError
	switch typed.Kind {
	case adminclient.KindInvalidInput:
		status = http.StatusBadRequest
	case adminclient.KindNotFound, adminclient.KindOwnerNotFound:
		status = http.StatusNotFound
	case adminclient.KindStateConflict:
		// 422: the request exists and is well formed, the transition is refused.
		status = http.StatusUnprocessableEntity
	case adminclient.KindRateLimited:
		status = http.StatusTooManyRequests
	case adminclient.KindProtected:
		status = http.StatusForbidden
	case adminclient.KindInternal:
	}
	code := typed.Code
	if code == 0 {
		code = errcode.CodeInternal
	}
	response.Error(c, &response.BusinessError{
		HTTPStatus: status, Code: code, Message: typed.Message, RetryAfter: typed.RetryAfter,
	})
}

func internalError() error { return webutil.InternalError() }

func badRequest() error { return webutil.BadRequest() }
