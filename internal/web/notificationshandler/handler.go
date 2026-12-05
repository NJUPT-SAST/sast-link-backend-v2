// Package notificationshandler exposes an administrator's notification
// preference over HTTP: whether to receive the new-ticket email, and at which
// of the account's verified mailboxes.
package notificationshandler

import (
	"context"
	"errors"
	"net/http"

	"github.com/gin-gonic/gin"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/errcode"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/scope"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/notificationsettings"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/middleware"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/response"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/webutil"
)

// Service is the use-case surface this handler drives.
type Service interface {
	Status(ctx context.Context, userID int64) (*notificationsettings.Status, error)
	Update(ctx context.Context, input notificationsettings.UpdateInput) (*notificationsettings.Status, error)
}

// Handler serves the preference endpoints.
type Handler struct {
	Service Service
}

// Gates are the middleware the routes are mounted behind. A struct rather than
// positional parameters, for the reason adminhandler.Gates gives: a transposed
// pair would compile into a route gated by the wrong permission.
type Gates struct {
	// RequireAuth authenticates through the user-surface gate (RequireUserAuth).
	RequireAuth gin.HandlerFunc
	// RequireReadScope and RequireWriteScope bound what a user-scoped token may
	// do; no-ops for a console session.
	RequireReadScope  gin.HandlerFunc
	RequireWriteScope gin.HandlerFunc
	// RequireAdmin admits administrators only: the 工单 queue the notice is
	// about is admin-only, so the preference is too.
	RequireAdmin gin.HandlerFunc
}

// ReadScopes is the scope a delegated token must hold to read the preference,
// matching the other /user read routes.
var ReadScopes = []string{scope.UserRead, scope.UserWrite}

// WriteScopes is the scope a delegated token must hold to change it, matching
// the other /user write routes.
var WriteScopes = []string{scope.UserWrite}

func RegisterRoutes(r gin.IRouter, h Handler, g Gates) {
	// Panic at boot rather than serve an ungated route: gin would mount a nil
	// middleware and panic on the first request instead.
	if g.RequireAuth == nil || g.RequireReadScope == nil || g.RequireWriteScope == nil || g.RequireAdmin == nil {
		panic("notificationshandler: every gate in Gates must be set")
	}
	settings := r.Group("/user/notification-settings", g.RequireAuth, g.RequireAdmin)
	settings.GET("", g.RequireReadScope, h.Status)
	settings.PUT("", g.RequireWriteScope, h.Update)
}

// statusDTO is the preference as the console reads it.
type statusDTO struct {
	TicketCreated  bool     `json:"ticket_created"`
	Email          string   `json:"email"`
	EligibleEmails []string `json:"eligible_emails"`
}

// updateRequest is a change. TicketCreated is a pointer so an absent field is
// a 400 rather than a silent "off": a client that forgets the field must not
// disable the notice by omission.
type updateRequest struct {
	TicketCreated *bool  `json:"ticket_created"`
	Email         string `json:"email"`
}

func toDTO(status *notificationsettings.Status) statusDTO {
	eligible := status.EligibleEmails
	if eligible == nil {
		// Always an array, never null: the console maps it straight onto a list.
		eligible = []string{}
	}
	return statusDTO{TicketCreated: status.TicketCreated, Email: status.Email, EligibleEmails: eligible}
}

// Status answers GET /user/notification-settings.
func (h Handler) Status(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	status, err := h.Service.Status(c.Request.Context(), principal.UserID)
	if err != nil {
		response.Error(c, mapServiceError(err))
		return
	}
	response.Ok(c, toDTO(status))
}

// Update changes the caller's preference.
func (h Handler) Update(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	var req updateRequest
	if err := webutil.DecodeStrictJSON(c, &req); err != nil || req.TicketCreated == nil {
		response.Error(c, badRequest())
		return
	}
	status, err := h.Service.Update(c.Request.Context(), notificationsettings.UpdateInput{
		UserID:        principal.UserID,
		TicketCreated: *req.TicketCreated,
		Email:         req.Email,
		ActorClientID: principal.ClientID,
		ClientIP:      c.ClientIP(),
		UserAgent:     c.Request.UserAgent(),
	})
	if err != nil {
		response.Error(c, mapServiceError(err))
		return
	}
	response.Ok(c, toDTO(status))
}

// mapServiceError translates a service error into the envelope. The one
// refusable input — a mailbox outside the eligible list — is a 400 carrying the
// service's literal message; everything else is a 500 with the generic text,
// since its cause is a storage failure the caller can do nothing about.
func mapServiceError(err error) error {
	var serviceErr *notificationsettings.Error
	if !errors.As(err, &serviceErr) {
		return internalError()
	}
	if serviceErr.Kind == notificationsettings.KindInvalidInput {
		return &response.BusinessError{
			HTTPStatus: http.StatusBadRequest,
			Code:       errcode.CodeBadRequest,
			Message:    serviceErr.Message,
		}
	}
	return internalError()
}

func internalError() error {
	return webutil.InternalError()
}

func badRequest() error {
	return webutil.BadRequest()
}
