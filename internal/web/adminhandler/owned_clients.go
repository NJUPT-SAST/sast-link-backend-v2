package adminhandler

import (
	"github.com/gin-gonic/gin"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/adminclient"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/middleware"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/response"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/webutil"
)

// OwnerGates are the middleware the owner surface (/user/oauth-clients) is
// mounted behind. Same shape as Gates, for the same reason: four
// interchangeable-looking handlers that a positional parameter would let a
// wiring slip transpose.
type OwnerGates struct {
	// RequireAuth authenticates the group through the user-surface gate
	// (RequireUserAuth), so the console session and any client holding a user
	// scope reach it.
	RequireAuth gin.HandlerFunc
	// RequireReadScope and RequireWriteScope bound what a user-scoped token may
	// do; no-ops for a console session.
	RequireReadScope  gin.HandlerFunc
	RequireWriteScope gin.HandlerFunc
	// RequireOwner admits exactly adminclient.OwnerRoles: a member who may not
	// hold a client may not reach the surface that manages one.
	RequireOwner gin.HandlerFunc
}

// RegisterOwnerRoutes mounts the owner surface: an owner lists and manages the
// registrations owner_user_id names, and nothing else. The handlers reuse the
// console's service methods with ExpectedOwner set, so the owner path shares every
// guard the console path runs and is confined to its own rows by the repository.
func RegisterOwnerRoutes(r gin.IRouter, h Handler, g OwnerGates) {
	if g.RequireAuth == nil || g.RequireReadScope == nil || g.RequireWriteScope == nil || g.RequireOwner == nil {
		panic("adminhandler: every gate in OwnerGates must be set")
	}
	// Same order as the admin group: the scope gate the route names, then the
	// role gate. Both read the principal RequireAuth set.
	owned := r.Group("/user/oauth-clients", g.RequireAuth)
	owned.GET("", g.RequireReadScope, g.RequireOwner, h.ListOwnedClients)
	owned.GET("/:id", g.RequireReadScope, g.RequireOwner, h.GetOwnedClient)
	owned.PUT("/:id", g.RequireWriteScope, g.RequireOwner, h.UpdateOwnedClient)
	owned.POST("/:id/rotate-secret", g.RequireWriteScope, g.RequireOwner, h.RotateOwnedClientSecret)
	owned.DELETE("/:id", g.RequireWriteScope, g.RequireOwner, h.DeleteOwnedClient)
}

// ListOwnedClients returns the caller's registrations.
func (h Handler) ListOwnedClients(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	clients, err := h.Clients.ListOwnedClients(c.Request.Context(), principal.UserID)
	if err != nil {
		response.Error(c, mapServiceError(err))
		return
	}
	dtos := make([]clientDTO, 0, len(clients))
	for _, client := range clients {
		dtos = append(dtos, mapClient(client))
	}
	response.Ok(c, clientListResponse{Clients: dtos})
}

// GetOwnedClient returns one of the caller's registrations.
func (h Handler) GetOwnedClient(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	clientPK, ok := web.ParsePositiveID(c.Param("id"))
	if !ok {
		response.Error(c, notFound())
		return
	}
	client, err := h.Clients.GetOwnedClient(c.Request.Context(), clientPK, principal.UserID)
	if err != nil {
		response.Error(c, mapServiceError(err))
		return
	}
	response.Ok(c, mapClient(*client))
}

// updateOwnedClientRequest is the subset of updateClientRequest an owner may
// send. scopes and owner_user_id have no field here, so the strict decoder
// refuses them before the service sees the request: a scope grant and an
// ownership change are console decisions, and the owner surface cannot even
// express them.
type updateOwnedClientRequest struct {
	ClientName   *string   `json:"client_name"`
	RedirectURIs *[]string `json:"redirect_uris"`
	IsActive     *bool     `json:"is_active"`
	GrantTypes   *[]string `json:"grant_types"`
}

// UpdateOwnedClient applies the owner's partial update. On a client holding a
// capability scope the service allows a rename only (checkProtected refuses the
// redirect_uris, checkOwnerSurface the active state and grant types).
func (h Handler) UpdateOwnedClient(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	clientPK, ok := web.ParsePositiveID(c.Param("id"))
	if !ok {
		// A non-numeric or non-positive segment names no client; the owner surface
		// answers 404 for anything it does not own, so this gets the same answer.
		response.Error(c, notFound())
		return
	}
	var req updateOwnedClientRequest
	if err := webutil.DecodeStrictJSON(c, &req); err != nil {
		response.Error(c, badRequest())
		return
	}
	owner := principal.UserID
	result, err := h.Clients.UpdateClient(c.Request.Context(), adminclient.UpdateClientInput{
		ClientPK:      clientPK,
		ClientName:    req.ClientName,
		RedirectURIs:  req.RedirectURIs,
		IsActive:      req.IsActive,
		GrantTypes:    req.GrantTypes,
		AdminUserID:   principal.UserID,
		ExpectedOwner: &owner,
		ActorClientID: principal.ClientID,
		ClientIP:      c.ClientIP(),
		UserAgent:     c.Request.UserAgent(),
	})
	if err != nil {
		response.Error(c, mapServiceError(err))
		return
	}
	message := "客户端信息更新成功"
	if result.RevokedTokens > 0 {
		message = "客户端信息更新成功，已撤销该客户端的全部 Token"
	}
	response.Ok(c, messageResponse{Message: message})
}

// RotateOwnedClientSecret reissues the secret of the caller's confidential
// client. Returned once, never retrievable again, so the response carries
// Cache-Control: no-store for the same reason CreateClient does.
func (h Handler) RotateOwnedClientSecret(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	clientPK, ok := web.ParsePositiveID(c.Param("id"))
	if !ok {
		response.Error(c, notFound())
		return
	}
	owner := principal.UserID
	result, err := h.Clients.RotateClientSecret(c.Request.Context(), adminclient.RotateClientSecretInput{
		ClientPK:      clientPK,
		ExpectedOwner: &owner,
		AdminUserID:   principal.UserID,
		ActorClientID: principal.ClientID,
		ClientIP:      c.ClientIP(),
		UserAgent:     c.Request.UserAgent(),
	})
	if err != nil {
		response.Error(c, mapServiceError(err))
		return
	}
	c.Header("Cache-Control", "no-store")
	response.Ok(c, rotatedClientSecretDTO{ClientID: clientPK, ClientSecret: result.ClientSecret})
}

// DeleteOwnedClient removes the caller's registration together with every token
// it issued, through the same transaction the console delete runs.
func (h Handler) DeleteOwnedClient(c *gin.Context) {
	principal, ok := middleware.PrincipalFrom(c)
	if !ok {
		response.Error(c, internalError())
		return
	}
	clientPK, ok := web.ParsePositiveID(c.Param("id"))
	if !ok {
		response.Error(c, notFound())
		return
	}
	owner := principal.UserID
	result, err := h.Clients.DeleteClient(c.Request.Context(), adminclient.DeleteClientInput{
		ClientPK:      clientPK,
		ExpectedOwner: &owner,
		AdminUserID:   principal.UserID,
		ActorClientID: principal.ClientID,
		ClientIP:      c.ClientIP(),
		UserAgent:     c.Request.UserAgent(),
	})
	if err != nil {
		response.Error(c, mapServiceError(err))
		return
	}
	message := "客户端已删除"
	if result.RevokedTokens > 0 {
		message = "客户端已删除，已撤销该客户端的全部 Token"
	}
	response.Ok(c, messageResponse{Message: message})
}
