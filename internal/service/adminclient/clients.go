package adminclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/scope"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/shared"
)

// newClientID generates a public client identifier server-side; accepting one from
// the request would let a caller register under the built-in first-party client's
// id, which the internal API's azp gate pins to.
func newClientID() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", fmt.Errorf("generate client ID: %w", err)
	}
	return hex.EncodeToString(raw), nil
}

// ListClients returns every registration, disabled ones included.
func (s Service) ListClients(ctx context.Context) ([]Client, error) {
	if s.Clients == nil {
		return nil, newError(ErrInternal, "客户端仓储未配置", nil)
	}
	stored, err := s.Clients.List(ctx)
	if err != nil {
		return nil, newError(ErrInternal, "查询 OAuth 客户端失败", err)
	}
	clients := make([]Client, 0, len(stored))
	for i := range stored {
		clients = append(clients, toClient(&stored[i]))
	}
	return clients, nil
}

// ListOwnedClients returns the registrations an owner is responsible for, disabled
// ones included. It is the owner surface's list: nothing outside owner's rows is
// visible through it.
func (s Service) ListOwnedClients(ctx context.Context, owner int64) ([]Client, error) {
	if s.Clients == nil {
		return nil, newError(ErrInternal, "客户端仓储未配置", nil)
	}
	stored, err := s.Clients.ListByOwner(ctx, owner)
	if err != nil {
		return nil, newError(ErrInternal, "查询 OAuth 客户端失败", err)
	}
	clients := make([]Client, 0, len(stored))
	for i := range stored {
		clients = append(clients, toClient(&stored[i]))
	}
	return clients, nil
}

// GetOwnedClient resolves one of the owner's registrations.
func (s Service) GetOwnedClient(ctx context.Context, id, owner int64) (*Client, error) {
	if s.Clients == nil {
		return nil, newError(ErrInternal, "客户端仓储未配置", nil)
	}
	if id <= 0 {
		return nil, newError(ErrNotFound, "OAuth 客户端不存在", nil)
	}
	stored, err := s.Clients.FindOwnedByID(ctx, id, owner)
	if errors.Is(err, repository.ErrNotFound) || errors.Is(err, repository.ErrInvalidArgument) {
		// Not owned reads exactly like not found.
		return nil, newError(ErrNotFound, "OAuth 客户端不存在", nil)
	}
	if err != nil {
		return nil, newError(ErrInternal, "查询 OAuth 客户端失败", err)
	}
	client := toClient(stored)
	return &client, nil
}

// CountClients returns the registry counts for the console overview: two
// integers via one aggregate, instead of decoding every registration whole.
func (s Service) CountClients(ctx context.Context) (repository.ClientCountSummary, error) {
	if s.Clients == nil {
		return repository.ClientCountSummary{}, newError(ErrInternal, "客户端仓储未配置", nil)
	}
	summary, err := s.Clients.CountClients(ctx)
	if err != nil {
		return repository.ClientCountSummary{}, newError(ErrInternal, "查询 OAuth 客户端统计失败", err)
	}
	return summary, nil
}

// CreateClient registers a new OAuth client. A third_party client gets a generated
// secret returned exactly once, only its hash persisted; a first_party client is
// public with no secret. PKCE is required of both — the secret is an additional
// client-authentication factor, not an alternative to it.
func (s Service) CreateClient(ctx context.Context, input CreateClientInput) (*CreateClientResult, error) {
	if s.Clients == nil {
		return nil, newError(ErrInternal, "客户端仓储未配置", nil)
	}
	client, secret, err := s.buildClient(ctx, input)
	if err != nil {
		s.auditCreate(ctx, input, nil, false, errorCode(err), 0)
		return nil, err
	}
	// The audit records the owner that was set, the acting administrator included,
	// rather than only the one the request named.
	input.OwnerUserID = client.OwnerUserID
	if err := s.Clients.Create(ctx, client); err != nil {
		// client_id is random, so a unique violation here is a genuine fault to retry,
		// not a caller-visible conflict.
		s.auditCreate(ctx, input, &client.ClientID, false, ErrInternal.Code, 0)
		return nil, newError(ErrInternal, "创建 OAuth 客户端失败", err)
	}
	s.auditCreate(ctx, input, &client.ClientID, true, 0, 0)
	return &CreateClientResult{Client: toClient(client), ClientSecret: secret}, nil
}

// buildClient validates the input and assembles the row to insert.
func (s Service) buildClient(ctx context.Context, input CreateClientInput) (*model.OAuthClient, string, error) {
	name, err := validateClientName(input.ClientName)
	if err != nil {
		return nil, "", err
	}
	clientType, err := validateClientType(input.ClientType)
	if err != nil {
		return nil, "", err
	}
	redirectURIs, err := validateRedirectURIs(input.RedirectURIs)
	if err != nil {
		return nil, "", err
	}
	grantTypes, err := validateGrantTypes(input.GrantTypes)
	if err != nil {
		return nil, "", err
	}
	// Normalized through the same gate /oauth/authorize uses, so a registration cannot
	// hold a scope set the authorize endpoint would reject.
	scopes, err := scope.Normalize(input.Scopes)
	if err != nil {
		return nil, "", newError(ErrInvalidInput, "scopes 非法，必须包含 openid 且仅含受支持的值", err)
	}
	// Granting a capability scope at registration is allowed only under the same
	// conditions an update must satisfy; the capability rules live here, not in
	// scope.Normalize.
	if grantErr := s.checkCapabilityScopeGrant(capabilityScopeGrant{
		scopes:              scopes,
		clientType:          clientType,
		actorClientID:       input.ActorClientID,
		redirectURIsChanged: false,
	}); grantErr != nil {
		return nil, "", grantErr
	}
	// The owner defaults to the acting administrator; a named owner is checked
	// the same way, so the stored row never names someone who may not hold a
	// client.
	owner := input.AdminUserID
	if input.OwnerUserID != nil {
		owner = *input.OwnerUserID
	}
	if ownerErr := s.validateOwner(ctx, owner); ownerErr != nil {
		return nil, "", ownerErr
	}
	clientID, err := s.newClientID()
	if err != nil {
		return nil, "", newError(ErrInternal, "生成 client_id 失败", err)
	}
	active := true
	client := &model.OAuthClient{
		ClientID:     clientID,
		ClientName:   name,
		ClientType:   clientType,
		RedirectURIs: redirectURIs,
		GrantTypes:   grantTypes,
		Scopes:       model.StringArray(scopes),
		IsActive:     &active,
		OwnerUserID:  &owner,
	}
	if clientType != model.ClientTypeThirdParty {
		return client, "", nil
	}
	secret, hash, err := s.Secrets.NewClientSecret()
	if err != nil {
		return nil, "", newError(ErrInternal, "生成 client_secret 失败", err)
	}
	client.ClientSecretHash = &hash
	return client, secret, nil
}

// capabilityScopeGrant is the merged state a capability-scope guard decides on: what
// the registration would look like after this request, not what the request happens
// to mention. A struct keeps the guard reusable across create and update.
type capabilityScopeGrant struct {
	// scopes is post-merge: for an update, the submitted value when present and
	// the stored one otherwise.
	scopes []string
	// storedScopes is the row's scope set before the request; nil on a create or an
	// approval, where nothing is stored yet. Together with scopes it tells a grant
	// from a row that already carried the scope.
	storedScopes []string
	// clientType is the stored type on update; client_type can only come from the
	// row, since UpdateClientInput does not carry it.
	clientType    model.ClientType
	actorClientID string
	// redirectURIsChanged reports whether this same request also rewrites the
	// callback list.
	redirectURIsChanged bool
}

// checkCapabilityScopeGrant is the gate on the capability scopes: it decides
// whether a registration may end up holding an admin scope or a user scope.
//
// Every check keys on the merged post-request state, so a guard cannot be bypassed
// by splitting a change across two requests. The admin scopes are confined to
// third_party clients: a public (first_party) client authenticates its token
// request by PKCE alone, so an intercepted authorization code would be one barrier
// short of an /admin credential, where a confidential client has two (client_secret
// + PKCE). The user scopes carry no type constraint — every /user endpoint operates
// on the token subject's own record, so they are never a look-up-anyone credential.
// The refresh grant is permitted: the /admin role gate reads the subject's role from
// the database on every request, so refreshing an admin-scoped token never widens
// who may use it. Applied on both doors, create and update.
func (s Service) checkCapabilityScopeGrant(grant capabilityScopeGrant) error {
	hasAdmin := scope.ContainsAdmin(grant.scopes)
	hasUser := scope.ContainsUser(grant.scopes)
	if !hasAdmin && !hasUser {
		return nil
	}
	if hasAdmin && grant.clientType != model.ClientTypeThirdParty {
		return newError(ErrInvalidInput, "admin scope 仅可授予 third_party 客户端", nil)
	}
	// Only the console may create capability; otherwise a scoped client holding
	// admin:write could grow the set of delegates without operator approval.
	if !s.actorIsConsole(grant.actorClientID) {
		return newError(ErrProtectedClient, "capability scope 只能由控制台授予", nil)
	}
	// Granting the capability and repointing the callbacks must land in separate
	// requests, so each audit row names one change. This keys on the scopes the
	// request adds — a capability scope in the merged set that the stored row lacked —
	// not on what the row already holds: rewriting the callbacks of a client that
	// already carries user:* grants nothing, and the owner surface relies on that.
	// Per scope rather than per family, so a user:read → user:write upgrade, which the
	// audit row records as a grant, cannot ride along with a callbacks rewrite. An
	// admin-scoped row is refused by checkProtected before it gets here.
	granted := false
	for _, name := range grant.scopes {
		if !slices.Contains(grant.storedScopes, name) && (scope.IsAdmin(name) || scope.IsUser(name)) {
			granted = true
			break
		}
	}
	if grant.redirectURIsChanged && granted {
		return newError(ErrInvalidInput, "授予 capability scope 与修改 redirect_uris 不可在同一请求中完成", nil)
	}
	return nil
}

// UpdateClient applies a partial update to a registration. Disabling a client,
// narrowing its scopes, or newly granting it a capability scope revokes its live
// tokens atomically with the change, so access stops now rather than at token
// expiry.
//
// Two callers share this path. The console may change every field including
// scopes and the owner. The owner surface (ExpectedOwner set) is confined to
// what an owner may decide alone — name, callbacks (for a client without an admin
// scope, per checkProtected), grant types, active state — because a scope grant
// and an ownership change are console decisions; its target is resolved through
// the owner-scoped lookup, so a registration someone else owns is reported
// missing, and checkOwnerSurface bounds it further on a console session and on
// admin-scoped clients.
func (s Service) UpdateClient(ctx context.Context, input UpdateClientInput) (*UpdateClientResult, error) {
	if s.Clients == nil {
		return nil, newError(ErrInternal, "客户端仓储未配置", nil)
	}
	if input.ClientPK <= 0 {
		return nil, newError(ErrNotFound, "OAuth 客户端不存在", nil)
	}
	if input.ExpectedOwner != nil && (input.Scope != nil || input.OwnerUserID != nil) {
		// Refused before any lookup: the request shape itself is outside the owner's
		// remit, whatever row it names.
		s.auditUpdate(ctx, input, false, ErrInvalidInput.Code, 0, nil, nil)
		return nil, newError(ErrInvalidInput, "所有者不可修改 scopes 或所有者", nil)
	}
	fields, err := s.updateFields(input)
	if err != nil {
		s.auditUpdate(ctx, input, false, errorCode(err), 0, nil, nil)
		return nil, err
	}
	current, err := s.findForUpdate(ctx, input.ClientPK, input.ExpectedOwner)
	if errors.Is(err, repository.ErrNotFound) {
		// Audited like every other rejection on this path.
		s.auditUpdate(ctx, input, false, ErrNotFound.Code, 0, nil, nil)
		return nil, newError(ErrNotFound, "OAuth 客户端不存在", nil)
	}
	if err != nil {
		s.auditUpdate(ctx, input, false, ErrInternal.Code, 0, nil, nil)
		return nil, newError(ErrInternal, "查询 OAuth 客户端失败", err)
	}
	// Checked after the row is loaded: the guard keys on the stored client_id, not
	// the caller-supplied primary key.
	if protectedErr := s.checkProtected(current, input); protectedErr != nil {
		s.auditUpdate(ctx, input, false, errorCode(protectedErr), 0, &current.ClientID, nil)
		return nil, protectedErr
	}
	if ownerErr := s.checkOwnerSurface(current, input); ownerErr != nil {
		s.auditUpdate(ctx, input, false, errorCode(ownerErr), 0, &current.ClientID, nil)
		return nil, ownerErr
	}
	if input.IsActive != nil && *input.IsActive && current.ClientSecretHash == nil &&
		current.ClientType == model.ClientTypeThirdParty {
		// The token endpoint reads a client without a hash as public, so an
		// activated confidential client that has not claimed its secret yet would
		// authenticate by PKCE alone. It stays inactive until the claim writes one.
		s.auditUpdate(ctx, input, false, ErrProtectedClient.Code, 0, &current.ClientID, nil)
		return nil, newError(ErrProtectedClient, "该客户端尚未生成密钥，激活前请先由申请人领取", nil)
	}
	// After checkProtected, so a protected-target refusal names that reason rather
	// than a scope rule the operator cannot act on. Both key on the stored row.
	nextScopes, mergeErr := mergedRegistration(current, input)
	if mergeErr != nil {
		s.auditUpdate(ctx, input, false, errorCode(mergeErr), 0, &current.ClientID, nil)
		return nil, mergeErr
	}
	if grantErr := s.checkCapabilityScopeGrant(capabilityScopeGrant{
		scopes:              nextScopes,
		storedScopes:        []string(current.Scopes),
		clientType:          current.ClientType,
		actorClientID:       input.ActorClientID,
		redirectURIsChanged: input.RedirectURIs != nil,
	}); grantErr != nil {
		s.auditUpdate(ctx, input, false, errorCode(grantErr), 0, &current.ClientID, nil)
		return nil, grantErr
	}
	if input.OwnerUserID != nil {
		// Checked against the directory, not the row: the question is whether the
		// new owner may hold a client, which the registration cannot answer.
		if ownerErr := s.validateOwner(ctx, *input.OwnerUserID); ownerErr != nil {
			s.auditUpdate(ctx, input, false, errorCode(ownerErr), 0, &current.ClientID, nil)
			return nil, ownerErr
		}
	}
	reason := revocationReason(current, nextScopes)
	revoke := (input.IsActive != nil && !*input.IsActive && current.IsActive != nil && *current.IsActive) ||
		reason.scopesNarrowed() || reason.AdminScopeGranted || reason.UserScopeGranted
	now := s.now()
	// current.UpdatedAt is the version the guards above were evaluated against; the
	// repository re-reads the row under a lock and refuses the write if it moved.
	entries, revokedRefresh, err := s.Clients.UpdateAndRevoke(
		ctx, input.ClientPK, input.ExpectedOwner, fields, revoke, now, current.UpdatedAt)
	if errors.Is(err, repository.ErrNotFound) {
		// Audited: a row that vanished between the read and the write is how an
		// incident review finds the concurrent delete that raced this update.
		s.auditUpdate(ctx, input, false, ErrNotFound.Code, 0, &current.ClientID, nil)
		return nil, newError(ErrNotFound, "OAuth 客户端不存在", nil)
	}
	if errors.Is(err, repository.ErrStateConflict) {
		// The registration moved between the read and the write, so the guards above
		// described a row that no longer exists. Reported rather than retried:
		// re-deciding against the new row would apply a verdict the operator never
		// made, and the operator is the one who knows whether the other change should
		// stand.
		s.auditUpdate(ctx, input, false, ErrConcurrentUpdate.Code, 0, &current.ClientID, nil)
		return nil, newError(ErrConcurrentUpdate, ErrConcurrentUpdate.Message, err)
	}
	if err != nil {
		// The update never persisted, so the audit records it without the computed
		// capability change, which would read as a revocation that did not happen.
		s.auditUpdate(ctx, input, false, ErrInternal.Code, 0, &current.ClientID, nil)
		return nil, newError(ErrInternal, "更新 OAuth 客户端失败", err)
	}
	// Both sides of the revocation are reported: live access tokens plus the revoked
	// refresh families.
	total := len(entries) + int(revokedRefresh)
	shared.DeliverBlacklist(ctx, s.Blacklist, entries, now)
	s.auditUpdate(ctx, input, true, 0, total, &current.ClientID, &reason)
	return &UpdateClientResult{RevokedTokens: total}, nil
}

// DeleteClient permanently removes a registration. Through ON DELETE CASCADE the
// row, its authorization codes and token metadata are gone, so every token it
// issued is cut immediately; the still-live JTIs are enqueued for blacklist
// delivery so the auth-state cache is invalidated along with the rows. Any
// administrator, console or delegated, may deregister any non-built-in client —
// unlike granting a capability, deleting removes the credential and the scope it
// carried, so no console gate is needed.
func (s Service) DeleteClient(ctx context.Context, input DeleteClientInput) (*DeleteClientResult, error) {
	if s.Clients == nil {
		return nil, newError(ErrInternal, "客户端仓储未配置", nil)
	}
	if input.ClientPK <= 0 {
		// Audited like every other rejection on this path; a direct service caller
		// can reach this check.
		s.auditDelete(ctx, input, nil, false, ErrNotFound.Code, 0)
		return nil, newError(ErrNotFound, "OAuth 客户端不存在", nil)
	}
	current, err := s.findForUpdate(ctx, input.ClientPK, input.ExpectedOwner)
	if errors.Is(err, repository.ErrNotFound) {
		// Audited like every other rejection on this path. An owner's delete of a
		// registration someone else holds lands here too, as intended.
		s.auditDelete(ctx, input, nil, false, ErrNotFound.Code, 0)
		return nil, newError(ErrNotFound, "OAuth 客户端不存在", nil)
	}
	if err != nil {
		s.auditDelete(ctx, input, nil, false, ErrInternal.Code, 0)
		return nil, newError(ErrInternal, "查询 OAuth 客户端失败", err)
	}
	// The built-in client is a self-destruct guard, not a permission narrowing:
	// deleting it locks everyone out of login/refresh/registration with no console
	// path back, so the refusal applies to the console itself.
	if protected := strings.TrimSpace(s.ProtectedClientID); protected != "" && current.ClientID == protected {
		s.auditDelete(ctx, input, current, false, ErrProtectedClient.Code, 0)
		return nil, newError(ErrProtectedClient, "内置客户端不可删除", nil)
	}
	// An owner deletes through a console session only: a user-scoped token acting
	// for the owner must not be able to deregister the owner's client.
	if input.ExpectedOwner != nil && !s.actorIsConsole(input.ActorClientID) {
		s.auditDelete(ctx, input, current, false, ErrProtectedClient.Code, 0)
		return nil, newError(ErrProtectedClient, "所有者操作需通过控制台会话完成", nil)
	}
	now := s.now()
	entries, revokedRefresh, err := s.Clients.DeleteAndRevoke(ctx, input.ClientPK, input.ExpectedOwner, now)
	if errors.Is(err, repository.ErrNotFound) {
		// Audited like every other rejection: the row vanished between the read and
		// the delete.
		s.auditDelete(ctx, input, current, false, ErrNotFound.Code, 0)
		return nil, newError(ErrNotFound, "OAuth 客户端不存在", nil)
	}
	if err != nil {
		// The delete never committed, so the audit records a failed attempt, not a
		// deletion.
		s.auditDelete(ctx, input, current, false, ErrInternal.Code, 0)
		return nil, newError(ErrInternal, "删除 OAuth 客户端失败", err)
	}
	// Both sides of the revocation are reported: live access tokens plus the revoked
	// refresh families.
	total := len(entries) + int(revokedRefresh)
	shared.DeliverBlacklist(ctx, s.Blacklist, entries, now)
	s.auditDelete(ctx, input, current, true, 0, total)
	return &DeleteClientResult{RevokedTokens: total}, nil
}

// RotateClientSecret reissues a confidential client's secret — returned exactly
// once, only its hash stored — without disturbing existing tokens, so a leaked
// credential is cut without logging anyone out. Refused for a public (first_party)
// client, which has no secret, and for any non-console actor, so a delegated token
// cannot re-key the client it was issued to. The owner surface rotates through the
// same path with ExpectedOwner set: the owner must be signed into the console, and
// only their own registration resolves.
func (s Service) RotateClientSecret(ctx context.Context, input RotateClientSecretInput) (*RotateClientSecretResult, error) {
	if s.Clients == nil {
		return nil, newError(ErrInternal, "客户端仓储未配置", nil)
	}
	current, err := s.findForUpdate(ctx, input.ClientPK, input.ExpectedOwner)
	if errors.Is(err, repository.ErrNotFound) {
		// Audited like every other rejection: a client_id probe after a leak looks
		// exactly like this, and ResourceID stays nil for an unresolved target.
		s.auditRotateSecret(ctx, input, nil, false, ErrNotFound.Code)
		return nil, newError(ErrNotFound, "OAuth 客户端不存在", nil)
	}
	if err != nil {
		// Audited like the other rejections: an emergency rotation that dies on a
		// database hiccup is exactly when the missing row matters to the trail.
		s.auditRotateSecret(ctx, input, nil, false, ErrInternal.Code)
		return nil, newError(ErrInternal, "查询 OAuth 客户端失败", err)
	}
	if current.ClientSecretHash == nil {
		// A third_party client without a hash is one an approval left for its
		// applicant to claim; the claim is the first secret, rotation only comes
		// after. A first_party client has no secret at all.
		s.auditRotateSecret(ctx, input, &current.ClientID, false, ErrInvalidInput.Code)
		if current.ClientType == model.ClientTypeThirdParty {
			return nil, newError(ErrInvalidInput, "该客户端尚未生成密钥，请先由申请人领取", nil)
		}
		return nil, newError(ErrInvalidInput, "该客户端是公开客户端，没有 client_secret 可轮换", nil)
	}
	// Only the console may rotate a client's secret; checkProtected's console-actor
	// rule covers admin-scoped rows only, so this is the wider of the two.
	if !s.actorIsConsole(input.ActorClientID) {
		s.auditRotateSecret(ctx, input, &current.ClientID, false, ErrProtectedClient.Code)
		return nil, newError(ErrProtectedClient, "client_secret 只能由控制台轮换", nil)
	}
	secret, hash, err := s.Secrets.NewClientSecret()
	if err != nil {
		s.auditRotateSecret(ctx, input, &current.ClientID, false, ErrInternal.Code)
		return nil, newError(ErrInternal, "生成 client_secret 失败", err)
	}
	now := s.now()
	// The secret write is guarded by the same row version as every other update on
	// this surface: a concurrent edit that rewrote the scopes must not be silently
	// overwritten by a rotation that was decided against the old registration.
	if _, _, err := s.Clients.UpdateAndRevoke(
		ctx, input.ClientPK, input.ExpectedOwner, map[string]any{"client_secret": hash}, false, now, current.UpdatedAt); err != nil {
		if errors.Is(err, repository.ErrNotFound) {
			s.auditRotateSecret(ctx, input, &current.ClientID, false, ErrNotFound.Code)
			return nil, newError(ErrNotFound, "OAuth 客户端不存在", nil)
		}
		if errors.Is(err, repository.ErrStateConflict) {
			s.auditRotateSecret(ctx, input, &current.ClientID, false, ErrConcurrentUpdate.Code)
			return nil, newError(ErrConcurrentUpdate, ErrConcurrentUpdate.Message, err)
		}
		s.auditRotateSecret(ctx, input, &current.ClientID, false, ErrInternal.Code)
		return nil, newError(ErrInternal, "更新 client_secret 失败", err)
	}
	s.auditRotateSecret(ctx, input, &current.ClientID, true, 0)
	return &RotateClientSecretResult{ClientSecret: secret}, nil
}

// mergedRegistration resolves the registration's post-merge scopes: the submitted
// value where present, the stored one otherwise. A normalization failure must abort
// the guard rather than fall back to the stored set, or the post-merge check would
// run on the wrong state.
func mergedRegistration(current *model.OAuthClient, input UpdateClientInput) ([]string, error) {
	scopes := []string(current.Scopes)
	if input.Scope != nil {
		normalized, err := scope.Normalize(*input.Scope)
		if err != nil {
			return nil, newError(ErrInvalidInput, "scopes 非法，必须包含 openid 且仅含受支持的值", err)
		}
		scopes = normalized
	}
	return scopes, nil
}

// revocation describes what an update does to a client's granted capability, which
// decides whether its live tokens must be cut.
type revocation struct {
	// ScopesRemoved are the scopes the registration held and no longer will.
	ScopesRemoved []string
	// AdminScopeGranted reports the registration gaining administrative capability;
	// it drives the revoke decision, not the audit trail.
	AdminScopeGranted bool
	// AdminScopesAdded names the admin scopes this update newly granted, for the
	// audit trail.
	AdminScopesAdded []string
	// UserScopeGranted reports the registration gaining self-service capability; it
	// drives the revoke decision.
	UserScopeGranted bool
	// UserScopesAdded names the user scopes this update newly granted, for the audit
	// trail.
	UserScopesAdded []string
}

func (r revocation) scopesNarrowed() bool {
	return len(r.ScopesRemoved) > 0
}

// revocationReason compares the stored scopes against the merged ones. A removed
// scope revokes — an access token carries the scope it was signed with, so a narrowed
// registration would otherwise leave credentials asserting a capability just taken
// away. An added ordinary scope does not revoke: existing tokens do not gain it.
// Newly granting a capability scope does revoke, cutting dormant refresh families so
// they cannot re-activate the new scope without a fresh authorization.
func revocationReason(current *model.OAuthClient, nextScopes []string) revocation {
	stored := []string(current.Scopes)
	removed := make([]string, 0, len(stored))
	for _, name := range stored {
		if !slices.Contains(nextScopes, name) {
			removed = append(removed, name)
		}
	}
	added := make([]string, 0, len(nextScopes))
	userAdded := make([]string, 0, len(nextScopes))
	for _, name := range nextScopes {
		if !slices.Contains(stored, name) {
			switch {
			case scope.IsAdmin(name):
				added = append(added, name)
			case scope.IsUser(name):
				userAdded = append(userAdded, name)
			}
		}
	}
	return revocation{
		ScopesRemoved:     removed,
		AdminScopeGranted: scope.ContainsAdmin(nextScopes) && !scope.ContainsAdmin(stored),
		AdminScopesAdded:  added,
		UserScopeGranted:  scope.ContainsUser(nextScopes) && !scope.ContainsUser(stored),
		UserScopesAdded:   userAdded,
	}
}

// updateFields validates the present fields and builds the column map. An owner
// change is validated against the directory by the caller, after the row is
// loaded, so it is only mapped here.
func (s Service) updateFields(input UpdateClientInput) (map[string]any, error) {
	fields := make(map[string]any, 4)
	if input.ClientName != nil {
		name, err := validateClientName(*input.ClientName)
		if err != nil {
			return nil, err
		}
		fields["client_name"] = name
	}
	if input.RedirectURIs != nil {
		uris, err := validateRedirectURIs(*input.RedirectURIs)
		if err != nil {
			return nil, err
		}
		fields["redirect_uris"] = uris
	}
	if input.IsActive != nil {
		fields["is_active"] = *input.IsActive
	}
	if input.GrantTypes != nil {
		grants, err := validateGrantTypes(*input.GrantTypes)
		if err != nil {
			return nil, err
		}
		fields["grant_types"] = grants
	}
	if input.Scope != nil {
		scopes, err := scope.Normalize(*input.Scope)
		if err != nil {
			return nil, newError(ErrInvalidInput, "scopes 非法，必须包含 openid 且仅含受支持的值", err)
		}
		// Whether a capability scope may be included is decided later by
		// checkCapabilityScopeGrant, which keys on the stored row.
		fields["scopes"] = model.StringArray(scopes)
	}
	if input.OwnerUserID != nil {
		fields["owner_user_id"] = *input.OwnerUserID
	}
	if len(fields) == 0 {
		return nil, newError(ErrInvalidInput, "没有可更新的字段", nil)
	}
	return fields, nil
}

// checkOwnerSurface bounds what the owner surface may do to a stored row, on
// top of checkProtected:
//
//   - Every owner-surface mutation needs a console session. A user-scoped token
//     acting for the owner could otherwise repoint the callbacks of the owner's
//     client, which steers other users' authorization codes — beyond the
//     "own record only" reach the user scopes promise.
//   - On a client holding an admin scope the owner may only rename. Disabling
//     it is an operator's kill switch, and the owner re-enabling it (or changing
//     its grants) would undo an administrative decision; deleting it removes
//     the capability and stays allowed. A user:* client is maintained like any
//     other: those scopes reach only the consenting subject's own record.
func (s Service) checkOwnerSurface(current *model.OAuthClient, input UpdateClientInput) error {
	if input.ExpectedOwner == nil {
		return nil
	}
	if !s.actorIsConsole(input.ActorClientID) {
		return newError(ErrProtectedClient, "所有者操作需通过控制台会话完成", nil)
	}
	if !scope.ContainsAdmin([]string(current.Scopes)) {
		return nil
	}
	// checkProtected has already refused a redirect_uris rewrite on this row.
	if input.IsActive != nil || input.GrantTypes != nil {
		return newError(ErrProtectedClient, "持有 admin:* 的客户端只能由控制台维护，所有者仅可改名", nil)
	}
	return nil
}

// findForUpdate resolves the target of a write. With an owner it is the
// owner-scoped lookup, so the owner surface never sees a row it does not own;
// without one it is the console's unrestricted lookup.
func (s Service) findForUpdate(ctx context.Context, id int64, expectedOwner *int64) (*model.OAuthClient, error) {
	if expectedOwner != nil {
		return s.Clients.FindOwnedByID(ctx, id, *expectedOwner)
	}
	return s.Clients.FindByID(ctx, id)
}

func toClient(client *model.OAuthClient) Client {
	active := client.IsActive != nil && *client.IsActive
	return Client{
		ID:           client.ID,
		ClientID:     client.ClientID,
		ClientName:   client.ClientName,
		ClientType:   string(client.ClientType),
		RedirectURIs: []string(client.RedirectURIs),
		GrantTypes:   []string(client.GrantTypes),
		Scopes:       []string(client.Scopes),
		IsActive:     active,
		OwnerUserID:  client.OwnerUserID,
		CreatedAt:    client.CreatedAt.UTC(),
		UpdatedAt:    client.UpdatedAt.UTC(),
	}
}

// errorCode extracts the business code from a typed error for the audit trail.
func errorCode(err error) int {
	var typed *Error
	if errors.As(err, &typed) {
		return typed.Code
	}
	return ErrInternal.Code
}
