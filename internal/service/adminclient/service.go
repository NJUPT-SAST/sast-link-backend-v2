package adminclient

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/auth"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/repository"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/scope"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/shared"
)

// Clock is the service's time source.
type Clock = auth.Clock

// OwnerRoles are the roles a client's owner may hold. Exported because the owner
// surface's role gate must admit exactly this set: a member who may not hold a
// client may not reach the surface that manages one.
var OwnerRoles = []model.UserRole{model.UserRoleLecturer, model.UserRoleManager, model.UserRoleAdmin}

// UserDirectory resolves a prospective owner's role and state. The one slice of
// user management this service needs, so the owner role rule cannot drift from
// the admin user service's notion of a live account.
type UserDirectory interface {
	// RoleStateOf answers repository.ErrNotFound for an unknown user.
	RoleStateOf(ctx context.Context, userID int64) (model.UserRole, model.UserState, error)
}

// auditTimeout bounds a detached audit write, matching oauth.Service.audit so an
// admin action that already committed is still recorded when the caller disconnects.
const auditTimeout = 5 * time.Second

// Service implements the administrative OAuth client registry.
type Service struct {
	Clients   ClientRepository
	Blacklist TokenBlacklist
	Audit     AuditRepository
	Secrets   auth.ClientSecretHasher
	// Users validates owners. Required as soon as an owner is named or resolved,
	// which every create path does.
	Users UserDirectory
	// NewClientID generates the public client identifier. Overridable for tests that
	// need a deterministic value.
	NewClientID func() (string, error)
	Clock       Clock
	// ProtectedClientID is the built-in first-party client_id the internal session
	// flow depends on. Disabling or reconfiguring it is an unrecoverable lockout —
	// login, refresh and registration stop for everyone, including the administrator —
	// so this service refuses such edits. Empty disables the guard; cmd/api always
	// sets it from INTERNAL_OAUTH_CLIENT_ID.
	ProtectedClientID string
}

func (s Service) now() time.Time {
	clock := s.Clock
	if clock == nil {
		clock = auth.SystemClock
	}
	// UTC, so audit timestamps stay uniform with every other row's Z suffix.
	return clock.Now().UTC()
}

func (s Service) newClientID() (string, error) {
	if s.NewClientID != nil {
		return s.NewClientID()
	}
	return newClientID()
}

// validateOwner checks that userID may hold a client: an existing, live account
// with an owner role. Enforced on every write that names an owner rather than
// retroactively, because an owner who is later demoted or closed keeps the
// registration running (the owner surface is role-gated away; the console can
// reassign), and a write-time check on a closed account would otherwise be the
// only thing standing between a purged user and a dangling reference.
func (s Service) validateOwner(ctx context.Context, userID int64) error {
	if s.Users == nil {
		return newError(ErrInternal, "用户目录未配置", nil)
	}
	role, state, err := s.Users.RoleStateOf(ctx, userID)
	if errors.Is(err, repository.ErrNotFound) {
		return newError(ErrOwnerNotFound, ErrOwnerNotFound.Message, nil)
	}
	if err != nil {
		return newError(ErrInternal, "查询用户失败", err)
	}
	if state == model.UserStateDeleted {
		return newError(ErrInvalidInput, "已注销的用户不能作为所有者", nil)
	}
	if !slices.Contains(OwnerRoles, role) {
		return newError(ErrInvalidInput, "所有者必须是讲师及以上", nil)
	}
	return nil
}

// checkProtected refuses an update that would break the built-in client or weaken a
// client holding an admin scope. It keys on the stored row, never the submitted
// fields, so a change cannot be split across two requests to bypass it.
func (s Service) checkProtected(current *model.OAuthClient, input UpdateClientInput) error {
	if current == nil {
		return nil
	}
	if protected := strings.TrimSpace(s.ProtectedClientID); protected != "" && current.ClientID == protected {
		// Renaming is allowed: client_name is cosmetic and appears only on the consent
		// page. The rest are not.
		if input.IsActive != nil && !*input.IsActive {
			return newError(ErrProtectedClient, "内置客户端不可停用", nil)
		}
		if input.OwnerUserID != nil {
			// The built-in client belongs to the system: an owner would gain the owner
			// surface over the client the internal session flow depends on.
			return newError(ErrProtectedClient, "内置客户端不设所有者", nil)
		}
		if input.RedirectURIs != nil {
			// Redirecting first-party authorization codes to an arbitrary host is a
			// takeover this service cannot afford.
			return newError(ErrProtectedClient, "内置客户端的 redirect_uris 不可通过本接口修改", nil)
		}
		if input.Scope != nil {
			// Editing the scopes is a delayed self-destruct — the next restart refuses
			// to boot — and narrowing them would cut every user's internal session.
			return newError(ErrProtectedClient, "内置客户端的 scopes 不可通过本接口修改", nil)
		}
		if input.GrantTypes != nil {
			// Editing the grants would break the console's token renewal or abort the
			// next migrate up; no other value is legitimate.
			return newError(ErrProtectedClient, "内置客户端的 grant_types 不可通过本接口修改", nil)
		}
		return nil
	}
	// An admin-scoped client is whichever registration carries an admin scope, so
	// the guard is a predicate over the stored scopes rather than a match against a
	// known client_id. user:* does not count: those scopes act only as the consenting
	// subject's own record, and the owner already holds the secret, so a callbacks
	// lock beside a rotatable secret guards nothing.
	if !scope.ContainsAdmin([]string(current.Scopes)) {
		return nil
	}
	if input.RedirectURIs != nil {
		// Its authorization codes carry an admin scope, so rewriting the callbacks
		// points an authorization code at a host of the operator's choosing.
		return newError(ErrProtectedClient, "持有 admin:* 的客户端 redirect_uris 不可通过本接口修改", nil)
	}
	// Only the console may administer an admin-scoped client, or one scoped client
	// could re-enable another an operator disabled. Disabling one remains
	// console-permitted: there is no lockout risk.
	if !s.actorIsConsole(input.ActorClientID) {
		return newError(ErrProtectedClient, "持有 admin:* 的客户端只能由控制台维护", nil)
	}
	return nil
}

// actorIsConsole reports whether this call was authorized by the built-in console
// client rather than by an admin-scoped token. An empty azp counts as the console;
// fails closed when ProtectedClientID is unset.
func (s Service) actorIsConsole(actorClientID string) bool {
	actor := strings.TrimSpace(actorClientID)
	return actor == "" || actor == strings.TrimSpace(s.ProtectedClientID)
}

// auditParams describes one admin audit row. A struct rather than positional
// parameters, which would invite a transposition.
type auditParams struct {
	AdminUserID int64
	// ActorClientID is the azp of the token that authorized this action. Empty means
	// the console, recorded as ConsoleClientID.
	ActorClientID string
	Action        string
	// Resource is audit_logs.resource; empty means the registry's own
	// ("oauth_client"). The request flow names its tickets instead.
	Resource   string
	ResourceID *string
	Success    bool
	ErrCode    int
	ClientIP   string
	UserAgent  string
	Detail     map[string]any
}

// audit records an admin action. Failures are logged, never returned: losing an
// audit row must not fail an otherwise valid registration change, but it must not
// pass silently either.
func (s Service) audit(ctx context.Context, params auditParams) {
	if s.Audit == nil {
		return
	}
	action := params.Action
	success := params.Success
	entry := &model.AuditLog{
		UserID:        &params.AdminUserID,
		Action:        action,
		Resource:      shared.CoalesceString(params.Resource, auditResource),
		ResourceID:    params.ResourceID,
		Success:       &success,
		ClientIP:      shared.NullableString(params.ClientIP),
		UserAgent:     shared.NullableString(params.UserAgent),
		ActorClientID: shared.NullableString(shared.ActorClientID(params.ActorClientID, s.ProtectedClientID)),
		CreatedAt:     s.now(),
	}
	if params.ErrCode != 0 {
		errCode := params.ErrCode
		entry.ErrCode = &errCode
	}
	detail := params.Detail
	if len(detail) > 0 {
		encoded, err := json.Marshal(detail)
		if err != nil {
			slog.ErrorContext(ctx, "marshal admin oauth client audit detail",
				"action", action, "error", err)
			return
		}
		entry.Detail = model.JSONB(encoded)
	}
	// Detached so an action that already committed (disabling a client and revoking
	// its tokens) is still recorded when the caller disconnects.
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.Audit.Create(auditCtx, entry); err != nil {
		slog.ErrorContext(auditCtx, "record admin oauth client audit",
			"action", action, "error", err)
	}
}
