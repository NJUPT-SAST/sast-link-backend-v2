// Package notificationsettings implements an administrator's notification
// preference — whether to receive the new-ticket notice, and at which of the
// account's verified mailboxes — without HTTP concerns.
package notificationsettings

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/auth"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/errcode"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/shared"
)

// Kind identifies a typed failure for HTTP-layer mapping.
type Kind string

const (
	KindInvalidInput Kind = "invalid_input"
	KindInternal     Kind = "internal"
)

// Error is a typed service error.
type Error struct {
	Kind    Kind
	Code    int
	Message string
	Err     error
}

func (e *Error) Error() string {
	if e == nil {
		return "notificationsettings: <nil>"
	}
	if e.Err == nil {
		return fmt.Sprintf("notificationsettings: %s", e.Message)
	}
	return fmt.Sprintf("notificationsettings: %s: %v", e.Message, e.Err)
}

func (e *Error) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

// Is reports whether e matches target by Kind.
func (e *Error) Is(target error) bool {
	var other *Error
	if !errors.As(target, &other) {
		return false
	}
	return e.Kind == other.Kind
}

// Sentinels for each business outcome. The messages are literals naming the
// rule, never echoes of submitted values, so the HTTP layer returns them as
// written.
var (
	// ErrEmailNotEligible is a mailbox the account has not proved it reads. The
	// remedy is to pick one of the listed addresses, not to verify a new one:
	// a free-form address would need a verification flow of its own, and would
	// add a third kind of reset handle to the account.
	ErrEmailNotEligible = &Error{Kind: KindInvalidInput, Code: errcode.CodeBadRequest,
		Message: "接收邮箱必须是本账号的登录邮箱或已绑定的邮箱"}
	ErrInternal = &Error{Kind: KindInternal, Code: errcode.CodeInternal}
)

func newError(sentinel *Error, err error) error {
	return &Error{Kind: sentinel.Kind, Code: sentinel.Code, Message: sentinel.Message, Err: err}
}

// Audit resource and action.
const (
	auditResource = "user_notification_setting"
	actionUpdate  = "update_notification_settings"
)

// auditTimeout bounds a detached audit write, so a change that already
// committed is still recorded when the caller disconnects.
const auditTimeout = 5 * time.Second

// Repository persists the preference and answers which mailboxes are eligible.
type Repository interface {
	// FindByUserID returns the preference or nil when the account has opted out.
	FindByUserID(ctx context.Context, userID int64) (*model.UserNotificationSetting, error)
	Save(ctx context.Context, setting *model.UserNotificationSetting, now time.Time) error
	Delete(ctx context.Context, userID int64) error
	// EligibleEmails lists the account's login email followed by its bound
	// other_mail addresses.
	EligibleEmails(ctx context.Context, userID int64) ([]string, error)
}

// AuditRepository records audit events.
type AuditRepository interface {
	Create(ctx context.Context, entry *model.AuditLog) error
}

// Service implements the preference use cases.
type Service struct {
	Settings Repository
	Audit    AuditRepository
	Clock    auth.Clock
	// InternalClientID names the built-in first-party client that owns
	// console-issued sessions; an empty ActorClientID on an input resolves to
	// it at audit time, mirroring the other /user services.
	InternalClientID string
}

// Status is the preference as the console reads it.
type Status struct {
	TicketCreated bool
	// Email is the subscribed mailbox; empty when the notice is off.
	Email string
	// EligibleEmails are the mailboxes the account may choose between, so the
	// console renders the choice without a second request and the rule that
	// decides it lives in one place.
	EligibleEmails []string
}

// UpdateInput is a change to the caller's own preference.
type UpdateInput struct {
	UserID int64
	// TicketCreated turns the notice on or off. Off deletes the row and ignores
	// Email.
	TicketCreated bool
	Email         string
	// ActorClientID is the azp of the token that authorized the call. Empty
	// means a console session.
	ActorClientID string
	ClientIP      string
	UserAgent     string
}

func (s Service) now() time.Time {
	clock := s.Clock
	if clock == nil {
		clock = auth.SystemClock
	}
	return clock.Now().UTC()
}

// Status answers the preference. A failed eligible-mailbox read is fatal: the
// console cannot offer a choice it cannot see, and an empty list would read as
// "no mailbox is eligible".
func (s Service) Status(ctx context.Context, userID int64) (*Status, error) {
	eligible, err := s.Settings.EligibleEmails(ctx, userID)
	if err != nil {
		return nil, newError(ErrInternal, fmt.Errorf("list eligible emails: %w", err))
	}
	setting, err := s.Settings.FindByUserID(ctx, userID)
	if err != nil {
		return nil, newError(ErrInternal, fmt.Errorf("find setting: %w", err))
	}
	status := &Status{EligibleEmails: eligible}
	if setting != nil {
		status.TicketCreated = true
		status.Email = setting.Email
	}
	return status, nil
}

// Update turns the notice on at one of the eligible mailboxes, or off.
func (s Service) Update(ctx context.Context, input UpdateInput) (*Status, error) {
	eligible, err := s.Settings.EligibleEmails(ctx, input.UserID)
	if err != nil {
		return nil, newError(ErrInternal, fmt.Errorf("list eligible emails: %w", err))
	}
	if !input.TicketCreated {
		if err := s.Settings.Delete(ctx, input.UserID); err != nil {
			return nil, newError(ErrInternal, fmt.Errorf("delete setting: %w", err))
		}
		s.audit(ctx, input, true, 0, false)
		return &Status{EligibleEmails: eligible}, nil
	}

	// Stored in the listed form, so the recipient query and the console agree on
	// the same bytes whatever case or spacing the client sent.
	email, ok := matchEligible(input.Email, eligible)
	if !ok {
		refused := newError(ErrEmailNotEligible, nil)
		s.audit(ctx, input, false, errcode.CodeBadRequest, true)
		return nil, refused
	}
	if err := s.Settings.Save(ctx, &model.UserNotificationSetting{UserID: input.UserID, Email: email}, s.now()); err != nil {
		return nil, newError(ErrInternal, fmt.Errorf("save setting: %w", err))
	}
	s.audit(ctx, input, true, 0, true)
	return &Status{TicketCreated: true, Email: email, EligibleEmails: eligible}, nil
}

// matchEligible resolves a submitted address against the eligible list, folding
// case and surrounding whitespace the way the identity tables do.
func matchEligible(submitted string, eligible []string) (string, bool) {
	wanted := strings.ToLower(strings.TrimSpace(submitted))
	if wanted == "" {
		return "", false
	}
	for _, candidate := range eligible {
		if strings.EqualFold(strings.TrimSpace(candidate), wanted) {
			return candidate, true
		}
	}
	return "", false
}

// audit records the change. The subscribed mailbox is deliberately not in the
// detail: it is one of the account's own verified addresses, and the console
// shows it on the settings page; what the trail needs is who turned the notice
// on or off.
func (s Service) audit(ctx context.Context, input UpdateInput, success bool, errCode int, ticketCreated bool) {
	if s.Audit == nil {
		return
	}
	userID := input.UserID
	successPtr := success
	var errCodePtr *int
	if errCode != 0 {
		errCodePtr = &errCode
	}
	resourceID := strconv.FormatInt(input.UserID, 10)
	detail, err := json.Marshal(map[string]bool{"ticket_created": ticketCreated})
	if err != nil {
		slog.ErrorContext(ctx, "marshal notification settings audit detail", "error", err)
		return
	}
	entry := &model.AuditLog{
		UserID:        &userID,
		Action:        actionUpdate,
		Resource:      auditResource,
		ResourceID:    &resourceID,
		ActorClientID: shared.NullableString(shared.ActorClientID(input.ActorClientID, s.InternalClientID)),
		Success:       &successPtr,
		ErrCode:       errCodePtr,
		ClientIP:      shared.NullableString(input.ClientIP),
		UserAgent:     shared.NullableString(input.UserAgent),
		Detail:        model.JSONB(detail),
		CreatedAt:     s.now(),
	}
	// Detached so a change that already committed is still recorded when the
	// caller disconnects.
	auditCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), auditTimeout)
	defer cancel()
	if err := s.Audit.Create(auditCtx, entry); err != nil {
		slog.ErrorContext(auditCtx, "record notification settings audit",
			"action", actionUpdate, "error", err)
	}
}
