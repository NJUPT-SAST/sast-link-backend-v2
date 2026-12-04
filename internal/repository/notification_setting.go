package repository

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/model"
)

// NotificationSettingRepository persists V027's per-administrator notification
// preference.
type NotificationSettingRepository struct {
	database *gorm.DB
}

// NewNotificationSetting builds the repository.
func NewNotificationSetting(database *gorm.DB) *NotificationSettingRepository {
	return &NotificationSettingRepository{database: database}
}

// FindByUserID returns the account's preference, or nil when it has opted out
// (no row). Absent and opted-out are the same state by design.
func (r *NotificationSettingRepository) FindByUserID(ctx context.Context, userID int64) (*model.UserNotificationSetting, error) {
	if userID <= 0 {
		return nil, fmt.Errorf("%w: user id must be positive", ErrInvalidArgument)
	}
	var setting model.UserNotificationSetting
	err := r.database.WithContext(ctx).Where("user_id = ?", userID).Take(&setting).Error
	if err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil
		}
		return nil, fmt.Errorf("find notification setting: %w", err)
	}
	return &setting, nil
}

// Save writes the preference, replacing the mailbox of an existing row.
func (r *NotificationSettingRepository) Save(ctx context.Context, setting *model.UserNotificationSetting, now time.Time) error {
	if setting == nil || setting.UserID <= 0 {
		return fmt.Errorf("%w: setting with a positive user id is required", ErrInvalidArgument)
	}
	setting.UpdatedAt = now
	err := r.database.WithContext(ctx).
		Clauses(clause.OnConflict{
			Columns:   []clause.Column{{Name: "user_id"}},
			DoUpdates: clause.AssignmentColumns([]string{"email", "updated_at"}),
		}).
		Create(setting).Error
	if err != nil {
		return fmt.Errorf("save notification setting: %w", err)
	}
	return nil
}

// Delete turns the notice off. Absent is not an error: the outcome the caller
// wants — no row — already holds.
func (r *NotificationSettingRepository) Delete(ctx context.Context, userID int64) error {
	if userID <= 0 {
		return fmt.Errorf("%w: user id must be positive", ErrInvalidArgument)
	}
	err := r.database.WithContext(ctx).
		Where("user_id = ?", userID).
		Delete(&model.UserNotificationSetting{}).Error
	if err != nil {
		return fmt.Errorf("delete notification setting: %w", err)
	}
	return nil
}

// EligibleEmails lists the mailboxes the account has proved it reads: its
// login email and every bound other_mail identity. The login email comes
// first so the console's default choice is stable.
func (r *NotificationSettingRepository) EligibleEmails(ctx context.Context, userID int64) ([]string, error) {
	if userID <= 0 {
		return nil, fmt.Errorf("%w: user id must be positive", ErrInvalidArgument)
	}
	var loginEmail string
	err := r.database.WithContext(ctx).
		Model(&model.User{}).
		Select("login_email").
		Where("id = ?", userID).
		Scan(&loginEmail).Error
	if err != nil {
		return nil, fmt.Errorf("read login email: %w", err)
	}
	if loginEmail == "" {
		return nil, fmt.Errorf("%w: user %d", ErrNotFound, userID)
	}
	var bound []string
	err = r.database.WithContext(ctx).
		Model(&model.Identity{}).
		Select("provider_id").
		Where("user_id = ? AND provider = ?", userID, model.LoginMethodOtherMail).
		Order("id ASC").
		Scan(&bound).Error
	if err != nil {
		return nil, fmt.Errorf("list bound emails: %w", err)
	}
	return append([]string{loginEmail}, bound...), nil
}

// ListTicketCreatedRecipients returns the mailboxes subscribed to the
// new-ticket notice, live administrators only, and only while the stored
// mailbox is still one the account has proved it reads: a demoted or closed
// account can still hold a row and must not keep receiving tickets it can no
// longer review, and an administrator who unbinds the address they subscribed
// with stops receiving there until they pick another.
func (r *NotificationSettingRepository) ListTicketCreatedRecipients(ctx context.Context) ([]string, error) {
	var emails []string
	err := r.database.WithContext(ctx).
		Model(&model.UserNotificationSetting{}).
		Select("user_notification_settings.email").
		Joins(`JOIN "user" ON "user".id = user_notification_settings.user_id`).
		Where(`"user".role = ? AND "user".state <> ?`, model.UserRoleAdmin, model.UserStateDeleted).
		Where(`(user_notification_settings.email = "user".login_email OR EXISTS (
			SELECT 1 FROM identities
			WHERE identities.user_id = user_notification_settings.user_id
			AND identities.provider = ?
			AND identities.provider_id = user_notification_settings.email))`, model.LoginMethodOtherMail).
		Order("user_notification_settings.user_id ASC").
		Scan(&emails).Error
	if err != nil {
		return nil, fmt.Errorf("list ticket-created recipients: %w", err)
	}
	return emails, nil
}
