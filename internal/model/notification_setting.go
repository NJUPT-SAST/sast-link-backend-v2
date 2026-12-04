package model

import "time"

// UserNotificationSetting is V027's opt-in row: an administrator who receives
// the new-ticket email, and the verified mailbox it goes to. The row's
// existence is the switch — turning the notice off deletes the row — so there
// is no boolean to drift and no stored address for an account that is not
// receiving anything.
type UserNotificationSetting struct {
	UserID    int64 `gorm:"primaryKey"`
	Email     string
	UpdatedAt time.Time
}

// TableName returns the exact V027 table name.
func (UserNotificationSetting) TableName() string {
	return "user_notification_settings"
}
