-- Per-administrator notification preferences, one row per account that has
-- opted in: the row's existence is the switch, so turning the notice off
-- deletes the row and nothing can hold a stale preference. The mailbox is one
-- the account already proved it reads - its login email or a bound other_mail
-- identity - which the service enforces on write, so no verification flow of
-- its own is needed. The recipient query joins "user" and keeps only live
-- administrators: a demoted or closed account holding a row receives nothing.
--
-- A cascade, not SET NULL: a preference has no meaning without the account it
-- belongs to.
CREATE TABLE user_notification_settings (
    user_id    BIGINT PRIMARY KEY REFERENCES "user"(id) ON DELETE CASCADE,
    email      TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE user_notification_settings IS
    'Administrators who receive a new-ticket email, and the verified mailbox it goes to. Row existence is the switch.';

COMMENT ON COLUMN user_notification_settings.email IS
    'The account''s login email or one of its bound other_mail addresses, enforced by the service on write.';
