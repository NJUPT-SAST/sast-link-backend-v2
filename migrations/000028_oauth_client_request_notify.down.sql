DROP INDEX idx_oauth_client_requests_unnotified;
ALTER TABLE oauth_client_requests
    DROP COLUMN notified_at,
    DROP COLUMN notify_attempts;
