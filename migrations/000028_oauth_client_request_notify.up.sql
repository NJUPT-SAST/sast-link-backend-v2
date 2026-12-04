-- Result-email delivery state for OAuth client registration requests, the same
-- three pieces alumni_requests has carried since V011: the counter moves before
-- each send so a process killed mid-send leaves "tried, not confirmed", the
-- timestamp only after the SMTP server accepts, and the restart requeue sweep
-- reads the pair through a partial index. No silently_rejected: the applicant
-- is a member who asked in-app, and the rejection reason is the answer they
-- are waiting for.
ALTER TABLE oauth_client_requests
    ADD COLUMN notify_attempts INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN notified_at TIMESTAMPTZ;

COMMENT ON COLUMN oauth_client_requests.notify_attempts IS
    'Sends of the result email attempted. Incremented before each send, so a process killed mid-send leaves the attempt counted.';

COMMENT ON COLUMN oauth_client_requests.notified_at IS
    'When the SMTP server accepted the result email. NULL until then, including for a pending request.';

-- Serves the startup requeue sweep (status <> pending AND notified_at IS NULL
-- AND notify_attempts = 0) and the console's un-notified backlog filter.
CREATE INDEX idx_oauth_client_requests_unnotified
    ON oauth_client_requests (reviewed_at)
    WHERE status <> 'pending' AND notified_at IS NULL;
