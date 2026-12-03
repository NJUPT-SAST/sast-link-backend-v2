-- OAuth client registration requests: a lecturer-or-above member applies for a
-- client, an administrator approves or rejects, and approval registers the
-- client with the applicant as its owner. The row is the validated snapshot of
-- what was asked for, so the reviewer decides on what will be created, and the
-- approval re-validates it under the rules in force at decision time.
--
-- TEXT + CHECK rather than an enum type for status, for the reason V013 gave
-- for alumni_requests.intent: the values are written only by Go and the CHECK
-- pins the set. The column vocabulary (status, reject_reason, reviewed_by,
-- reviewed_at, client_ip, created_at, updated_at) matches alumni_requests so the
-- request-ticket conventions apply to both kinds.
--
-- requester_user_id cascades: a request has no meaning without its applicant,
-- so a purged account takes its tickets along, approved ones included (the
-- client itself survives with owner_user_id cleared). created_client_pk is SET
-- NULL so ticket history outlives a deleted client.
--
-- NOTE: no semicolons inside comments - the migration runner splits on them.
CREATE TABLE oauth_client_requests (
    id                 BIGSERIAL PRIMARY KEY,
    requester_user_id  BIGINT NOT NULL REFERENCES "user"(id) ON DELETE CASCADE,
    client_name        TEXT NOT NULL,
    description        TEXT NOT NULL DEFAULT '',
    client_type        client_enum NOT NULL,
    redirect_uris      TEXT[] NOT NULL,
    grant_types        TEXT[] NOT NULL,
    scopes             TEXT[] NOT NULL,
    status             TEXT NOT NULL DEFAULT 'pending'
                       CHECK (status IN ('pending', 'approved', 'rejected')),
    reject_reason      TEXT NOT NULL DEFAULT '',
    created_client_pk  BIGINT REFERENCES oauth_clients(id) ON DELETE SET NULL,
    claimed_at         TIMESTAMPTZ,
    reviewed_by        BIGINT REFERENCES "user"(id) ON DELETE SET NULL,
    reviewed_at        TIMESTAMPTZ,
    client_ip          TEXT NOT NULL DEFAULT '',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMENT ON TABLE oauth_client_requests IS
    'OAuth client registration requests. Approval registers the client in one transaction with the status write.';

COMMENT ON COLUMN oauth_client_requests.description IS
    'What the applicant says the integration is for. Visible to the applicant and the reviewer only.';

COMMENT ON COLUMN oauth_client_requests.claimed_at IS
    'When the applicant claimed the confidential client''s secret: an approved third_party client is created inactive with no secret, and the claim generates it and activates the client in one transaction. NULL for pending, rejected, or first_party requests.';

COMMENT ON COLUMN oauth_client_requests.client_ip IS
    'Submitter address, kept for abuse tracing and rate-limit forensics. Never returned in a response.';

-- The reviewer's queue: filter by status, newest first.
CREATE INDEX idx_oauth_client_requests_status_created
    ON oauth_client_requests (status, created_at DESC);

-- The applicant's own list.
CREATE INDEX idx_oauth_client_requests_requester
    ON oauth_client_requests (requester_user_id, created_at DESC);

-- Reuses V001's update_updated_at_column, already shared by "user", profile,
-- identities, oauth_clients and alumni_requests.
CREATE TRIGGER trg_oauth_client_requests_updated_at
    BEFORE UPDATE ON oauth_client_requests FOR EACH ROW
    EXECUTE FUNCTION update_updated_at_column();
