-- Who is responsible for an OAuth client. Every client registered through the
-- console carries an owner, and the owner surface (/user/oauth-clients) is scoped
-- by this column: an owner lists and manages exactly the rows it names.
--
-- Nullable because the built-in first-party client and every registration that
-- predates this column have no legitimate owner: NULL reads as "system /
-- unclaimed" and an administrator assigns one through the console. The service
-- layer never writes NULL here on a create path.
--
-- ON DELETE SET NULL: a client is the organization's integration, not the
-- owner's, so purging the owner's account must not cascade into the tokens its
-- users hold. The row becomes unclaimed for an administrator to reassign.
--
-- NOTE: no semicolons inside comments - the migration runner splits on them.
ALTER TABLE oauth_clients
    ADD COLUMN owner_user_id BIGINT REFERENCES "user"(id) ON DELETE SET NULL;

CREATE INDEX idx_oauth_clients_owner ON oauth_clients (owner_user_id);
