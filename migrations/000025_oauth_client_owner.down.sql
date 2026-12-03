DROP INDEX idx_oauth_clients_owner;
ALTER TABLE oauth_clients DROP COLUMN owner_user_id;
