-- The way back from migration 004 to release 7ab6053, without losing anything:
-- run as the database owner, in one transaction, with the service stopped, then
-- switch the release back. back-to-ff403fd.sql runs after this one, not instead.
--   psql -v ON_ERROR_STOP=1 -1 -d ceratine_av -f back-to-7ab6053.sql
SET ROLE ceratine_av_owner;
ALTER TABLE server_days RENAME COLUMN server TO customer;
ALTER TABLE server_days RENAME TO customer_days;
REVOKE UPDATE (token_hash, key_made_at, expires_at) ON servers FROM "ceratine-av";
ALTER TABLE servers DROP COLUMN key_made_at;
ALTER INDEX servers_name RENAME TO customers_name;
ALTER TABLE servers RENAME TO customers;
DELETE FROM schema_migrations WHERE name='004_servers.sql';
RESET ROLE;
