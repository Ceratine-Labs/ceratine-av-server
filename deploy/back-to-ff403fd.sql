-- The way back from migration 003 to release ff403fd, without losing anything:
-- run as the database owner, in one transaction, with the service stopped, then
-- switch the release and the configuration back. The new tables stay where they
-- are; the older service does not look at them, and migrate of a newer release
-- starts from here again (003 is taken off the books).
-- With migration 004 on the books, back-to-7ab6053.sql runs first, in the same one.
--   psql -v ON_ERROR_STOP=1 -1 -d ceratine_av -f back-to-7ab6053.sql -f back-to-ff403fd.sql
SET ROLE ceratine_av_owner;
ALTER TABLE admins RENAME TO staff;
DROP INDEX customers_name;
ALTER TABLE customers RENAME TO native_feed_clients;
-- Keys made since have no end date, and the older service wants one.
UPDATE native_feed_clients SET expires_at=now()+interval '365 days' WHERE expires_at IS NULL;
ALTER TABLE native_feed_clients ALTER COLUMN expires_at SET NOT NULL;
CREATE TABLE auth_flows (
 token_hash text PRIMARY KEY, state text NOT NULL, nonce text NOT NULL,
 verifier text NOT NULL, subject text NOT NULL DEFAULT '', expires_at timestamptz NOT NULL
);
GRANT SELECT, INSERT, DELETE ON auth_flows TO "ceratine-av";
-- Going forward again means applying 003 anew, so its own tables step aside.
CREATE SCHEMA IF NOT EXISTS after_003;
ALTER TABLE native_feed_clients DROP COLUMN last_fetched_at, DROP COLUMN last_release;
ALTER TABLE drafts SET SCHEMA after_003;
ALTER TABLE publisher_keys SET SCHEMA after_003;
ALTER TABLE publisher_rotations SET SCHEMA after_003;
ALTER TABLE sources SET SCHEMA after_003;
ALTER TABLE refreshes SET SCHEMA after_003;
ALTER TABLE threats SET SCHEMA after_003;
ALTER TABLE entries SET SCHEMA after_003;
ALTER TABLE allowed SET SCHEMA after_003;
ALTER TABLE known_good SET SCHEMA after_003;
ALTER TABLE threat_lists SET SCHEMA after_003;
ALTER TABLE threat_list_signatures SET SCHEMA after_003;
ALTER TABLE customer_days SET SCHEMA after_003;
DELETE FROM schema_migrations WHERE name='003_threats.sql';
RESET ROLE;
