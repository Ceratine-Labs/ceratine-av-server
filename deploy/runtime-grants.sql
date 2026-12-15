-- Run as the database owner/superuser in the dedicated ceratine_av database,
-- after every migration. Migrations belong to NOLOGIN ceratine_av_owner; the OS
-- user uses peer auth. Running it again changes nothing.
REVOKE ALL ON DATABASE ceratine_av FROM PUBLIC;
GRANT CONNECT ON DATABASE ceratine_av TO "ceratine-av";
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO "ceratine-av";
GRANT SELECT ON ALL TABLES IN SCHEMA public TO "ceratine-av";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "ceratine-av";

-- Sign-in and admins.
GRANT INSERT ON admins, sessions, logout_replays, drafts, audit, settings TO "ceratine-av";
GRANT UPDATE ON admins, sessions, settings TO "ceratine-av";
GRANT DELETE ON sessions, logout_replays, drafts TO "ceratine-av";

-- The threat database. Nothing in it is ever deleted: entries are withdrawn,
-- refreshes decided, allowances ended. The activity log can only grow.
GRANT INSERT ON sources, refreshes, threats, entries, allowed, known_good, server_days TO "ceratine-av";
GRANT UPDATE ON sources, refreshes, threats, entries, allowed, known_good, server_days TO "ceratine-av";

-- A published list keeps its number and its digest for good; only its bytes are
-- let go of once newer ones have taken their place, and old signatures.
GRANT INSERT ON threat_lists, threat_list_signatures TO "ceratine-av";
GRANT UPDATE (artifact) ON threat_lists TO "ceratine-av";
GRANT DELETE ON threat_list_signatures TO "ceratine-av";

-- Servers: added, given another key and withdrawn, never renamed.
GRANT INSERT ON servers TO "ceratine-av";
GRANT UPDATE (token_hash, key_made_at, expires_at, revoked_at, last_fetched_at, last_release) ON servers TO "ceratine-av";

-- The signing identity. Keys are added, never changed; PostgreSQL wants one
-- UPDATE column for FOR SHARE, and this boolean can only stay true.
GRANT INSERT ON native_registry, publisher_keys, publisher_rotations TO "ceratine-av";
GRANT UPDATE (singleton) ON native_registry TO "ceratine-av";

-- The rule format's own tables, unused by the site until the engine is ready.
GRANT INSERT ON catalogue_items, artifacts, artifact_items, validations, releases, native_publications TO "ceratine-av";
GRANT UPDATE ON catalogue_items, artifacts, releases TO "ceratine-av";
