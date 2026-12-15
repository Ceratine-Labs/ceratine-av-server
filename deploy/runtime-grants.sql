-- Run as the database owner/superuser in the dedicated ceratine_av database.
-- Migrations belong to NOLOGIN ceratine_av_owner; the OS user uses peer auth.
REVOKE ALL ON DATABASE ceratine_av FROM PUBLIC;
GRANT CONNECT ON DATABASE ceratine_av TO "ceratine-av";
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO "ceratine-av";
GRANT SELECT ON ALL TABLES IN SCHEMA public TO "ceratine-av";
GRANT INSERT ON staff, auth_flows, sessions, logout_replays, catalogue_items,
 artifacts, artifact_items, validations, releases, audit, settings TO "ceratine-av";
GRANT UPDATE ON staff, sessions, catalogue_items, artifacts, releases, settings TO "ceratine-av";
GRANT DELETE ON auth_flows, sessions, logout_replays TO "ceratine-av";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "ceratine-av";

-- Native publication rows are immutable to runtime; registry identity is insert
-- once (singleton), with no runtime UPDATE/DELETE. Credentials are read-only to
-- the HTTP feed and managed through the operator CLI.
GRANT INSERT ON native_registry, native_publications, native_feed_clients TO "ceratine-av";
GRANT UPDATE (revoked_at) ON native_feed_clients TO "ceratine-av";
-- PostgreSQL requires one UPDATE column for FOR SHARE. This constrained boolean
-- can only remain true; runtime still cannot edit registry/key identity.
GRANT UPDATE (singleton) ON native_registry TO "ceratine-av";
