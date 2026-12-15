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
