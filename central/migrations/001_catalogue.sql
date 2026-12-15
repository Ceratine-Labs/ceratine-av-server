CREATE TABLE staff (
 subject text PRIMARY KEY CHECK (length(subject) BETWEEN 1 AND 255),
 email text NOT NULL UNIQUE, name text NOT NULL,
 role text NOT NULL CHECK (role IN ('admin','reviewer')),
 enabled boolean NOT NULL DEFAULT true,
 updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE auth_flows (
 token_hash text PRIMARY KEY, state text NOT NULL, nonce text NOT NULL,
 verifier text NOT NULL, subject text NOT NULL DEFAULT '',
 expires_at timestamptz NOT NULL
);
CREATE TABLE sessions (
 token_hash text PRIMARY KEY, subject text NOT NULL REFERENCES staff(subject),
 sid text NOT NULL, csrf text NOT NULL, auth_time timestamptz NOT NULL,
 acr text NOT NULL, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX sessions_subject_sid ON sessions(subject,sid);
CREATE TABLE logout_replays (jti text PRIMARY KEY, expires_at timestamptz NOT NULL);
CREATE TABLE catalogue_items (
 fingerprint text PRIMARY KEY CHECK (length(fingerprint)=64),
 kind text NOT NULL CHECK (kind IN ('source','rule')), item_id text NOT NULL,
 document jsonb NOT NULL,
 state text NOT NULL DEFAULT 'review' CHECK (state IN ('review','approved','rejected')),
 reviewed_by text, reviewed_at timestamptz, review_note text NOT NULL DEFAULT '',
 CHECK ((state='review') OR (reviewed_by IS NOT NULL AND reviewed_at IS NOT NULL AND length(review_note)>0))
);
CREATE INDEX catalogue_item_identity ON catalogue_items(kind,item_id);
CREATE TABLE artifacts (
 hash text PRIMARY KEY CHECK(length(hash)=64), label text NOT NULL,
 rules bytea NOT NULL CHECK(octet_length(rules)<=1048576),
 fixtures jsonb NOT NULL, fixtures_hash text NOT NULL, fixtures_updated_at timestamptz NOT NULL DEFAULT now(),
 created_by text NOT NULL, created_at timestamptz NOT NULL DEFAULT now(),
 UNIQUE(hash,fixtures_hash)
);
CREATE TABLE artifact_items (
 artifact_hash text NOT NULL REFERENCES artifacts(hash),
 fingerprint text NOT NULL REFERENCES catalogue_items(fingerprint),
 PRIMARY KEY(artifact_hash,fingerprint)
);
CREATE TABLE validations (
 id bigserial PRIMARY KEY, artifact_hash text NOT NULL REFERENCES artifacts(hash),
 fixtures_hash text NOT NULL, passed boolean NOT NULL, report jsonb NOT NULL,
 actor text NOT NULL, engine_build text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE releases (
 sequence bigserial PRIMARY KEY, artifact_hash text NOT NULL REFERENCES artifacts(hash),
 validation_id bigint NOT NULL REFERENCES validations(id),
 approved_by text NOT NULL, note text NOT NULL CHECK(length(note)>0),
 created_at timestamptz NOT NULL DEFAULT now(), expires_at timestamptz NOT NULL,
 revoked_at timestamptz, revoked_by text, revoke_note text,
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '7 days')
);
CREATE TABLE audit (
 id bigserial PRIMARY KEY, actor text NOT NULL, action text NOT NULL,
 target text NOT NULL, detail text NOT NULL, created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE settings (key text PRIMARY KEY, value jsonb NOT NULL);
