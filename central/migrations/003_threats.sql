-- The threat database: entries as data, read from public sources and added by
-- hand, the signed threat list made of them, and the customers who fetch it.

-- It is called Admin, everywhere.
ALTER TABLE staff RENAME TO admins;

-- A feed client is a customer's VPN Center. Its key no longer dies by itself
-- after a year: it works until somebody withdraws it.
ALTER TABLE native_feed_clients RENAME TO customers;
ALTER TABLE customers ALTER COLUMN expires_at DROP NOT NULL;
ALTER TABLE customers ADD COLUMN last_fetched_at timestamptz, ADD COLUMN last_release bigint;
CREATE UNIQUE INDEX customers_name ON customers(lower(name)) WHERE revoked_at IS NULL;

-- A sign-in under way lives in a sealed cookie now: nobody can fill a table.
DROP TABLE auth_flows;

-- A form somebody sent that still needs their second factor, or that was not
-- right: they come back to it with nothing lost.
CREATE TABLE drafts (
 id_hash text PRIMARY KEY CHECK(length(id_hash)=64),
 subject text NOT NULL REFERENCES admins(subject), path text NOT NULL,
 form jsonb NOT NULL, error text NOT NULL DEFAULT '', expires_at timestamptz NOT NULL
);

-- The spare signing key, known from day one, and the moment each took over. The
-- first key stays where it was, in native_registry. Rows are only ever added.
CREATE TABLE publisher_keys (
 epoch bigint PRIMARY KEY CHECK(epoch BETWEEN 2 AND 9007199254740991),
 key_id text NOT NULL UNIQUE CHECK(length(key_id)=64),
 public_key bytea NOT NULL CHECK(octet_length(public_key)=32),
 pinned_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE publisher_rotations (
 epoch bigint PRIMARY KEY REFERENCES publisher_keys(epoch),
 rotated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE sources (
 id text PRIMARY KEY CHECK(id ~ '^[a-z0-9]{2,40}$'),
 enabled boolean NOT NULL DEFAULT true,
 every_days integer NOT NULL DEFAULT 7 CHECK(every_days BETWEEN 1 AND 90),
 licence text, accepted_at timestamptz, accepted_by text,
 live_refresh bigint, fresh_at timestamptz,
 next_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE refreshes (
 id bigserial PRIMARY KEY, source text NOT NULL REFERENCES sources(id),
 state text NOT NULL CHECK(state IN ('running','waiting','live','replaced','undone','refused','unchanged','failed')),
 reason text NOT NULL DEFAULT '', started_by text NOT NULL,
 started_at timestamptz NOT NULL DEFAULT now(), finished_at timestamptz,
 decided_by text, decided_at timestamptz,
 revision text NOT NULL DEFAULT '', digest text NOT NULL DEFAULT '', licence text,
 bytes bigint NOT NULL DEFAULT 0, threats integer NOT NULL DEFAULT 0, entries integer NOT NULL DEFAULT 0,
 added integer NOT NULL DEFAULT 0, removed integer NOT NULL DEFAULT 0,
 left_out jsonb NOT NULL DEFAULT '{}', sample jsonb NOT NULL DEFAULT '[]', content bytea
);
CREATE INDEX refreshes_source ON refreshes(source,id DESC);
ALTER TABLE sources ADD FOREIGN KEY(live_refresh) REFERENCES refreshes(id);

CREATE TABLE threats (
 id text PRIMARY KEY CHECK(length(id)<=140),
 source text NOT NULL REFERENCES sources(id), key text NOT NULL,
 kind text NOT NULL CHECK(kind IN ('malware','driver','certificate','remote_tool')),
 level text NOT NULL CHECK(level IN ('critical','high','medium','low')),
 name text NOT NULL, about text NOT NULL, reference text NOT NULL DEFAULT '',
 licence text NOT NULL, revision text NOT NULL DEFAULT '', refresh bigint,
 created_by text, came_at timestamptz NOT NULL DEFAULT now(),
 withdrawn_at timestamptz, withdrawn_by text, withdrawn_note text NOT NULL DEFAULT '',
 UNIQUE(source,key)
);
CREATE TABLE entries (
 threat text NOT NULL REFERENCES threats(id),
 type text NOT NULL CHECK(type IN ('sha256','authentihash','certificate','name','file','publisher','domain')),
 value text NOT NULL, issuer text NOT NULL DEFAULT '',
 file text NOT NULL DEFAULT '', note text NOT NULL DEFAULT '',
 files text NOT NULL DEFAULT '', held text NOT NULL DEFAULT '', good text NOT NULL DEFAULT '',
 revision text NOT NULL DEFAULT '', refresh bigint,
 came_at timestamptz NOT NULL DEFAULT now(), withdrawn_at timestamptz,
 PRIMARY KEY(threat,type,value,issuer)
);
CREATE INDEX entries_value ON entries(value);

-- Fingerprints we let through for everybody, whatever a source says.
CREATE TABLE allowed (
 sha256 text PRIMARY KEY CHECK(sha256 ~ '^[0-9a-f]{64}$'),
 name text NOT NULL, note text NOT NULL,
 allowed_by text NOT NULL, allowed_at timestamptz NOT NULL DEFAULT now(),
 ended_by text, ended_at timestamptz
);
-- Files known to be fine: sorted raw fingerprints, 32 bytes each. The backup
-- leaves the bytes out; the next refresh brings them back.
CREATE TABLE known_good (
 source text PRIMARY KEY REFERENCES sources(id),
 refresh bigint NOT NULL REFERENCES refreshes(id), hashes bytea NOT NULL
);

-- The threat list: a number for each content, and its newest signature.
CREATE TABLE threat_lists (
 release bigint PRIMARY KEY CHECK(release BETWEEN 1 AND 9007199254740991),
 content_sha256 text NOT NULL, artifact bytea, artifact_sha256 text NOT NULL,
 packed integer NOT NULL, unpacked integer NOT NULL,
 counts jsonb NOT NULL, why text NOT NULL, built_at timestamptz NOT NULL
);
CREATE TABLE threat_list_signatures (
 release bigint NOT NULL REFERENCES threat_lists(release),
 key_epoch bigint NOT NULL, key_id text NOT NULL,
 issued_at timestamptz NOT NULL, expires_at timestamptz NOT NULL,
 etag text NOT NULL, envelope bytea NOT NULL,
 PRIMARY KEY(release,key_epoch,issued_at)
);
-- How much each customer asked, never what.
CREATE TABLE customer_days (
 customer text NOT NULL REFERENCES customers(id), day date NOT NULL,
 lists integer NOT NULL DEFAULT 0, lookups integer NOT NULL DEFAULT 0, fingerprints integer NOT NULL DEFAULT 0,
 PRIMARY KEY(customer,day)
);
