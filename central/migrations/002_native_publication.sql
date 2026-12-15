CREATE TABLE native_registry (
 singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton),
 registry_id text NOT NULL, key_epoch bigint NOT NULL CHECK(key_epoch BETWEEN 1 AND 9007199254740991),
 key_id text NOT NULL CHECK(length(key_id)=64), public_key bytea NOT NULL CHECK(octet_length(public_key)=32),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE native_publications (
 sequence bigint PRIMARY KEY REFERENCES releases(sequence),
 registry_id text NOT NULL, key_epoch bigint NOT NULL, key_id text NOT NULL,
 manifest_sha256 text NOT NULL CHECK(length(manifest_sha256)=64),
 envelope bytea NOT NULL CHECK(octet_length(envelope)<=1500000),
 created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE native_feed_clients (
 id text PRIMARY KEY, name text NOT NULL,
 token_hash text NOT NULL UNIQUE CHECK(length(token_hash)=64),
 expires_at timestamptz NOT NULL, revoked_at timestamptz,
 created_at timestamptz NOT NULL DEFAULT now()
);
