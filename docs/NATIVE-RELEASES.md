# Native signed releases

The central publisher now signs native envelopes using the reviewed
`ceratine-av-envelope-v2` contract. This is the publisher part of PM integration
`01a27650-ddc6-73ea-807a-d02e94de861f`; VPN caches, persistent endpoint enrollment
and rollback state, contract 16/profile wiring, Windows containment and installed
pilot validation remain open. Existing Defender/YARA behaviour is unchanged.

## Publication

The staff action becomes **Approve & publish** when an operator-configured signer
is enabled. It retains the existing fresh MFA, administrator, current source/rule
review and exact-worker test gates. The approval and immutable signed bytes are
inserted in the same PostgreSQL transaction. A signing/identity failure rolls the
approval back. A sequence gap after rollback is valid; sequence reuse is not.
The signed record keeps its approval/validation relationship and review history.

The manifest binds registry, stream, release, key ID/epoch, issued/expiry times,
engine/ABI/minimum version, exact rule length and SHA-256. The signature covers
`ceratine-av-envelope-v2`, one zero byte, the four-byte big-endian manifest length,
and the **exact** manifest bytes. Ed25519 comes from Go's standard library.
Default lifetime is seven days. Rules and permission records are the exact bytes
already reviewed and validated; no third-party definition has been imported.

Auth Center's P-256 application key and the Ed25519 feed key are separate. The
feed key is a private 0600 PKCS8 file, outside Git. A dedicated singleton database
record pins registry ID and key identity. Startup and each publication refuse a
mismatch. Initialization is explicit and refuses replacement. Key rotation and
recovery are not implemented as shortcuts to initialization.

Operator setup (private configuration includes the `publisher` object below):

```json
{
  "registry_id": "<new UUID for this registry>",
  "key_epoch": 1,
  "key_path": "/etc/ceratine-av/feed-signing.pem",
  "minimum_engine_version": [0, 1, 0]
}
```

```sh
ceratine-av-server feed-keygen --key /etc/ceratine-av/feed-signing.pem
ceratine-av-server publisher-init --config /etc/ceratine-av/config.json
ceratine-av-server publisher-trust --config /etc/ceratine-av/config.json
```

`feed-keygen` emits only the public half and refuses to overwrite a key.
`publisher-trust` exports public pins with the newest published release floor
(or 1 before first publication). Deliver that export through a trusted local
administrator enrollment channel, including the floor, **never from an untrusted
feed response**. It is not an automatic client enrollment command. Do not reset
registry identity, publication sequences or customer high-water records during
recovery. The backup script includes the feed key at the documented fixed path;
custom key paths need explicit backup configuration.

## Follower access

`GET /api/antivirus-native-bundle` requires a separate bearer read credential.
Staff browser sessions do not grant this machine API. Operator commands create
and revoke per-dashboard credentials; the database stores only token hashes.
Creation is explicit, expires within 366 days and prints its secret once. Redirect
it to a private file; never paste it into a URL, Git, PM or a report:

```sh
umask 077
ceratine-av-server feed-client --config /etc/ceratine-av/config.json \
  --name 'Customer dashboard' --expires '<UTC RFC3339 expiry>' > /private/feed-client.json
ceratine-av-server feed-revoke --config /etc/ceratine-av/config.json --feed-id '<id>'
```

The feed returns the original stored envelope. No latest publication returns
404; a revoked or expired latest publication returns 410, with **no fallback** to
an older signed release. Source/rule withdrawal revokes dependent publications.
Revoking a read credential stops future fetches, not copies already fetched.
Stopping publication does not remotely revoke an offline endpoint's activated
artifact; it remains bounded by signed expiry and local revocation. A remote
signed revocation protocol is not claimed.

## Verification library and remaining consumer work

`release.Verify` enforces bounded strict JSON, canonical base64, the pinned
signature, manifest identity, supported semantics/ABI/numeric version, reliable
clock/expiry, enrollment floors and supplied cross-epoch high-water state before
decoding the exact rules bytes. It rejects duplicate keys, floats, unsafe
integers, malformed UTF-8/surrogates, unsupported constructs in the manifest,
wrong registry, rollback and equal-release equivocation. It never fetches a key.

The returned candidate is authenticated, **not compiled or activated**. Consumers
must validate it through the isolated native worker, recheck time and trust under
the activation lock, then atomically persist high-water state plus the active
artifact before use. They must preserve that state outside disposable caches,
refuse missing/corrupt enrolled state, retain local revocations, cancel on expiry,
and distinguish a failed update from a still-valid active release. Those durable
consumer operations are not yet supplied by this package. Passing nil high-water
state is only appropriate for first enrollment with trusted out-of-band floors.

The 2026-12-14 design signing vectors are pinned under `release/testdata/`.
They use a public test key and benign bytes, never a production trust anchor.
Tests cover the exact framing digest, tampering/ambiguous JSON, first-use floors,
rotation with monotonically increasing release, equivocation, clock rollback,
expiry, MFA/review gates, transactional publication, credential expiry/revocation
and no fallback after release withdrawal. No detection-effectiveness claim follows
from cryptographic or benign-fixture tests.
