# Native signed releases

**Not in use.** This is the publishing side of our own rule format. Its tables and
code stay in the repository, with their tests; the site, its menu and its API have
no part of it since the threat list took their place, and no release was ever
published. What is live is in [THREAT-LIST.md](THREAT-LIST.md): the same envelope,
the same registry and signing keys, another stream (`threats-v1` beside
`native-v1`).

## Publication

`Store.PublishNative` keeps the fresh MFA, administrator, current source/rule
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
mismatch. Initialization is explicit and refuses replacement. Keys change hands
as [THREAT-LIST.md](THREAT-LIST.md) describes.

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
