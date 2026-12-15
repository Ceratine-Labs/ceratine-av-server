# Ceratine AV server

Private source repository for Ceratine's independent AV platform. Implemented
locally: the original **ceratine-native/1 raw-file matcher**, isolated Linux scan
worker, and **PostgreSQL staff administration service**. This is a development
foundation, not a deployed antivirus service or a claim of malware effectiveness.

## Database and service boundaries

**PostgreSQL** is the agreed database for the central service at
`https://av.ceratine.com`: definition catalogue and provenance, approved releases,
server enrollment/configuration and audit records. The catalogue schema, staff
API/frontend and Auth Center client are implemented locally. Production Auth
Center registration, machine enrollment, signed feed delivery and deployment
remain pending. See [staff service setup and workflow](docs/STAFF-SERVICE.md).
Customer AV profiles, machine assignments and machine activity belong to each
customer's VPN dashboard. VPN servers cache authenticated releases; endpoints
consume their customer's configured feed. PostgreSQL is not needed to run the
standalone matcher tests or CLI below.

## Implemented

- Staff-only dashboard with explicit Auth Center subject grants, reviewer/admin
  roles, PKCE and private-key OIDC login, replay-protected back-channel logout,
  CSRF checks and fresh second-factor authentication for administrator changes.
- PostgreSQL source/rule revision catalogue, pinned provenance and permission
  reviews, exact artifact deduplication, isolated acceptance tests, deliberate
  seven-day release approvals, expiry/revocation history and audit. Changing
  provenance requires another review; an interrupted retest supersedes old
  passing evidence. Approvals are not yet signed or distributed customer feeds.
- Strict bounded rule parsing and validation, provenance fields, exact SHA-256,
  masked bytes/nibbles, finite gaps, exact offsets, uint16/32 guards, condition
  trees, private references and conservative PE32/PE32+ entry-point mapping.
- Three-valued evaluation. An unresolved required condition or safety stop is
  `incomplete`, including when a confirmed detection survives. `complete_no_match`
  means only that this artifact completed against those snapshot bytes.
- One compiled artifact per worker session; one concurrent worker per supervisor
  process; five-minute session limit, 15-second compile/file evaluation deadlines,
  100 million work units/file, 32 MiB snapshots, 512 MiB/5000 files per scan,
  20,000 directory entries, depth 64, 200 matches, 50 errors, 256 KiB worker output.
- Linux no-follow descriptor traversal, regular-file checks, two bounded content
  reads and identity/size/mtime/ctime checks. Files are never executed or changed.
- Linux worker isolation through a systemd cgroup-v2 scope and bubblewrap. The
  launcher reads actual `memory.max`, `memory.swap.max` and `pids.max` before
  consuming input. Limits are 256 MiB, zero swap and 64 tasks; the worker has
  no host filesystem mounts beyond its read-only executable, no inherited secrets
  and separate user/mount/network/PID namespaces. No-new-privileges is set before
  entering the sandbox. Cancellation kills the scope, including descendants.

The engine's Go source uses only the standard library. It contains no ClamAV,
YARA or YARA-X runtime/source implementation or translated third-party rules.
Linux, Go, systemd and bubblewrap are separate dependencies with their own
licenses; this is not a claim of a dependency-free or entirely proprietary stack.
Distribution/license review remains part of release preparation.
The staff service uses pinned PostgreSQL/OIDC/JOSE libraries. Their retained
notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); the native matcher
does not import those libraries.

## Local build and verification

Requires Go 1.27.4. Linux scanning additionally requires systemd with accessible
cgroup-v2 controllers, a working system/user manager, and `/usr/bin/bwrap`.
Host namespace policies must permit the sandbox. Missing prerequisites produce
an unavailable/incomplete result; host security policy is never changed.

```sh
mkdir -p bin
CGO_ENABLED=0 go build -o bin/ceratine-av ./cmd/ceratine-av
chmod 0755 bin/ceratine-av
CERATINE_TEST_WORKER="$PWD/bin/ceratine-av" go test ./engine ./worker ./snapshot ./scanner ./cmd/ceratine-av
```

Static linking is required because the worker has no host libraries mounted.
Do not make the executable writable by other users. The internal `_isolate` and
`_worker` commands are implementation entry points, not supported scan APIs;
the environment marker alone is not a security boundary.

```sh
bin/ceratine-av validate --rules "$PWD/engine/testdata/semantics-v1/rules/exact.json"
bin/ceratine-av scan --rules /approved/rules.json --root /approved/samples --file example.bin
bin/ceratine-av scan --rules /approved/rules.json --root /approved/samples
```

The root is selected locally. Omitting `--file` enumerates that root only. Exit
codes: 0 = validation succeeded or completed with no match; 1 = completed with
matches; 2 = incomplete/unavailable/invalid input. JSON results identify the exact
snapshot hash. Renames, writes after capture and privileged adversaries cannot
be turned into continuous protection by a snapshot scanner. Filesystem metadata
and the second read detect observed instability, not all possible concurrent
write schedules. Snapshot capture and each directory read have a 15-second caller deadline and a
single shared collector slot.
A stalled kernel file read may keep that slot occupied until the OS returns;
subsequent capture requests wait or time out, rather than spawning extra blocked
reads. Cancellation cannot force a kernel I/O operation to finish. Deployment-level supervision should report a persistently occupied collector
as unavailable.

## Remaining delivery work

The signed-envelope verifier and transactional central publisher are implemented;
see [native release setup](docs/NATIVE-RELEASES.md). The PM integration task still
owns durable enrollment/rollback state, consumer expiry enforcement, cache/profile
wiring, contract-16 capability reporting and client packaging. This CLI deliberately accepts explicitly selected local rules;
it is not a network feed enrollment or signature-verification implementation.

Windows AppContainer/Job Object isolation and reparse-safe snapshots are still
required before the Windows client can advertise native-engine availability.
Non-Linux scanning fails unavailable; cross-compilation is not Windows runtime
validation. Existing Defender and YARA protection in the VPN repos is unchanged.

The staff service is deployed at <https://av.ceratine.com>; see
[deployment evidence and recovery](docs/DEPLOYMENT.md). Commercially approved
initial detection feeds, native customer distribution and the customer pilot remain
pending. There are no production malware coverage,
false-positive-rate, performance or replacement-readiness claims yet. Archive
extraction, process memory, real-time interception, quarantine, AMSI/Defender
integration and early-boot monitoring remain later work.

## Design and fixtures

Canonical design: `~/Development/VPN-Docs/native-engine/SPECIFICATION.md` and its
schemas. `engine/testdata/semantics-v1/` is a pinned acceptance snapshot of the
reviewed 2026-12-14 design, containing 38 benign cases and 12 rule documents.
`ORIGIN.json` records their exact hashes. Update fixtures only after reviewing a
semantic change in the canonical design; they are not a second editable spec.

PM task: `01a27650-d699-73f4-a512-206478225154` (native matcher/file inspection).
Staff service: `01a2764a-1929-71a5-859a-3c06b9913339`.
Integration: `01a27650-ddc6-73ea-807a-d02e94de861f`.
Central deployment: `01a2764a-1b51-72f9-9986-e1a109b42632`.
Application commit `9684039` is pushed and deployed; deployment acceptance and
remaining work are recorded in the deployment guide.
