# Ceratine's threat database

The private repository behind <https://av.ceratine.com>: one database of malicious
files, abused drivers, stolen certificates and remote-control tools, filled from
public sources that allow commercial use and from what we find ourselves. Each
customer's VPN Center fetches it as a signed threat list.

It is not an antivirus on its own. The checking is done by the Ceratine VPN client
on the customer's machines, beside the antivirus that runs there. An unknown file
is unknown, never "clean".

| Read | For |
| --- | --- |
| [docs/ADMIN-SITE.md](docs/ADMIN-SITE.md) | The service, the sources, the site, running and testing it |
| [docs/THREAT-LIST.md](docs/THREAT-LIST.md) | What customers fetch and ask, and the two signing keys |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | The live server, the upgrade and the way back |
| [docs/BACKUP.md](docs/BACKUP.md) | The nightly copy and restoring it |
| [docs/NATIVE-RELEASES.md](docs/NATIVE-RELEASES.md) | The rule format's signed releases, not in use |
| [VALIDATION.md](VALIDATION.md) | What was tested, and what it said |

Requires Go 1.27.4 and PostgreSQL 14 or later.

## The rule format and its engine

Beside the database, and not used by the site: our own file rules
(`ceratine-native/1`), their matcher and its sandbox. It is kept, with its 38
fixtures, until it can do two things it cannot today: carry thousands of rules
over a large file, and run on Windows. No page and no document offers it to a
customer before that.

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
The service uses pinned PostgreSQL/OIDC/JOSE libraries. Their retained
notices are in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md); the native matcher
does not import those libraries.

### Building and running it

Linux scanning requires systemd with accessible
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

On a stock Ubuntu 24.04 desktop the sandbox does not start, because the system
refuses its namespaces, and the scan says so instead of running without it.

### Design and fixtures

Canonical design: `~/Development/VPN-Docs/native-engine/SPECIFICATION.md` and its
schemas. `engine/testdata/semantics-v1/` is a pinned acceptance snapshot of the
reviewed 2026-12-14 design, containing 38 benign cases and 12 rule documents.
`ORIGIN.json` records their exact hashes. Update fixtures only after reviewing a
semantic change in the canonical design; they are not a second editable spec.
