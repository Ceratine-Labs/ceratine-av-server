# The threat database — 15 December 2026

Run on the workstation; nothing here touched the live server or a customer's
machine. What was not proven is at the end.

## Tests

```text
$ bash scripts/test-central.sh                 (race detector, private PostgreSQL 14)
ok  github.com/Ceratine-Labs/ceratine-av-server/central   10.717s
$ go test -race ./sources ./release ./engine -count=1
ok  .../sources  2.653s
ok  .../release  1.123s
ok  .../engine   1.147s
$ bash scripts/test-upgrade.sh
Upgrade, backup and way back: all as they should be.
```

- Every test works through the role `deploy/runtime-grants.sql` describes, so a
  grant that is missing on the server fails here.
- The three tests of the rule format's catalogue run the rules in the test's own
  process on this PC: its Ubuntu does not let the worker's sandbox start (audit
  F7). `worker/`'s own tests of the isolation were not run here.
- `TestBrowser` (Chromium 148, Playwright) signs in against the mock Auth Center,
  presses 59 buttons and signs out, every form sent by the browser itself, then
  opens every page at 1900 and 390 px, light and dark: no script error, no failed
  request, nothing wider than the window, nothing cut off in a card. With the old
  `Referrer-Policy: no-referrer` put back, the same run fails at its first button:
  `403 POST /actions/source-accept`.
- `TestSignInCannotBeCrowdedOut`: 1,100 visits to `/auth/start`, then a sign-in.
- `TestTheSpareKeyTakesOver`: a client carrying both keys takes the list of the
  second one, without a change; an unpinned key cannot rotate in.

## The real import

`TestMeasure`, 15 December 2026, all ten sources over the internet into a private
PostgreSQL, without the race detector:

| Source | Threats | Entries | Distinct | Not served |
| --- | --- | --- | --- | --- |
| LOLRMM | 353 | 2,080: 398 names, 881 files, 69 publishers, 732 addresses | | |
| LOLDrivers | 705 | 2,316 SHA-256, 2,048 Authenticode | 2,231 and 1,908 | 1 driver Windows ships |
| ReversingLabs | 931 | 932 serials | 932 | 24 short serials |
| Cisco Talos | 134 | 7,225 SHA-256 | 7,196 | 2 known good |
| ESET | 152 | 6,166 | 6,143 | 1 known good |
| WithSecure | 11 | 2,441 | 2,385 | |
| PRODAFT | 38 | 2,910 | 2,788 | 2 known good |
| ThreatLabz | 20 | 239 | 239 | |
| Volexity | 31 | 717 | 707 | 2 known good |
| MISP warning lists | | 863,715 known good files | 863,715 | never |

19,425 distinct malware fingerprints in the six sets. Against the audit's figures:

- **Malware, 69 fewer than 19,494.** 18 are files ESET itself calls clean. 31 are
  Authenticode fingerprints in one ESET report, not files'. The rest are
  encryption keys, certificate thumbprints, digits inside an address, strings a
  YARA rule looks for and bytes of a PDF and an EXE that look like a fingerprint.
- **Drivers, 2,231 of 2,237.** Six are Microsoft's own: afd.sys, csc.sys,
  termdd.sys and Defender's ksld.sys. Authenticode 1,908 of 1,913 for the same
  reason. Of 720 drivers 705 are here: 11 name no SHA-256, four were Microsoft's
  alone.
- **Certificates: all 931 rules, 932 serials.** 24 serials are 3 to 8 digits long;
  without an issuer they are kept and not served.
- **Tools: 358 in the list, 353 here.** Four are named twice, and one is Windows'
  own remote desktop. 190 publishers, 55 file names and 70 addresses were left out
  as too broad: the list names Microsoft as publisher of four of its tools.

All 21,731 fingerprints of files were looked up in NIST's NSRL through CIRCL
hashlookup. Seven malware entries are ordinary programs (WinRAR, 7-Zip, PsExec,
SQL Server and three more): they head `sources/known-good.txt`. The same check
showed that one ESET report's SHA-1 and SHA-256 lists do not go together line by
line; that kind is recognised and not matched up.

## Size and speed

| | |
| --- | --- |
| The first threat list | 2,350 threats, 21,612 files, 1,907 Authenticode, 908 certificates, 353 tools |
| Unpacked, packed, as served | 3,260,527, 1,113,868 and 1,486,057 bytes |
| Reading all ten sources | 57 s, 143 MB |
| Accepting them all; making and signing the list | 1.8 s; 0.7 s |
| Fetching the list over loopback | 8 ms |
| Lookup of 1, 100, 1,000 fingerprints (half under) | 3.0, 5.0, 17.2 ms; slowest of 50: 11.6, 8.8, 26.2 ms |
| Searching for "anydesk" | 65 ms |
| Memory, the real program reading all ten under the live unit's limits (512 MB) | 299 MB at most, 54 s |
| The database afterwards | 47 MB |

## Not proven

- Nothing ran on the live server: no migration there, no refresh from its address,
  no real Auth Center. Adding an admin by email was tested against a mock of
  `PUT /api/v1/access` written from the Auth Center's own code.
- No client or VPN Center has read a list from this service. `release.Verify` and
  the list's reader accept it in the tests here.
- False alarms on real machines: unknown. No fingerprint of a customer's machine
  has been compared with the list.
- The copy to the other server went to a folder on this PC, through the script's
  own rsync, not over ssh.
- The whole repository's test suite was not run.

# Native signed publication — 15 December 2026

Application `4b23211` deployed. Public feed auth/revocation, two-migration backup
restore, private key backups, exact binary hashes and runtime registry lock grants
passed. Production catalogue remains empty. See `docs/DEPLOYMENT.md`.

- `GOMAXPROCS=2 go test -race -p 1 ./release ./engine -count=1`: PASS
  (release 1.815s; engine 1.987s). Reviewed framing vector, tampering, strict
  parsing, floors, rotation/rollback, expiry and clock/capability tests passed.
- Three-second envelope fuzz smoke: PASS, 7 executions; this is a small smoke,
  not substantial fuzzing coverage.
- `scripts/test-central.sh -v` with the existing browser variables: PASS,
  central 32.823s. Nine top-level tests, real isolated worker and private
  PostgreSQL, including transactional publication and feed credential/revocation
  behaviour. Ten browser screenshots; signed badge and publication control
  asserted, light/dark reviewed. Real Auth Center remains outside local tests.
- Final static worker: `go test -race -p 1 ./worker -run
  '^TestIsolatedAcceptance$' -count=1`: PASS (3.568s), all 38 reviewed fixtures.
- Static service build, JavaScript/shell syntax and diff whitespace checks pass.
- Untouched snapshot/scanner packages were not rerun in this extension; their
  earlier checks are below. Durable consumer state, contract 16 and Windows
  runtime integration are not implemented or claimed by these checks.

# Local verification — 2026-12-15

This records the original matcher and Linux reference implementation. It does
not certify production malware coverage, the Windows runtime, central hosting
or feed signature/enrollment integration.

## Actual checks

The static CLI was built with:

```sh
CGO_ENABLED=0 go build -o /tmp/codex-native-implementation/ceratine-av ./cmd/ceratine-av
chmod 0755 /tmp/codex-native-implementation/ceratine-av
```

The final focused run used the real sandboxed executable for all 38 acceptance
fixtures and root-scanner integration. It also ran the Go race detector on the
supervisor, engine and snapshot packages:

```text
$ GOMAXPROCS=2 CERATINE_TEST_WORKER=/tmp/codex-native-implementation/ceratine-av go test -race -p 1 ./engine ./worker ./snapshot ./scanner ./cmd/ceratine-av -count=1
ok  github.com/Ceratine-Labs/ceratine-av-server/engine    1.715s
ok  github.com/Ceratine-Labs/ceratine-av-server/worker    6.062s
ok  github.com/Ceratine-Labs/ceratine-av-server/snapshot  1.511s
ok  github.com/Ceratine-Labs/ceratine-av-server/scanner   1.609s
?   github.com/Ceratine-Labs/ceratine-av-server/cmd/ceratine-av [no test files]
```

Covered: strict JSON/schema rejection, finite-gap oracle comparisons, graph
bounds, integer boundaries, unknown semantics, malformed PE fixtures, work/time/
size/output limits, unavailable isolation, cancellation after a confirmed match,
link/FIFO/escape rejection, content replacement with restored mtime, changed
identity, bounded stalled-collector recovery, traversal limits and coverage-gap
reporting. The worker checks the actual cgroup controller files before it reads
rules; the acceptance tests fail if this isolation cannot start.

Two short fuzz smoke runs passed; these are not exhaustive fuzzing:

```text
$ GOMAXPROCS=2 go test ./engine -run '^$' -fuzz '^FuzzCompile$' -fuzztime=3s -parallel=2
PASS (6 baseline seeds; 8 executions)
$ GOMAXPROCS=2 go test ./engine -run '^$' -fuzz '^FuzzPEAndPatternEvaluation$' -fuzztime=3s -parallel=2
PASS (14 baseline seeds; 13,228 executions)
```

A Windows/amd64 static CLI cross-build succeeded. It deliberately reports native
scanning unavailable there; no Windows runtime/install test was performed.

```text
$ CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o /tmp/codex-native-implementation/ceratine-av-windows.exe ./cmd/ceratine-av
exit 0
$ CGO_ENABLED=0 GOARCH=386 go test ./engine -run 'Test(CanonicalAcceptance|StrictRules|Uint32Maximum)$' -count=1
ok github.com/Ceratine-Labs/ceratine-av-server/engine 0.069s
```

No real malware was downloaded or executed. No existing VPN/dashboard full test
suite, production performance study, Windows containment validation, Auth Center
flow, PostgreSQL migration, live TLS check, commit, push or deployment belongs
to this verification. Those remain separate delivery gates.
# The first Admin service — 2026-12-15 (release 68b3438, replaced)

Its catalogue, reviews and releases were tested with nine Go tests, a private
PostgreSQL and the isolated worker. Its browser check loaded pages and never sent a
form, and its Go tests set the `Origin` header by hand: so it passed while no
button worked in any browser (audit F1). The checks above send every form from the
browser itself for that reason.

### 2026-12-15 — anonymous admin sign-in boundary

Anonymous login and callback errors render a separate Ceratine admin sign-in
page. Application navigation, feature names and application CSS/JS are not sent
to anonymous browsers. Authenticated pages use admin terminology.

Focused checks passed: `TestStaffOIDCAndBackchannel`,
`TestHTTPGuardsStaffSyncAndDisabledAccount`, `TestAnonymousAdminLoginBoundary`
and `TestBrowserScreens` using the disposable PostgreSQL harness. Browser
assertions check absent navigation/feature markup and inspect desktop/mobile
login in light/dark themes. Full engine tests were not repeated for this UI fix.
Callback diagnostics record only fixed failure stages, never codes or tokens.

Production checks also passed: anonymous HTML/application assets redirect to
login; administrative APIs return 401; standalone login has no app shell. Ryan
confirmed real admin sign-in succeeded after deployment. Follow-up terminology
correction covers account validation errors, access-sync errors and activity
labels; internal database identifiers are retained for compatibility.
