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
