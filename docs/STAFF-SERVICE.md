# Central AV staff service

The central service is for Ryan and explicitly authorised Ceratine employees.
Customers use their own VPN dashboards for profiles, assignments and device
activity. This service has no customer registration, profile or machine tables.

## Staff service

The standalone Go HTTP service uses PostgreSQL for staff grants, browser sessions,
source and rule revisions, artifacts, test evidence, release approvals and audit.
The embedded frontend has Definitions, Releases, Staff access and Activity pages,
light/dark themes and one shared information control for explanatory text.

Upload a native rule document and benign acceptance tests, inspect each source
and rule revision, record the commercial permission decision, run tests, then
approve the release. Reviewers can stage, test and review. Administrators also
manage staff, approve releases and revoke approvals. Sensitive administrator
actions require a second factor (`acr=2`) authenticated within five minutes.

An enabled native publisher signs approvals atomically; **Signed** identifies
those releases. See [native release setup and verification](NATIVE-RELEASES.md).
Customer enrollment, caches and client wiring remain PM task
`01a27650-ddc6-73ea-807a-d02e94de861f`. Existing Defender/YARA delivery is unchanged.

## Local setup

Build separate static worker and service binaries:

```sh
CGO_ENABLED=0 go build -o bin/ceratine-av ./cmd/ceratine-av
CGO_ENABLED=0 go build -o bin/ceratine-av-server ./cmd/ceratine-av-server
chmod 0755 bin/ceratine-av bin/ceratine-av-server
bin/ceratine-av-server keygen --key /absolute/private/auth-center.pem
```

`keygen` refuses to overwrite an existing file and prints only the public JWKS.
Use `public-key --key ...` to retrieve that public half again. Keep the private
P-256 key and configuration JSON mode `0600`; symlinks are refused. Copy
`config.example.json` to a private path, fill its actual values, and set its mode
before use. Do not place a database password or private key in Git.

The HTTP listener must use a loopback IP. HTTPS is required for public origins;
plain HTTP is accepted only on a literal loopback IP for local testing. The
service validates the Host header against `base_url`, ignores forwarded identity
headers, and expects the reverse proxy to preserve the original Host. No inbound
firewall change is needed for local development.

Apply migrations explicitly against the AV database, then grant the first admin:

```sh
bin/ceratine-av-server migrate --config /absolute/private/av.json
bin/ceratine-av-server staff --config /absolute/private/av.json \
  --subject EXACT_AUTH_CENTER_SUBJECT --email staff@example.com \
  --name 'Staff administrator' --role admin
bin/ceratine-av-server sync-access --config /absolute/private/av.json
bin/ceratine-av-server serve --config /absolute/private/av.json
```

The example email is a placeholder. Subject IDs come from Auth Center; no email
domain or first-login shortcut grants access. The command line is an operator
bootstrap/recovery path, not a second password login. The web form can add or
update staff after the first admin signs in. Updating a staff record invalidates
that person's local AV sessions immediately. The last enabled admin is protected.

Use a dedicated PostgreSQL database and role. Run migrations using a migration
role; production's runtime role needs SELECT/INSERT/UPDATE on application tables,
DELETE on transient auth records, and sequence usage. Audit, validation and
release records are not removed by the service. Deny runtime UPDATE/DELETE on
audit and validation history and DELETE on release/catalogue tables. The current
migration creates ordinary tables: deployment must apply these grants and backup
policies before exposing the service. A database superuser can alter history;
this is not an externally tamper-evident audit store.

## Auth Center registration

Follow the existing Auth Center contract in
`ceratine-auth/docs/connect/GUIDE.md` and `docs/apps/CONTRACT.md`.

1. On Service Manager, register/enable the Ceratine AV application code (proposed
   `ceratine-av`; use the actual assigned code) for Auth Center.
2. Register this installation as an application system with base URL
   `https://av.ceratine.com`, empty base path and the public JWKS from `keygen`.
   Registration is performed through Service Manager or Auth Center staff tools;
   this repository does not automate approval or send invitations.
3. Save the returned client ID and issuer in the private configuration. Enable
   the Auth Center application's second-factor requirement for this staff app.
4. Grant the exact staff subjects locally and run `sync-access`. Only enabled
   staff receive an admin-place mapping. A mismatched returned subject fails the
   sync instead of linking someone by email.

Implemented routes match Auth Center's existing client registration:

| Route | Behaviour |
| --- | --- |
| `GET /auth/start` | Code + PKCE S256, state, nonce, optional issuer validation; fixed landing page |
| `GET /auth/callback` | ES256/private_key_jwt exchange; signed ID-token issuer, audience/azp, nonce, time and verified-email checks; explicit local subject grant |
| `POST /auth/backchannel-logout` | Signature, audience/issuer, event, age and replay checks; sid-scoped or whole-subject revocation |
| `GET /login?s=logout` | Explicit sign-in page; no automatic login loop |

The client assertion audience for token exchange is the issuer, matching the
working VPN integration and Auth Center's oidc-provider configuration. API report
assertions use `<issuer>/api`. All network endpoints must share the configured
issuer origin; redirects are refused and responses are bounded to 256 KiB/10 s.
OIDC and JOSE verification use established libraries, not custom cryptography.

Staff mappings are sent deliberately with the Sync staff access button/CLI.
The badge is pending after a local change and stale after 24 hours. Local grants
remain authoritative. Auth Center bans/sign-outs invalidate sessions through its
back-channel. Sessions have an eight-hour maximum; deployment must verify logout
delivery. Disabling an application at Auth Center blocks new logins, but is not
claimed to synchronously invalidate existing local sessions without a logout.
For an immediate AV shutdown/revocation, disable local staff access or stop the
service. There is no local password fallback.

## Catalogue review and refresh

No upstream URL is fetched by the web server. Source origins are retained as
provenance data; they are not executable imports. An operator submits exact pinned
bytes after source/licensing review. This avoids automatic imports, accidental
license mixing, and web-controlled outbound fetching. No ClamAV/YARA/Sigma rules
or third-party feeds were copied into this service.

Rules are compiled and tests evaluated only in the existing isolated native Linux
worker. Missing isolation fails the action; there is no in-process fallback.
Artifacts are deduplicated by exact rules SHA-256. Source revision identity covers
its whole provenance record. Rule revision identity also includes those source
identities. A changed revision, permission or notice requires fresh review even
when the rule body is unchanged. Actual permission is a human review decision;
the engine validates the metadata format, not ownership or legal sufficiency.

Test suite format:

```json
[
  {"name":"benign marker","base64":"Q0VSQVRJTkU=","matches":["Exact"]},
  {"name":"clean sample","base64":"b3JkaW5hcnkgdGV4dA==","matches":[]}
]
```

This example works with `engine/testdata/semantics-v1/rules/exact.json`. It is an
original benign fixture, **not a malware signature feed**. Files are never
executed. Limits: 2–64 cases, 1 MiB each, 2 MiB total decoded bytes; a negative case and a passing positive case for every public detection rule
are mandatory. Uploads are bounded to 6 MiB. Validation runs take at
most two minutes, under the worker's existing tighter per-file/session ceilings.

Test suites can be replaced explicitly without deleting earlier evidence. A
release needs approved source/rule revisions reviewed within seven days and a
passing test run within 24 hours for that exact artifact, test-suite hash and
worker-executable hash. Approval expires after seven days; renewal is another
deliberate approval with the same checks, never automatic re-signing.

To recover an expired approval: inspect current provenance/permission, refresh
each stale review, run tests, verify identity, then approve with a new note.
History remains intact. Withdrawing a source/rule approval also revokes all
release approvals containing it. An interrupted retest blocks reuse of old
passing evidence. Restoring an old test suite still requires another test run.
Revoking an approval does not itself notify customers;
signed revocation distribution is part of the pending integration task.

## HTTP and verification

Authenticated staff can read `GET /api/artifacts`, `/api/artifacts/{sha256}` and
`/api/releases`. Mutations use `POST /actions/{stage,tests,validate,review,promote,
revoke,staff,sync,logout}` with the browser session, exact Origin and CSRF token.
The separate bearer-authenticated `/api/antivirus-native-bundle` serves native
signed releases. Lists show the latest 100 records; full
history remains in PostgreSQL. Do not treat these internal JSON responses as the
versioned endpoint contract for VPN enrollment or caches.

Run the focused integration check without using the host's databases:

```sh
bash scripts/test-central.sh
```

The script makes a private temporary PostgreSQL cluster with Unix sockets only,
builds the worker, runs the central service tests with the race detector and
removes that cluster on exit. PostgreSQL 14 tools are the default; set
`CERATINE_TEST_PG_BIN` for another installed version. Auth tests use local signed
token fixtures and a mock Auth Center; they do not contact production or create
real people.

Optional browser smoke: set `CERATINE_AV_BROWSER_SCRIPT` to the absolute path of
`scripts/browser-smoke.mjs`, `CERATINE_PLAYWRIGHT_MODULE` to the installed
Playwright `index.mjs`, `CERATINE_BROWSER_EXECUTABLE` to Chromium and
`CERATINE_AV_SCREENSHOTS` to a temporary output directory, then run the same
script with `-run TestBrowserScreens -v`.

## Deployment

The staff service is live at <https://av.ceratine.com>. PostgreSQL, TLS, staff-only
Auth Center registration, second-factor requirement, native worker isolation,
back-channel delivery and a backup restore were verified on 15 December 2026.
See [deployment and recovery](DEPLOYMENT.md) for actual configuration, evidence
and remaining acceptance. Real-account sign-in/fresh approval is still pending
Ryan's interactive check; customer enrollment/cache/client rollout remains separate.

The source catalogue workflow does not establish malware effectiveness. Real
corpus evaluation, false-positive evaluation, Windows isolation and packaging,
signed release delivery and the customer pilot remain separately tracked work.
