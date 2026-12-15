# Central AV deployment

Deployed 15 December 2026 to `ceratine-home` (`102.211.205.135`), at
<https://av.ceratine.com>. Current application code: `68b3438` (initial service `9684039`); deployment configuration
is tracked in `deploy/`. Ryan authorised commit, push and deployment with `ycp`
and `pd`. This is the administrative catalogue and native publisher; customer cache/endpoint
rollout remains the integration task.

## Installation

- Dedicated OS account `ceratine-av`, no interactive shell, lingering user
  systemd manager. User unit `ceratine-av.service` restarts on failure. Service
  limits: 512 MiB, no swap, 96 tasks, 1024 descriptors; native worker has its
  separate checked 256 MiB/64-task scope. Listener: `127.0.0.1:9005` only.
- Root-owned binaries: `/opt/ceratine-av/releases/4b23211/`; `current` selects the
  service binary. Private JSON pins the exact immutable worker path. Never
  replace a running worker binary in place; update both paths during a release.
- Dedicated PostgreSQL 16 database `ceratine_av`. Tables belong to the NOLOGIN
  role `ceratine_av_owner`; runtime role `ceratine-av` uses local Unix peer
  authentication. No database password or superuser access is given to the app.
  `deploy/runtime-grants.sql` denies runtime schema creation and changes/deletion
  of audit and validation history. Native publication rows and registry/key
  identity cannot be updated by the runtime role. Explicit operator migrations only.
- Private configuration and Auth Center P-256 key live at `/etc/ceratine-av/`,
  mode 0600, readable only by the service account/root. No private material is
  committed. This P-256 key authenticates the app; the separate Ed25519 feed key
  is `/etc/ceratine-av/feed-signing.pem`, also private mode 0600.
- nginx preserves Host, caps uploads at 6 MiB, applies request/connection limits,
  and proxies only to loopback. Access logging is off for this vhost because OIDC
  callback query strings contain temporary codes. Application audit and nginx
  error logging remain. Application pages, application assets and administrative APIs require an explicit AV access grant. Anonymous browsers receive only the standalone Admin sign-in page.
- Let's Encrypt certificate validates `av.ceratine.com`, initially expires
  15 March 2027. Existing certbot renewal plus the hostname-scoped deployment
  hook reloads nginx after successful renewal. No new firewall opening.

Ubuntu's namespace policy initially rejected bubblewrap's network setup.
`deploy/apparmor-ceratine-av` grants `userns` only to the root-owned installed
worker path. It leaves the global restrictions and existing profiles unchanged.
This is an allowance, not a complete AppArmor confinement policy: the worker's
isolation is its verified cgroup and bubblewrap namespaces. The runtime never
changes host policy. This follows Ubuntu's per-program allowance documented in
its [24.04 release notes](https://documentation.ubuntu.com/release-notes/24.04/).

## Identity registration

Service Manager application code `ceratine-av` is enabled for Auth Center,
with invitations off. Registration uses the existing `sm-za` registrar and
customer Ceratine. Persistent installation reference:
`c52c0fb4-0b1f-4c78-9f01-79496d3d1290` (the registrar's installation reference).
Auth Center client `ceratine-av` has base URL `https://av.ceratine.com`, empty
base path and the service's public JWKS. Its application requires a second factor.

Only Ryan's existing platform administrator subject was initially granted administrator
access and synced. Other accounts, including another account with the same
person's display name, are not automatically granted. Additional administrative accounts require
explicit local grants. No invitations or emails were sent by deployment.

## Operations and recovery

For user service operations, as root:

```sh
av_uid=$(id -u ceratine-av)
runuser -u ceratine-av -- env XDG_RUNTIME_DIR=/run/user/$av_uid \
  DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$av_uid/bus \
  systemctl --user status ceratine-av
journalctl _SYSTEMD_USER_UNIT=ceratine-av.service --since '10 min ago'
```

The root-owned `ceratine-av-backup.timer` runs at 02:50 UTC plus up to five
minutes jitter. It atomically saves a PostgreSQL custom dump, private config/key,
selected release and checksums in `/var/backups/ceratine-av/`, mode 0700, retaining
14 days. The native feed key is included. Secrets remain private; backup files
  must never enter Git or reports.
A private off-host recovery copy was saved on Ryan's workstation under
`~/.local/share/ceratine-av/backups/2026-12-15/`. Ongoing off-host replication and
backup failure alerting are not configured yet.

Restore a dump into a **new isolated database first**, with `pg_restore
--exit-on-error --no-owner`. Compare schema and relevant row counts before any
production cutover. Preserve the separate signing/config files. On a new host,
recreate roles, run reviewed migrations and apply runtime grants. Never restore
on top of the live database as an unreviewed deployment step. Keep the prior
immutable release for rollback; switch the service and configured worker path
back together only if the schema remains compatible. The earlier `9684039` binary/configuration backup is retained. Reverting to it
removes native feed serving; it must not reset or delete the registry, publication
sequence/history or any customer trust state.

## Verified acceptance

- Public TLS validates, HTTP redirects to HTTPS, `/login` returns 200, `/`
  redirects to login and unauthenticated `/api/artifacts` returns 401.
- Real-browser light/dark login pages and Auth Center handoff passed with no
  script errors. Screenshots were inspected. Real-account login/MFA and a fresh
  publication approval still require Ryan's interactive check.
- Native validation succeeds from the dedicated service account's user-service
  context with no-new-privileges enabled. Its worker checks the actual cgroup
  limits before consuming rule bytes.
- The real Auth Center provider sent signed logout tokens over public HTTPS.
  An unknown SID preserved both disabled fixture sessions; a matching SID
  removed only its session; subject logout removed the remaining one. The
  disabled test grant/sessions were removed; audit evidence remains. No real
  person's sessions were touched.
- Runtime grants deny audit UPDATE, validation DELETE and schema CREATE; the
  runtime role is neither superuser, role creator nor database creator.
- Backup checksums passed; restoration to temporary database
  `ceratine_av_restore_20261215` recovered the schema, initial staff grant and
  audit records. That temporary database was removed after the check.

Pending: Ryan's real sign-in/fresh-factor acceptance, continuous off-host backup
and failure reporting, customer enrollment, caches/profiles,
Windows containment and pilot evidence. The empty catalogue is intentional;
no unreviewed third-party malware feed or test release was published.

## Native publisher acceptance

Application `4b23211` is deployed with migration `002_native_publication.sql`.
The separate Ed25519 key and one immutable registry identity are initialized;
`/opt/ceratine-av/native-enrollment.json` holds a public bootstrap trust export.
Regenerate that public export with `publisher-trust` before each new enrollment
so its release floor reflects the newest publication. There are no published
artifacts or active customer read credentials yet.

Production checks: anonymous feed 401, a temporary read credential received 404
for the empty catalogue, and the same credential received 401 after revocation.
No test artifact was published. Both deployed binary hashes match the tested
local builds. Runtime `FOR SHARE` succeeds with the constrained singleton-column
grant while registry key UPDATE and publication UPDATE remain denied. The final
backup restored two migrations, one registry and one staff grant into an isolated
database; that database was removed. Both private keys and checksums were copied
to the workstation recovery directory. The full signed publication path was
verified against private test PostgreSQL and the real isolated worker, not by
publishing artificial production malware definitions.

## Admin login correction — 15 December 2026

The initial login incorrectly rendered the application shell. Release `68b3438`
replaced it with a separate login document and stylesheet, protected application
assets, and changed the interface to administrative terminology. Anonymous route,
API and asset checks passed against production; light/dark login screenshots
were inspected. Ryan confirmed successful admin sign-in after deployment.
The previous generic failure had no diagnostic stage, so its original cause
was not proven. Fixed stage-only diagnostics now identify callback failures
without logging credentials, codes, tokens or callback URLs. Account grants
and MFA requirements were not changed. Fresh-factor publication remains a
separate acceptance check.
