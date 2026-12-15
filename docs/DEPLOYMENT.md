# Central AV deployment

Deployed 15 December 2026 to `ceratine-home` (`102.211.205.135`), at
<https://av.ceratine.com>. Application code: `9684039`; deployment configuration
is tracked in `deploy/`. Ryan authorised commit, push and deployment with `ycp`
and `pd`. This is the staff catalogue service; native signed distribution and
customer endpoint rollout remain the integration task.

## Installation

- Dedicated OS account `ceratine-av`, no interactive shell, lingering user
  systemd manager. User unit `ceratine-av.service` restarts on failure. Service
  limits: 512 MiB, no swap, 96 tasks, 1024 descriptors; native worker has its
  separate checked 256 MiB/64-task scope. Listener: `127.0.0.1:9005` only.
- Root-owned binaries: `/opt/ceratine-av/releases/9684039/`; `current` selects the
  service binary. Private JSON pins the exact immutable worker path. Never
  replace a running worker binary in place; update both paths during a release.
- Dedicated PostgreSQL 16 database `ceratine_av`. Tables belong to the NOLOGIN
  role `ceratine_av_owner`; runtime role `ceratine-av` uses local Unix peer
  authentication. No database password or superuser access is given to the app.
  `deploy/runtime-grants.sql` denies runtime schema creation and changes/deletion
  of audit and validation history. Explicit operator migrations only.
- Private configuration and Auth Center P-256 key live at `/etc/ceratine-av/`,
  mode 0600, readable only by the service account/root. No private material is
  committed. This key authenticates the app; it is not an AV feed signing key.
- nginx preserves Host, caps uploads at 6 MiB, applies request/connection limits,
  and proxies only to loopback. Access logging is off for this vhost because OIDC
  callback query strings contain temporary codes. Application audit and nginx
  error logging remain. Public HTML/API access requires an AV staff grant.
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

Only Ryan's existing platform staff subject was initially granted administrator
access and synced. Other accounts, including another account with the same
person's display name, are not automatically granted. Staff additions require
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
14 days. Secrets remain private; backup files must never enter Git or reports.
A private off-host recovery copy was saved on Ryan's workstation under
`~/.local/share/ceratine-av/backups/2026-12-15/`. Ongoing off-host replication and
backup failure alerting are not configured yet.

Restore a dump into a **new isolated database first**, with `pg_restore
--exit-on-error --no-owner`. Compare schema and relevant row counts before any
production cutover. Preserve the separate signing/config files. On a new host,
recreate roles, run reviewed migrations and apply runtime grants. Never restore
on top of the live database as an unreviewed deployment step. Keep the prior
immutable release for rollback; switch the service and configured worker path
back together only if the schema remains compatible. The initial deployment has
no earlier AV release: stopping its user unit is its service rollback.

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
and failure reporting, native signed feed/enrollment, customer caches/profiles,
Windows containment and pilot evidence. The empty catalogue is intentional;
no unreviewed third-party malware feed or test release was published.
