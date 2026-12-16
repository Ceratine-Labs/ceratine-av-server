# Deployment

**What is live today:** release `d694595` on `ceratine-home` (`102.211.205.135`),
<https://av.ceratine.com>, since 16 December 2026: the threat database and its
admin site. It needed no migration over `10b8238`, so the way back is `current`
pointed at that release and a restart. Every deployment needs Ryan's go. The
upgrade below is how the first threat database replaced `ff403fd`, on 15 December.

## The upgrade from ff403fd

Proven on a private copy by `scripts/test-upgrade.sh`: the admin, the activity log,
the registry's id and the signing key come through as they are, and the way back
works. Build on the workstation and note the hash:

```sh
CGO_ENABLED=0 go build -trimpath -o ceratine-av-server ./cmd/ceratine-av-server
sha256sum ceratine-av-server
```

On the server, as root, with `R` the new release's short commit:

1. **A backup that can be gone back to:** `systemctl start ceratine-av-backup`,
   and check the newest folder in `/var/backups/ceratine-av/`.
2. **The program:** `install -d /opt/ceratine-av/releases/$R`, copy
   `ceratine-av-server` there (0755, root), compare its hash. The worker
   `ceratine-av` is no longer needed.
3. **Stop the service** (`systemctl --user stop ceratine-av` as its account). The
   older one cannot work with the new tables.
4. **The tables**, as the owner role, the way 002 was applied:
   `ceratine-av-server migrate --config <the owner's configuration>`, then
   `psql -v ON_ERROR_STOP=1 -d ceratine_av -f runtime-grants.sql` as the superuser.
   Without the grants the service cannot read its new tables.
5. **The configuration:** nothing has to change. `worker_path` may stay or go.
   Leave `backup_stamp` out until the copy elsewhere runs ([BACKUP.md](BACKUP.md)).
   The old release refuses a file with `backup_stamp` in it: keep the old file.
6. **The spare signing key:** made on Ryan's computer, its public half pinned here
   ([THREAT-LIST.md](THREAT-LIST.md), "Making the spare"). `publisher-trust` must
   then show registry `93fe1344-623d-4897-94a0-3a8777a8304d`, epoch 1 with
   `WPfLGoIFxVtVi8exfSge1YK9QyhYLtzLRNdMZOJhECk=`, and epoch 2. The client's build
   takes both.
7. **Point `current` at the release and start the service.** nginx stays as it is.
   The server must reach `github.com`, `codeload.github.com`,
   `raw.githubusercontent.com`, `lolrmm.io` and `www.loldrivers.io` on 443.
8. **Look:** `https://av.ceratine.com/healthz` says `ok`; `/` goes to the sign-in;
   the threat list answers 401 without a key. Sign in, press Sign out, sign in
   again. Within about two minutes ten sources wait on the Sources page.
9. **Accept them** (MISP first: it marks the known good files). The first list is
   out with the first one accepted. Then add a server and give that VPN Center
   the key.
10. The Servers page shows the withdrawn test client of 15 December;
    it stays as history.

### The way back

With the service stopped, to the release before the Servers page (7ab6053), which
keeps every server and its key:

```sh
psql -v ON_ERROR_STOP=1 -1 -d ceratine_av -f deploy/back-to-7ab6053.sql   # superuser
ln -sfn /opt/ceratine-av/releases/7ab6053 /opt/ceratine-av/current
```

To ff403fd, the release before the threat database:

```sh
psql -v ON_ERROR_STOP=1 -1 -d ceratine_av -f deploy/back-to-7ab6053.sql -f deploy/back-to-ff403fd.sql   # superuser
ln -sfn /opt/ceratine-av/releases/<old> /opt/ceratine-av/current           # and the old configuration
```

The second renames the two tables back and puts everything new aside in the schema
`after_003`; nothing is deleted. Going forward again starts with an empty threat
database, which the sources fill in two minutes; carry the release number over
with `list-skip-to` if a server had fetched a list. Once servers fetch the
threat list, going back leaves them with what they have, for at most 30 days.

## The server

- Dedicated OS account `ceratine-av`, no interactive shell, lingering user
  systemd manager. User unit `ceratine-av.service` restarts on failure. Service
  limits: 512 MiB, no swap, 96 tasks, 1024 descriptors; native worker has its
  separate checked 256 MiB/64-task scope. Listener: `127.0.0.1:9005` only.
- Root-owned binaries in `/opt/ceratine-av/releases/<commit>/`; `current` selects
  one. Never replace a running binary in place.
- Dedicated PostgreSQL 16 database `ceratine_av`. Tables belong to the NOLOGIN
  role `ceratine_av_owner`; runtime role `ceratine-av` uses local Unix peer
  authentication. No database password or superuser access is given to the app.
  `deploy/runtime-grants.sql` denies it new tables, any change to the activity log,
  to a published list or to a key, and any deletion in the threat database.
  Migrations are applied by hand only.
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

The root-owned `ceratine-av-backup.timer` runs at 02:50 UTC. Today it saves on this
server only, fourteen days; [BACKUP.md](BACKUP.md) has the encrypted copy to the
other server, ready and not installed. A private copy of 15 December is on Ryan's
workstation under `~/.local/share/ceratine-av/backups/2026-12-15/`.

Restoring: [BACKUP.md](BACKUP.md).

## What was verified when ff403fd and its parents went live

A record of 15 December 2026, in its own words.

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
  `ceratine_av_restore_20261215` recovered the schema, initial admin grant and
  audit records. That temporary database was removed after the check.

The empty catalogue was intentional; no unreviewed third-party malware feed or test
release was published. Not seen then, and found the same day: no button of that
site works in a browser, because its `Referrer-Policy: no-referrer` makes the
browser send `Origin: null` (audit F1). The release above mends it.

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
backup restored two migrations, one registry and one admin grant into an isolated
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
