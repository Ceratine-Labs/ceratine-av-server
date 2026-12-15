#!/usr/bin/env bash
# Proves the upgrade from release ff403fd and the way back, and the backup with
# its copy elsewhere, on a private PostgreSQL that is removed afterwards. The
# older service is built from its own commit. Wants age and age-keygen on PATH.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
PG=${CERATINE_TEST_PG_BIN:-/usr/lib/postgresql/14/bin}
RUN=$(mktemp -d /tmp/ceratine-av-upgrade.XXXXXX)
cleanup() { "$PG/pg_ctl" -D "$RUN/db" -m immediate stop >/dev/null 2>&1 || true; git -C "$ROOT" worktree remove --force "$RUN/old" 2>/dev/null || true; git -C "$ROOT" worktree remove --force "$RUN/7ab" 2>/dev/null || true; rm -rf -- "$RUN"; }
trap cleanup EXIT
step() { printf '\n== %s\n' "$*"; }
mkdir -p "$RUN/socket" "$RUN/etc" "$RUN/current"
"$PG/initdb" -D "$RUN/db" -A trust --no-locale -E UTF8 >/dev/null
"$PG/pg_ctl" -D "$RUN/db" -l "$RUN/pg.log" -o "-k $RUN/socket -c listen_addresses='' -c shared_buffers=16MB" start >/dev/null
export PGHOST=$RUN/socket PGDATABASE=ceratine_av PGOPTIONS=--client-min-messages=warning
sql() { "$PG/psql" -X -qtA -v ON_ERROR_STOP=1 "$@"; }
sql -d postgres -c 'CREATE ROLE ceratine_av_owner NOLOGIN' -c 'CREATE ROLE "ceratine-av" LOGIN' -c 'CREATE DATABASE ceratine_av OWNER ceratine_av_owner'
sql -c 'ALTER SCHEMA public OWNER TO ceratine_av_owner'

step "Release ff403fd, as it is live"
git -C "$ROOT" worktree add -q --detach "$RUN/old" ff403fd
(cd "$RUN/old" && CGO_ENABLED=0 go build -o "$RUN/old-server" ./cmd/ceratine-av-server && CGO_ENABLED=0 go build -o "$RUN/old-worker" ./cmd/ceratine-av)
(cd "$ROOT" && CGO_ENABLED=0 go build -o "$RUN/current/ceratine-av-server" ./cmd/ceratine-av-server)
new=$RUN/current/ceratine-av-server
config() { # name, role in the options, publisher epoch and key, extra
  printf '{"listen":"127.0.0.1:9005","base_url":"https://av.example.com","issuer":"https://auth.example.com","client_id":"x","key_path":"%s/etc/auth.pem","database_url":"postgres://%s@/ceratine_av?host=%s&options=%s"%s,"publisher":{"registry_id":"93fe1344-623d-4897-94a0-3a8777a8304d","key_epoch":%s,"key_path":"%s","minimum_engine_version":[0,1,0]}}' "$RUN" "$2" "$RUN/socket" "$3" "$6" "$4" "$5" > "$RUN/etc/$1.json"
  chmod 600 "$RUN/etc/$1.json"
}
me=$(id -un); worker=",\"worker_path\":\"$RUN/old-worker\""
config owner "$me" '-c%20role%3Dceratine_av_owner' 1 "$RUN/etc/feed-signing.pem" "$worker"
config config 'ceratine-av' '' 1 "$RUN/etc/feed-signing.pem" "$worker"
"$RUN/old-server" keygen --key "$RUN/etc/auth.pem" >/dev/null
"$RUN/old-server" feed-keygen --key "$RUN/etc/feed-signing.pem" | tee "$RUN/key1"
"$RUN/old-server" migrate --config "$RUN/etc/owner.json"
sql -f "$RUN/old/deploy/runtime-grants.sql"
"$RUN/old-server" publisher-init --config "$RUN/etc/config.json" >/dev/null
"$RUN/old-server" staff --config "$RUN/etc/config.json" --subject 01TEST --email alex@example.com --name 'Alex Example' --role admin
"$RUN/old-server" feed-client --config "$RUN/etc/config.json" --name 'Old test' --expires "$(date -u -d '+30 days' +%FT%TZ)" > "$RUN/client"
"$RUN/old-server" feed-revoke --config "$RUN/etc/config.json" --feed-id "$(sed 's/.*"id":"\([^"]*\)".*/\1/' "$RUN/client")"
facts() { sql -c "SELECT (SELECT count(*) FROM audit)||' activity lines, '||(SELECT count(*) FROM $1)||' admin, '||(SELECT registry_id||' '||key_id FROM native_registry)"; }
facts staff | tee "$RUN/before"

step "Upgrade: migrate as the owner, grants, and everything as the service's own role"
"$new" migrate --config "$RUN/etc/owner.json"
sql -f "$ROOT/deploy/runtime-grants.sql"
facts admins > "$RUN/after"; diff "$RUN/before" "$RUN/after"; echo "activity, admin, registry and key are as they were"
"$new" publisher-trust --config "$RUN/etc/config.json" > "$RUN/trust1"; grep -c public_key "$RUN/trust1"
"$new" feed-keygen --key "$RUN/spare.pem" > "$RUN/key2"
"$new" publisher-next --config "$RUN/etc/config.json" --public-key "$(sed -n 's/.*"public_key": "\(.*\)".*/\1/p' "$RUN/key2")" | grep -E 'registry|epoch|public_key'
if "$new" publisher-next --config "$RUN/etc/config.json" --public-key "$(sed -n 's/.*"public_key": "\(.*\)".*/\1/p' "$RUN/key2")" 2>"$RUN/err"; then echo "pinned twice"; exit 1; fi
cat "$RUN/err"
cat "$RUN/key1"

step "What the service's role may not do"
for q in "UPDATE audit SET actor='x'" "DELETE FROM audit" "DELETE FROM entries" "DELETE FROM threats" "UPDATE threat_lists SET artifact_sha256='x'" "UPDATE servers SET name='x'" "UPDATE native_registry SET key_id='x'" "UPDATE publisher_keys SET key_id='x'" "DELETE FROM servers" "CREATE TABLE x(a int)"; do
  if sql -U ceratine-av -c "$q" 2>"$RUN/err"; then echo "ALLOWED: $q"; exit 1; fi
  grep -q 'permission denied' "$RUN/err" || { cat "$RUN/err"; exit 1; }
  echo "refused: $q"
done

if command -v age >/dev/null; then
  step "Backup, the copy elsewhere, and what comes out of it"
  age-keygen -o "$RUN/restore.key" 2>/dev/null
  mkdir "$RUN/away"
  touch "$RUN/hosts"
  printf 'RECIPIENT=%s\nDEST=%s/\nSSH_KEY=none\nKNOWN_HOSTS=%s\n' "$(age-keygen -y "$RUN/restore.key")" "$RUN/away" "$RUN/hosts" > "$RUN/offsite.conf"
  export AV_BACKUP_DIR=$RUN/backups AV_ETC=$RUN/etc AV_CURRENT=$RUN/current AV_PG_DUMP="$PG/pg_dump" AV_OFFSITE_CONF=$RUN/offsite.conf AV_OFFSITE_STAMP=$RUN/last-ok
  bash "$ROOT/deploy/backup.sh"
  bash "$ROOT/deploy/backup-offsite.sh"
  cat "$RUN/last-ok"
  if grep -aq 'PRIVATE KEY' "$RUN"/away/*.age; then echo "a key in the clear"; exit 1; fi
  mkdir "$RUN/out"
  age -d -i "$RUN/restore.key" "$RUN"/away/*.age | tar -xz -C "$RUN/out"
  (cd "$RUN/out" && sha256sum --quiet -c SHA256SUMS && ls)
  cmp "$RUN/out/feed-signing.pem" "$RUN/etc/feed-signing.pem"
  sql -d postgres -c 'CREATE DATABASE restored OWNER ceratine_av_owner'
  "$PG/pg_restore" --exit-on-error -d restored "$RUN/out/database.dump"
  facts admins > "$RUN/now"; PGDATABASE=restored facts admins > "$RUN/restored"; diff "$RUN/now" "$RUN/restored"; echo "restored, and the same"
fi

step "One release back, 7ab6053, and forward again"
git -C "$ROOT" worktree add -q --detach "$RUN/7ab" 7ab6053
(cd "$RUN/7ab" && CGO_ENABLED=0 go build -o "$RUN/7ab-server" ./cmd/ceratine-av-server)
servers() { sql -c "SELECT string_agg(name||' '||left(token_hash,12)||' '||(revoked_at IS NOT NULL),', ' ORDER BY name) FROM $1"; }
servers servers | tee "$RUN/servers"
sql -1 -f "$ROOT/deploy/back-to-7ab6053.sql"
"$RUN/7ab-server" publisher-trust --config "$RUN/etc/config.json" >/dev/null && echo "7ab6053 reads its database"
sql -f "$RUN/7ab/deploy/runtime-grants.sql"
if sql -U ceratine-av -c "UPDATE customers SET token_hash='x'" 2>/dev/null; then echo "ALLOWED after the way back"; exit 1; fi
servers customers | diff "$RUN/servers" -
"$new" migrate --config "$RUN/etc/owner.json"
sql -f "$ROOT/deploy/runtime-grants.sql"
servers servers | diff "$RUN/servers" - && echo "the same servers, with the same keys"
for _ in 1 2; do "$new" server-key --config "$RUN/etc/config.json" --name mesh.example.com 2>"$RUN/err" | grep -Eqx 'avf_[A-Za-z0-9_-]{43}'; cat "$RUN/err"; done; echo "its role may add a server and make its key new"

step "The way back to ff403fd, and forward again"
sql -1 -f "$ROOT/deploy/back-to-7ab6053.sql" -f "$ROOT/deploy/back-to-ff403fd.sql"
"$RUN/old-server" staff --config "$RUN/etc/config.json" --subject 01TEST --email alex@example.com --name 'Alex Example' --role admin
"$RUN/old-server" publisher-trust --config "$RUN/etc/config.json" >/dev/null && echo "ff403fd reads its database"
"$new" migrate --config "$RUN/etc/owner.json"
sql -f "$ROOT/deploy/runtime-grants.sql"
"$new" publisher-trust --config "$RUN/etc/config.json" >/dev/null && echo "and the new release after it"
echo; echo "Upgrade, backup and way back: all as they should be."
