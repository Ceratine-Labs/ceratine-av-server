#!/bin/bash
# Nightly recovery copy of the threat database on this server. Root only, from
# ceratine-av-backup.timer. backup-offsite.sh sends the newest one away.
set -euo pipefail
umask 077
base=${AV_BACKUP_DIR:-/var/backups/ceratine-av}
etc=${AV_ETC:-/etc/ceratine-av}
current=${AV_CURRENT:-/opt/ceratine-av/current}
read -ra dump <<<"${AV_PG_DUMP:-runuser -u postgres -- pg_dump}"
database=${AV_DATABASE:-ceratine_av}
install -d -m 0700 "$base"
exec 9>"$base/.lock"
flock -n 9 || exit 0
stamp=$(date -u +%Y%m%dT%H%M%SZ)
partial=$(mktemp -d "$base/.partial.XXXXXXXX")
trap 'rm -rf -- "$partial"' EXIT
# The known good fingerprints are 28 MB that do not compress and come back with
# the next refresh of their source: their table's rows stay out.
(cd / && "${dump[@]}" -Fc --exclude-table-data='*.known_good' "$database") > "$partial/database.dump"
cp -p "$etc/config.json" "$etc"/*.pem "$partial/"
readlink -f "$current" > "$partial/release.txt"
sha256sum "$current"/ceratine-av* > "$partial/binaries.sha256"
(cd "$partial" && sha256sum -- * > SHA256SUMS)
mv "$partial" "$base/$stamp"
trap - EXIT
# Only timestamped backups owned by this script; never follow links.
find "$base" -mindepth 1 -maxdepth 1 -type d -name '20??????T??????Z' -mtime +14 -exec rm -rf -- {} +
printf 'Backup saved: %s\n' "$stamp"
