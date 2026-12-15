#!/bin/bash
# Root-owned system timer. Local recovery copy; off-host replication is separate.
set -euo pipefail
umask 077
base=/var/backups/ceratine-av
install -d -m 0700 "$base"
exec 9>"$base/.lock"
flock -n 9 || exit 0
stamp=$(date -u +%Y%m%dT%H%M%SZ)
partial=$(mktemp -d "$base/.partial.XXXXXXXX")
trap 'rm -rf -- "$partial"' EXIT
runuser -u postgres -- pg_dump -Fc ceratine_av > "$partial/database.dump"
cp -p /etc/ceratine-av/config.json /etc/ceratine-av/auth-center.pem "$partial/"
if [ -f /etc/ceratine-av/feed-signing.pem ]; then
  cp -p /etc/ceratine-av/feed-signing.pem "$partial/"
fi
readlink -f /opt/ceratine-av/current > "$partial/release.txt"
sha256sum /opt/ceratine-av/current/ceratine-av /opt/ceratine-av/current/ceratine-av-server > "$partial/binaries.sha256"
(cd "$partial" && sha256sum database.dump config.json *.pem release.txt binaries.sha256 > SHA256SUMS)
mv "$partial" "$base/$stamp"
trap - EXIT
# Only timestamped backups owned by this script; never follow links.
find "$base" -mindepth 1 -maxdepth 1 -type d -name '20??????T??????Z' -mtime +14 -exec rm -rf -- {} +
printf 'AV backup saved: %s\n' "$stamp"
