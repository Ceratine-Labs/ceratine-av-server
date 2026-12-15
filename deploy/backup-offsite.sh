#!/bin/bash
# Sends the newest recovery copy to the other server, as zp-mesh's is: encrypted
# with age for a key whose private half is on neither server, and pushed with an
# ssh key that can write there and nothing else. Root only, from
# ceratine-av-backup.service, after backup.sh. docs/BACKUP.md is the runbook.
#
# Settings in /etc/ceratine-av/offsite.conf (root, 0600):
#   RECIPIENT=age1...                    the restore key's public half
#   DEST=avbackup@other-server:          rrsync -wo there
#   SSH_KEY=/root/.ssh/av-backup
#   KNOWN_HOSTS=/root/.ssh/av-backup.known_hosts
set -euo pipefail
umask 077
conf=${AV_OFFSITE_CONF:-/etc/ceratine-av/offsite.conf}
base=${AV_BACKUP_DIR:-/var/backups/ceratine-av}
stampfile=${AV_OFFSITE_STAMP:-/var/lib/ceratine-av-offsite.last-ok}
if [ ! -f "$conf" ]; then echo "No $conf: this server keeps the only copy." >&2; exit 1; fi
# shellcheck disable=SC1090
. "$conf"
: "${RECIPIENT:?}" "${DEST:?}" "${SSH_KEY:?}" "${KNOWN_HOSTS:?}"
newest=$(find "$base" -mindepth 1 -maxdepth 1 -type d -name '20??????T??????Z' -printf '%f\n' | sort | tail -1)
[ -n "$newest" ] || { echo "There is no backup to send." >&2; exit 1; }
(cd "$base/$newest" && sha256sum --quiet -c SHA256SUMS)
work=$(mktemp -d /var/tmp/av-offsite.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
name="ceratine-av-$newest.tar.gz.age"
tar -C "$base/$newest" -czf - . | age -r "$RECIPIENT" -o "$work/$name"
rsync -t -e "${AV_RSH:-ssh -i $SSH_KEY -o BatchMode=yes -o UserKnownHostsFile=$KNOWN_HOSTS -o StrictHostKeyChecking=yes}" "$work/$name" "$DEST"
# The site reads this one line and warns when it is over a day old.
date -u +%FT%TZ > "$stampfile.part"
chmod 0644 "$stampfile.part"
mv "$stampfile.part" "$stampfile"
printf 'Sent %s (%s bytes)\n' "$name" "$(stat -c %s "$work/$name")"
