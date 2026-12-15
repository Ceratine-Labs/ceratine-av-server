# Backup and restore

Every night at 02:50 UTC, `ceratine-av-backup.timer` runs two scripts as root:

1. `backup.sh` saves a consistent dump of the database, the configuration, the
   private keys and the release's name in `/var/backups/ceratine-av/<time>/`, with
   checksums. Fourteen days are kept.
2. `backup-offsite.sh` checks the newest one, encrypts it with
   [age](https://age-encryption.org) and pushes it to the other server, as
   zp-mesh's backup is pushed to ours. Neither server holds the key that opens it.

The known good fingerprints (28 MB, public) are left out of the dump. After a
restore, refresh that source once.

The home page says so when a copy has not reached the other server for over a day
(`backup_stamp` in the configuration). **Not installed yet**: the steps below are.

## Installing the copy elsewhere

The restore key, once, on Ryan's own computer:

```sh
age-keygen -o ~/.config/ceratine-av/backup.agekey     # prints the public half
```

Keep it in the password manager as well. Without it no copy can be opened.

On the other server, an account that can only be written to:

```sh
useradd -m -s /bin/sh avbackup
install -d -o avbackup -m 0700 /srv/backups/ceratine-av
# one line in ~avbackup/.ssh/authorized_keys:
command="rrsync -wo /srv/backups/ceratine-av",restrict,from="<av server's address>" ssh-ed25519 AAAA… av-backup
# and in its crontab, thirty days:
find /srv/backups/ceratine-av -name 'ceratine-av-*.age' -mtime +30 -delete
```

On the av server, as root:

```sh
apt install age rsync
ssh-keygen -t ed25519 -N '' -C av-backup -f /root/.ssh/av-backup
ssh-keyscan <other server> > /root/.ssh/av-backup.known_hosts   # compare it with the real one
install -m 0600 /dev/stdin /etc/ceratine-av/offsite.conf <<'CONF'
RECIPIENT=age1…
DEST=avbackup@<other server>:
SSH_KEY=/root/.ssh/av-backup
KNOWN_HOSTS=/root/.ssh/av-backup.known_hosts
CONF
install -m 0755 backup.sh backup-offsite.sh /opt/ceratine-av/
install -m 0644 ceratine-av-backup.service ceratine-av-backup.timer /etc/systemd/system/
systemctl daemon-reload && systemctl start ceratine-av-backup.service
journalctl -u ceratine-av-backup -n 5     # "Sent ceratine-av-….tar.gz.age"
cat /var/lib/ceratine-av-offsite.last-ok
```

Then set `"backup_stamp": "/var/lib/ceratine-av-offsite.last-ok"` in the
configuration and restart the service.

## Restoring

```sh
age -d -i backup.agekey ceratine-av-<time>.tar.gz.age | tar -xz -C <empty folder>
sha256sum -c SHA256SUMS
```

Restore into a **new** database first, never on top of the live one:

```sh
createdb -O ceratine_av_owner ceratine_av_restored
pg_restore --exit-on-error -d ceratine_av_restored database.dump
```

Compare the activity log and the newest row of `threat_lists` with what you
expect, then point the configuration at it. Put the `.pem` files back with mode
0600, owned by the service account. The release named in `release.txt` must be
the one that starts, or a newer one after `migrate`.

A restored database may hold an older release number than customers have seen, and
they refuse a list that goes back. Before starting the service, take the highest
number any VPN Center shows and go past it:

```sh
ceratine-av-server list-skip-to --config … --release <that number + 1>
```

Never reset a customer instead.

`scripts/test-upgrade.sh` proves the round: backup, copy, decryption, restore.
