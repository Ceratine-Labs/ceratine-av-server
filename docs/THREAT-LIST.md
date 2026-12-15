# The threat list, the lookup and the signing keys

What a customer's VPN Center fetches. The format is
`VPN-Docs/round-2026-12-15/AV-CONTRACT.md` sections 2 and 3; this file says how it
is served, checked and signed.

## Fetching it

`GET https://av.ceratine.com/api/v1/threat-list` with
`Authorization: Bearer avf_…`, the key an admin made under Customers.

| Answer | Means |
| --- | --- |
| 200 | The signed envelope, with an `ETag` |
| 304 | `If-None-Match` named the newest one |
| 401 | No key, or a withdrawn one |
| 404 `no_list` | Nothing published yet |
| 410 `expired` | The newest signature ran out: we stopped publishing |

The envelope is `release/`'s (`ceratine-av-envelope-v2`), stream `threats-v1`. Its
artifact is gzip of the list's JSON, at most 16 MiB unpacked.

- **The release number** goes up only when the content changes, and never down.
- **Signed again every day**, for 30 days, with the same number, the same artifact
  and the same `built_at`; the `ETag` changes. `release.Verify` accepts that for
  this stream alone: same release, same artifact digest, issued no earlier. The
  reader must keep the whole `HighWater` it returns, the artifact digest and issue
  time included.
- **Publishing is automatic.** Pause on the home page stops new releases and
  keeps signing the one that is out.

In `remote_tools`, `files` may hold a `*` (`rustdesk*.exe`), as LOLRMM writes them;
`domains` may too. A threat whose `kind` is one of ours carries `source: "own"`.
`certificates[].issuer` is empty for every public entry: ReversingLabs names the
subject, not the issuer. The subject is in the threat's name.

## Checking it

`release.Verify(raw, trust, high, now, lastReliable, reliable, version)`, then
`release.Unpack(candidate.Artifact(), release.MaxThreatList)`. `trust` is built
into the client and never comes from a list:

```sh
ceratine-av-server publisher-trust --config /etc/ceratine-av/config.json
```

prints the registry, the stream and both public keys.

Copy the package, and prove the copy current:

```sh
scripts/copy-release.sh /path/to/client/internal/avrelease
scripts/copy-release.sh --check /path/to/client/internal/avrelease
```

It uses the standard library only; the script refuses to copy it otherwise.

## Asking about fingerprints

`POST https://av.ceratine.com/api/v1/lookup`, the same key,
`{"sha256": ["<64 hex>", …]}`, 1 to 1,000, and no other field. The answer is keyed
by fingerprint:

```json
{"sha256": {"<64 hex>": {"verdict": "threat", "threat": {"id": "…", "name": "…", "kind": "…", "level": "…", "source": "…", "about": "…", "reference": "…"}, "source": "loldrivers"}}}
```

`verdict` is `allowed`, `known_good`, `threat` or `unknown`, looked for in that
order. `threat` and `source` are null when there is none. The service keeps how
many were asked per customer and day, never which.

## The two signing keys

Every client carries two public keys from its first day: the one in use and the
next. The private half of the next one is **never on the server** until the day it
takes over.

### Making the spare, once

On Ryan's own computer, not on the server:

```sh
ceratine-av-server feed-keygen --key ~/.config/ceratine-av/feed-signing-2.pem
```

It prints the public half. Keep the file in the password manager and one offline
copy. Then on the server:

```sh
ceratine-av-server publisher-next --config /etc/ceratine-av/config.json \
  --public-key '<public_key as printed>'
```

It prints what the client's build must carry: registry, both keys, epochs 1 and 2.

### Changing to it

When the key in use is lost or may have leaked:

1. Stop the service. Put the spare's private file on the server
   (`/etc/ceratine-av/feed-signing-2.pem`, 0600, the service account's), and in
   the configuration set `publisher.key_path` to it and `key_epoch` to its number.
2. `ceratine-av-server publisher-rotate --config …`. It refuses any key but the
   pinned one, signs the newest list with it, and from then on nothing else signs.
3. Start the service. Delete the old private key.
4. Make the next spare and pin it. The next client release must carry it.

A client takes the new key without an update, and refuses the old one from the
first list it meets with the new. A client that has fetched nothing since keeps
trusting the old key until it does: after a leak, see that every customer fetched.

Nothing resets the registry's id, the release numbers or the epochs. Two keys in a
row lost, before a client release carried a third, means visiting the machines.
