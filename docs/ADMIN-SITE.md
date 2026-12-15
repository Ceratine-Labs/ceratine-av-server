# The Admin site and its service

`ceratine-av-server` is one Go program with PostgreSQL behind it, at
<https://av.ceratine.com>. It keeps the threat database, refreshes it, signs the
threat list, answers VPN Centers, and shows Ryan and his employees a
site to run it with. Machines, profiles and findings are not here:
they live in each VPN Center.

## What is in it

| Part | Where |
| --- | --- |
| Readers of the public sources, our own known good list | `sources/` |
| The list's format | `threatlist/` |
| The signed envelope (standard library only, copied by the client) | `release/` |
| Database, refreshes, publishing, sign-in, the site | `central/` |
| The rule format and its engine, not used by the site | `engine/`, `worker/`, `scanner/`, `snapshot/`, `central/catalogue.go` |

### The pages

- **Home**: threats, sources and how many are fresh, the threat list's release
  and age, servers, entries by kind, the last refreshes. Whatever waits for a
  person stands on top, and so does a missing spare key or a missing copy on the
  other server.
- **Threats**: one search over fingerprints, files, drivers, tools and families;
  filters; a page per threat with Allow for everybody and Withdraw; Add our own.
- **Sources**: a card each; on its page what changed, what was left out, Refresh
  now, Undo, Switch off, and Use it when it waits.
- **Check**: paste fingerprints, see the answer a VPN Center gets.
- **Servers**: one per VPN Center, however many customers it looks after. The
  key is shown once. **New key** makes another and ends the old one at once;
  **Withdraw** ends it for good. On the machine itself, `ceratine-av-server
  server-key --config … --name mesh.example.com` does both and prints the key.
- **Admins**: added by email address. The Auth Center says who that is, so nobody
  types an id. Full access, or Threats only (no servers, no admins).
- **Activity**: who did what. It can only grow.

Times are South African. Every figure is counted when the page is opened.

## Sources

Read by themselves every seven days, one at a time, from one pinned host each
over TLS 1.2 or later, following no redirect. Limits: 160 MB and ten minutes a
source. Nothing downloaded is written to a disk, and programs inside an archive
are skipped unread. A GitHub source is read at the exact commit its repository
names as newest.

A refresh goes live without a person when all of this holds: it arrived whole, it
could be read, its licence text is the one we accepted (`sources/licences/`, or
the one a person accepted since), it did not shrink by more than 20% or grow by
more than 50%, none of its **new** files is on our allowed list or known to be
fine, and it is not one somebody undid. Otherwise it waits with its reason, and
the old entries keep serving. A first import always waits. A failed one is tried
again the next day.

A threat's name is the malware's when its source names a family. When the source
names a report, the name says so: "Malware from Volexity's report: Chrome". Which
it is follows from how each source names things (`sources/names.go`). The id does
not change with it.

Nothing is deleted. What a source drops is withdrawn and stays; what a person
withdrew stays withdrawn whatever its source says. A threat keeps its id for as
long as its source calls it by the same name.

What never reaches a server, and why:

| Left out | Reason |
| --- | --- |
| Files on the warning lists or on `sources/known-good.txt` | Known to be fine: marked in the database, shown on the threat's page |
| Files the source itself calls clean | ESET lists the honest programs an attacker abused beside his own |
| Drivers of Microsoft itself that are flawed, not malicious | Windows Update replaces them; they are on every computer |
| File names like `agent.exe` and `setup.exe`, publishers like Microsoft | They would name half of what runs on a computer |
| Certificate serials under 16 digits without an issuer | Another authority may have given out the same one |
| A rule whose own licence says NC, ND, SA or GPL | Whatever its repository says |

`KnownGood` (`sources/knowngood.go`) has one method. NIST's NSRL goes behind it
later as a sorted file of raw fingerprints (`OpenHashFile`, `Store.MoreGood`).

## Sign-in

Through the Auth Center: code with PKCE S256, state, nonce, a private-key client,
ES256 only. The person must be an admin here; nobody gets in by their email's
domain, and no account is made by signing in. The sign-in under way lives in a
sealed cookie. Sessions last eight hours and end at once when the Auth Center
signs somebody out or their access changes.

Everything that changes what servers are given, or who may come in, wants a
second factor proved within the last ten minutes. A form sent later goes to the
Auth Center and comes back to the same page, filled in.

| Address | What |
| --- | --- |
| `GET /auth/start`, `/auth/callback`, `POST /auth/backchannel-logout` | The Auth Center's |
| `GET /login` | The sign-in page; it names nothing of the site |
| `GET /api/v1/threat-list`, `POST /api/v1/lookup` | VPN Centers, each with its key ([THREAT-LIST.md](THREAT-LIST.md)) |
| `POST /actions/…` | The buttons: session, our own Origin and the form's token |
| `GET /healthz` | `ok` when the database answers |

Forms carry `Origin`, so the site must never be sent with
`Referrer-Policy: no-referrer`: a browser then sends `Origin: null` and every
button is refused.

## Running it

```sh
CGO_ENABLED=0 go build -o bin/ceratine-av-server ./cmd/ceratine-av-server
bin/ceratine-av-server            # lists the commands
```

Copy `config.example.json` somewhere private, mode 0600. It listens on a loopback
address only, checks the Host header against `base_url`, and believes no
forwarded header. `serve` also runs the refreshes; there is no second process and
no cron. First start: `keygen`, `feed-keygen`, `migrate`, the grants
(`deploy/runtime-grants.sql`), `publisher-init`, `publisher-next`, then

```sh
ceratine-av-server admin --config … --email name@example.com --name 'Name' --role admin
ceratine-av-server serve --config …
```

`admin` asks the Auth Center for the person; `--subject` skips that, for when it
cannot be reached. The last full admin can be neither removed nor demoted.

Registration at the Auth Center: application `ceratine-av`, base URL
`https://av.ceratine.com`, the public JWKS from `keygen`, a second factor
required. `ceratine-auth/docs/connect/GUIDE.md` has the steps.

## Tests

```sh
bash scripts/test-central.sh       # a private PostgreSQL, removed afterwards
bash scripts/test-upgrade.sh       # the upgrade, the backup and the way back
go test ./sources ./release        # readers and envelope
```

The browser run (`central/browser_test.go`, `scripts/browser.mjs`) signs in
against a mock Auth Center, presses every button and photographs every page:

```sh
CERATINE_AV_BROWSER_SCRIPT=$PWD/scripts/browser.mjs \
CERATINE_PLAYWRIGHT_MODULE=/path/to/playwright/index.mjs \
CERATINE_BROWSER_EXECUTABLE=/path/to/chrome CERATINE_AV_SCREENSHOTS=/tmp/shots \
bash scripts/test-central.sh -run TestBrowser -v
```

Add `CERATINE_REAL_SOURCES=1` and it reads the real sources over the internet.
`CERATINE_REAL_SOURCES=all go test ./sources -run TestRealSources -v` reads them
without a database and prints what each gave.
