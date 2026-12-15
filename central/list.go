package central

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/release"
	"github.com/Ceratine-Labs/ceratine-av-server/sources"
	"github.com/Ceratine-Labs/ceratine-av-server/threatlist"
	"github.com/jackc/pgx/v5"
)

// ListLife is how long a signature of the threat list holds. It is renewed
// every day, so a list that ran out means we stopped publishing.
const (
	ListLife   = 30 * 24 * time.Hour
	RenewAfter = 24 * time.Hour
)

const ownNotice = "Found by Ceratine Labs. Yours to use with Ceratine's products."

// served is what goes into the list: live, of a source that is on, not held back,
// not a known good file, and not one we allowed by either of its two names.
const served = `t.withdrawn_at IS NULL AND s.enabled AND e.withdrawn_at IS NULL AND e.held='' AND e.good=''
 AND NOT (e.type IN ('sha256','authentihash') AND EXISTS(SELECT 1 FROM allowed a WHERE a.ended_at IS NULL AND (a.sha256=e.value OR position(a.sha256 IN e.files)>0)))`

// levelOrder puts the worst first; a fingerprint two threats name belongs to
// the worst of them, and to ours before a public source's.
const levelOrder = `array_position(ARRAY['critical','high','medium','low'],t.level),(t.source='` + Own + `') DESC,t.id`

// Compose reads the list's content out of the database.
func (s *Store) Compose(ctx context.Context, tx pgx.Tx) (threatlist.List, error) {
	l := threatlist.List{Format: threatlist.Format, Sources: []threatlist.Source{}, Threats: []threatlist.Threat{}, SHA256: map[string]string{}, Authentihash: map[string]string{}, Certificates: []threatlist.Certificate{}, RemoteTools: []threatlist.RemoteTool{}, Allowed: []string{}}
	rows, err := tx.Query(ctx, `SELECT t.id,t.name,t.kind,t.level,t.source,t.about,t.reference,e.type,e.value,e.issuer FROM threats t JOIN sources s ON s.id=t.source JOIN entries e ON e.threat=t.id WHERE `+served+` ORDER BY `+levelOrder+`,e.type,e.value,e.issuer`)
	if err != nil {
		return l, err
	}
	used, tool := map[string]bool{}, -1
	for rows.Next() {
		var t threatlist.Threat
		var kind, value, issuer string
		if err = rows.Scan(&t.ID, &t.Name, &t.Kind, &t.Level, &t.Source, &t.About, &t.Reference, &kind, &value, &issuer); err != nil {
			rows.Close()
			return l, err
		}
		if n := len(l.Threats); n == 0 || l.Threats[n-1].ID != t.ID {
			l.Threats = append(l.Threats, t)
			used[t.Source] = true
			tool = -1
		}
		switch kind {
		case sources.SHA256:
			if l.SHA256[value] == "" {
				l.SHA256[value] = t.ID
			}
		case sources.Authentihash:
			if l.Authentihash[value] == "" {
				l.Authentihash[value] = t.ID
			}
		case sources.Serial:
			l.Certificates = append(l.Certificates, threatlist.Certificate{Serial: value, Issuer: issuer, Threat: t.ID})
		default:
			if tool < 0 {
				tool = len(l.RemoteTools)
				l.RemoteTools = append(l.RemoteTools, threatlist.RemoteTool{Threat: t.ID, Names: []string{}, Files: []string{}, Publishers: []string{}, Domains: []string{}})
			}
			r := &l.RemoteTools[tool]
			switch kind {
			case sources.Name:
				r.Names = append(r.Names, value)
			case sources.File:
				r.Files = append(r.Files, value)
			case sources.Publisher:
				r.Publishers = append(r.Publishers, value)
			case sources.Domain:
				r.Domains = append(r.Domains, value)
			}
		}
	}
	if err = rows.Err(); err != nil {
		return l, err
	}
	for _, src := range sources.All {
		if !used[src.ID] {
			continue
		}
		v := threatlist.Source{ID: src.ID, Name: src.Name, Licence: src.Licence, URL: src.URL}
		var licence *string
		err = tx.QueryRow(ctx, `SELECT COALESCE(r.revision,''),s.licence FROM sources s LEFT JOIN refreshes r ON r.id=s.live_refresh WHERE s.id=$1`, src.ID).Scan(&v.Revision, &licence)
		if err != nil {
			return l, err
		}
		text := src.LicenceText()
		if licence != nil {
			text = *licence
		}
		v.Notice = src.Changed + "\n\n" + strings.TrimSpace(text)
		l.Sources = append(l.Sources, v)
	}
	if used[Own] {
		l.Sources = append(l.Sources, threatlist.Source{ID: Own, Name: "Ceratine", Licence: "Ceratine", Notice: ownNotice, URL: "https://ceratine-labs.co.za"})
	}
	rows, err = tx.Query(ctx, `SELECT sha256 FROM allowed WHERE ended_at IS NULL ORDER BY sha256`)
	if err != nil {
		return l, err
	}
	for rows.Next() {
		var v string
		if err = rows.Scan(&v); err != nil {
			rows.Close()
			return l, err
		}
		l.Allowed = append(l.Allowed, v)
	}
	return l, rows.Err()
}

// Counts are a list's figures.
type Counts struct {
	Threats      int            `json:"threats"`
	Files        int            `json:"files"`
	Drivers      int            `json:"drivers"`
	Certificates int            `json:"certificates"`
	Tools        int            `json:"tools"`
	Allowed      int            `json:"allowed"`
	ByKind       map[string]int `json:"by_kind"`
}

func countList(l threatlist.List) Counts {
	c := Counts{Threats: len(l.Threats), Files: len(l.SHA256), Drivers: len(l.Authentihash), Certificates: len(l.Certificates), Tools: len(l.RemoteTools), Allowed: len(l.Allowed), ByKind: map[string]int{}}
	for _, t := range l.Threats {
		c.ByKind[t.Kind]++
	}
	return c
}

// Paused tells whether publishing waits for a person.
func (s *Store) Paused(ctx context.Context) (bool, error) {
	var v bool
	err := s.DB.QueryRow(ctx, `SELECT (value->>'paused')::boolean FROM settings WHERE key='publishing'`).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return v, err
}

// Publish gives what the database holds now a new release number and signs it.
// The same content never gets a second number. While publishing is paused, and
// before there is a signing key, nothing new goes out.
func (s *Store) Publish(ctx context.Context, p *Publisher, why string) error {
	if err := s.Sweep(ctx); err != nil {
		return err
	}
	if paused, err := s.Paused(ctx); err != nil || paused || p == nil {
		return err
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(648251292)"); err != nil {
		return err
	}
	l, err := s.Compose(ctx, tx)
	if err != nil {
		return err
	}
	sum, err := l.Content()
	if err != nil {
		return err
	}
	var last int64
	var lastSum string
	err = tx.QueryRow(ctx, `SELECT release,content_sha256 FROM threat_lists ORDER BY release DESC LIMIT 1`).Scan(&last, &lastSum)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	// After a restore from an older backup the numbers must pass the ones
	// servers have already seen (SkipTo).
	var floor int64
	err = tx.QueryRow(ctx, `SELECT (value->>'release')::bigint FROM settings WHERE key='release_floor'`).Scan(&floor)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if sum == lastSum && last >= floor || last == 0 && len(l.Threats) == 0 {
		return nil
	}
	last = max(last, floor-1)
	now := time.Now().UTC().Truncate(time.Second)
	artifact, size, err := l.Pack(uint64(last+1), now)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO threat_lists VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`, last+1, sum, artifact, release.Digest(artifact), len(artifact), size, canonical(countList(l)), why, now); err != nil {
		return err
	}
	if err = p.signList(ctx, tx, last+1, now); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE threat_lists SET artifact=NULL WHERE artifact IS NOT NULL AND release<$1`, last-4); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// SkipTo makes the next release carry at least this number: for a database
// restored from a backup older than what servers have fetched.
func (s *Store) SkipTo(ctx context.Context, number int64) error {
	if number < 1 || uint64(number) > release.MaxSequence {
		return errors.New("give the number the next release must have at least")
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `INSERT INTO settings VALUES('release_floor',$1) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, canonical(map[string]int64{"release": number})); err != nil {
		return err
	}
	if err = audit(ctx, tx, "operator", "list.skipped", fmt.Sprint(number), ""); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// signList signs a release as it stands, for thirty days from now.
func (p *Publisher) signList(ctx context.Context, tx pgx.Tx, number int64, now time.Time) error {
	k, err := p.identity(ctx, tx)
	if err != nil {
		return err
	}
	var artifact []byte
	if err = tx.QueryRow(ctx, `SELECT artifact FROM threat_lists WHERE release=$1`, number).Scan(&artifact); err != nil {
		return err
	}
	stream, _ := release.StreamOf(release.ThreatStream)
	now = now.UTC().Truncate(time.Second)
	m := release.Manifest{Format: release.ManifestFormat, RegistryID: k.Registry, StreamID: release.ThreatStream, Release: uint64(number), KeyEpoch: k.Epoch, KeyID: k.KeyID, IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(ListLife).Format(time.RFC3339),
		Artifact: release.Descriptor{Format: stream.Format, Semantics: stream.Semantics, EngineID: stream.EngineID, EngineABI: stream.EngineABI, ByteLength: len(artifact), SHA256: release.Digest(artifact)}}
	envelope, err := release.SignManifest(canonical(m), artifact, p.key)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO threat_list_signatures VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, number, k.Epoch, k.KeyID, now, now.Add(ListLife), digest(envelope), envelope); err != nil {
		return err
	}
	// The newest signature is the only one anybody is given.
	_, err = tx.Exec(ctx, `DELETE FROM threat_list_signatures WHERE NOT (release=$1 AND key_epoch=$2 AND issued_at=$3)`, number, k.Epoch, now)
	return err
}

// Renew signs the newest list again when its signature is a day old or was made
// with a key that no longer signs. The number and the content stay.
func (s *Store) Renew(ctx context.Context, p *Publisher) error {
	if p == nil {
		return nil
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(648251292)"); err != nil {
		return err
	}
	var number int64
	var issued *time.Time
	var epoch *int64
	err = tx.QueryRow(ctx, `SELECT l.release,g.issued_at,g.key_epoch FROM threat_lists l LEFT JOIN threat_list_signatures g USING(release) ORDER BY l.release DESC,g.issued_at DESC LIMIT 1`).Scan(&number, &issued, &epoch)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if issued != nil && time.Since(*issued) < RenewAfter && uint64(*epoch) == p.config.KeyEpoch {
		return nil
	}
	if err = p.signList(ctx, tx, number, time.Now()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ListState is the published list as the page shows it.
type ListState struct {
	Release           int64
	BuiltAt           time.Time
	IssuedAt, Expires *time.Time
	Counts            Counts
	Why               string
	Packed, Unpacked  int
}

func (v ListState) Big() bool { return v.Unpacked >= threatlist.WarnAt }

// List returns the newest list's figures, or nil while there is none.
func (s *Store) List(ctx context.Context) (*ListState, error) {
	var v ListState
	var counts []byte
	err := s.DB.QueryRow(ctx, `SELECT l.release,l.built_at,g.issued_at,g.expires_at,l.counts,l.why,l.packed,l.unpacked FROM threat_lists l LEFT JOIN threat_list_signatures g USING(release) ORDER BY l.release DESC,g.issued_at DESC LIMIT 1`).Scan(&v.Release, &v.BuiltAt, &v.IssuedAt, &v.Expires, &counts, &v.Why, &v.Packed, &v.Unpacked)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err == nil {
		err = json.Unmarshal(counts, &v.Counts)
	}
	return &v, err
}

// Pause stops or resumes new releases. The list that is out keeps being signed,
// so nobody is left with one that ran out.
func (s *Store) Pause(ctx context.Context, p Principal, paused bool) error {
	action := "list.resumed"
	if paused {
		action = "list.paused"
	}
	return s.change(ctx, p, false, action, "", "", func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO settings VALUES('publishing',$1) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, canonical(map[string]any{"paused": paused}))
		return err
	})
}

// VPNServer is one VPN Center that fetches the list. It may look after many
// customers; which ones, it keeps to itself.
type VPNServer struct {
	ID, Name                     string
	KeyMade                      time.Time
	Fetched, Expires, Withdrawn  *time.Time
	Release                      *int64
	Lists, Lookups, Fingerprints int
	Behind                       bool
}

// Late: it should have fetched in the last day.
func (c VPNServer) Late() bool { return c.Fetched == nil || time.Since(*c.Fetched) > 26*time.Hour }

// Servers returns every server, the withdrawn ones last.
func (s *Store) Servers(ctx context.Context) ([]VPNServer, error) {
	rows, err := s.DB.Query(ctx, `SELECT c.id,c.name,COALESCE(c.key_made_at,c.created_at),c.last_fetched_at,c.expires_at,c.revoked_at,c.last_release,COALESCE(d.lists,0),COALESCE(d.lookups,0),COALESCE(d.fingerprints,0),COALESCE(c.last_release<(SELECT max(release) FROM threat_lists),false)
 FROM servers c LEFT JOIN server_days d ON d.server=c.id AND d.day=$1 ORDER BY c.revoked_at IS NOT NULL,lower(c.name) LIMIT 1000`, today())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []VPNServer{}
	for rows.Next() {
		var c VPNServer
		if err = rows.Scan(&c.ID, &c.Name, &c.KeyMade, &c.Fetched, &c.Expires, &c.Withdrawn, &c.Release, &c.Lists, &c.Lookups, &c.Fingerprints, &c.Behind); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// AddServer makes a key for one VPN Center. It is returned once, and only its
// digest is kept.
func (s *Store) AddServer(ctx context.Context, p Principal, name string) (token string, err error) {
	name = sources.Line(name, 120)
	if name == "" {
		return "", errors.New("give the server a name")
	}
	id := randomToken()
	token = "avf_" + randomToken()
	err = s.change(ctx, p, true, "server.added", id, name, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO servers(id,name,token_hash) VALUES($1,$2,$3)`, id, name, digest([]byte(token)))
		if err != nil && strings.Contains(err.Error(), "servers_name") {
			return errors.New("there is a server of this name already")
		}
		return err
	})
	return token, err
}

// RenewKey gives a server another key and ends the one it had at once. What its
// VPN Center already has keeps working until that list runs out, so the machines
// miss nothing while the new key is put in.
func (s *Store) RenewKey(ctx context.Context, p Principal, id string) (name, token string, err error) {
	token = "avf_" + randomToken()
	err = s.change(ctx, p, true, "server.key", id, "", func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `UPDATE servers SET token_hash=$2,key_made_at=now(),expires_at=NULL WHERE id=$1 AND revoked_at IS NULL RETURNING name`, id, digest([]byte(token))).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			err = ErrConflict
		}
		return err
	})
	if err != nil {
		return "", "", err
	}
	return name, token, nil
}

// OperatorKey makes a server's key on the machine itself, for whoever holds its
// account already: no key passes a browser or a clipboard. A server that is not
// there yet is added; one that is there gets another key and loses the old one.
func (s *Store) OperatorKey(ctx context.Context, name string) (token string, added bool, err error) {
	name = sources.Line(name, 120)
	if name == "" {
		return "", false, errors.New("give the server a name")
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback(ctx)
	token = "avf_" + randomToken()
	var id string
	deed, detail := "server.key", ""
	err = tx.QueryRow(ctx, `UPDATE servers SET token_hash=$2,key_made_at=now(),expires_at=NULL WHERE lower(name)=lower($1) AND revoked_at IS NULL RETURNING id`, name, digest([]byte(token))).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		id, added, deed, detail = randomToken(), true, "server.added", name
		_, err = tx.Exec(ctx, `INSERT INTO servers(id,name,token_hash) VALUES($1,$2,$3)`, id, name, digest([]byte(token)))
	}
	if err != nil {
		return "", false, err
	}
	if err = audit(ctx, tx, "operator", deed, id, detail); err != nil {
		return "", false, err
	}
	if err = tx.Commit(ctx); err != nil {
		return "", false, err
	}
	return token, added, nil
}

// WithdrawServer ends a key at once. What its VPN Center already has keeps
// working until that list runs out.
func (s *Store) WithdrawServer(ctx context.Context, p Principal, id string) error {
	return s.change(ctx, p, true, "server.withdrawn", id, "", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE servers SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL`, id)
		if err == nil && tag.RowsAffected() != 1 {
			err = ErrConflict
		}
		return err
	})
}

// Zone is South Africa: UTC+2, no summer time.
var Zone = time.FixedZone("SAST", 2*60*60)

func today() string { return time.Now().In(Zone).Format("2006-01-02") }

// server finds which VPN Center a key belongs to. It answers 401 itself.
func (s *Server) server(w http.ResponseWriter, r *http.Request) (string, bool) {
	refuse := func() (string, bool) {
		w.Header().Set("WWW-Authenticate", "Bearer")
		answer(w, 401, map[string]string{"error": "unauthorized"})
		return "", false
	}
	headers := r.Header.Values("Authorization")
	if len(headers) != 1 || !strings.HasPrefix(headers[0], "Bearer avf_") || len(headers[0]) > 128 {
		return refuse()
	}
	var id string
	err := s.Store.DB.QueryRow(r.Context(), `SELECT id FROM servers WHERE token_hash=$1 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now())`, digest([]byte(strings.TrimPrefix(headers[0], "Bearer ")))).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return refuse()
	}
	if err != nil {
		answer(w, 503, map[string]string{"error": "unavailable"})
		return "", false
	}
	return id, true
}
func answer(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// threatList is GET /api/v1/threat-list: the newest signed list, whole, or 304.
func (s *Server) threatList(w http.ResponseWriter, r *http.Request) {
	id, ok := s.server(w, r)
	if !ok {
		return
	}
	unavailable := func(err error) bool {
		if err != nil {
			answer(w, 503, map[string]string{"error": "unavailable"})
		}
		return err != nil
	}
	var number, epoch int64
	var digest string
	var issued, expires time.Time
	err := s.Store.DB.QueryRow(r.Context(), `SELECT release,key_epoch,etag,issued_at,expires_at FROM threat_list_signatures ORDER BY release DESC,issued_at DESC LIMIT 1`).Scan(&number, &epoch, &digest, &issued, &expires)
	if errors.Is(err, pgx.ErrNoRows) {
		answer(w, 404, map[string]string{"error": "no_list"})
		return
	}
	if unavailable(err) {
		return
	}
	if !time.Now().Before(expires) {
		answer(w, 410, map[string]string{"error": "expired"})
		return
	}
	etag := listTag(number, epoch, issued)
	var envelope []byte
	has, same := hasList(r.Header.Get("If-None-Match"), number, epoch, issued)
	if same {
		etag = has // the copy they keep is still the one their tag names
	} else {
		if unavailable(s.Store.DB.QueryRow(r.Context(), `SELECT envelope FROM threat_list_signatures WHERE release=$1 AND etag=$2`, number, digest).Scan(&envelope)) {
			return
		}
	}
	_, err = s.Store.DB.Exec(r.Context(), `WITH c AS (UPDATE servers SET last_fetched_at=now(),last_release=$2 WHERE id=$1)
 INSERT INTO server_days(server,day,lists) VALUES($1,$3,1) ON CONFLICT(server,day) DO UPDATE SET lists=server_days.lists+1`, id, number, today())
	if unavailable(err) {
		return
	}
	w.Header().Set("ETag", etag)
	if same {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", fmt.Sprint(len(envelope)))
	w.Write(envelope)
}

// SameFor is how far behind a server's copy of one and the same list may be
// signed before it is sent again. The list is signed every day and is valid
// for ListLife, so sending it for the new date alone would be every byte to
// every server every day; a week leaves three to spare, also for a machine
// whose own copy is as far behind its server's.
const SameFor = 7 * 24 * time.Hour

// listTag names a signed list: its release, the key and when it was signed.
// Only the newest signature is kept here, so the tag says what it was.
func listTag(release, epoch int64, issued time.Time) string {
	return fmt.Sprintf(`"%d.%d.%d"`, release, epoch, issued.Unix())
}

// hasList is whether one of the tags sent names the same list, signed with the
// same key and not too long ago, and which.
func hasList(header string, release, epoch int64, issued time.Time) (string, bool) {
	for _, v := range strings.Split(header, ",") {
		v = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(v), "W/"))
		var r, e, at int64
		if n, err := fmt.Sscanf(v, `"%d.%d.%d"`, &r, &e, &at); err != nil || n != 3 || v != listTag(r, e, time.Unix(at, 0)) {
			continue
		}
		if behind := issued.Sub(time.Unix(at, 0)); r == release && e == epoch && behind > -time.Second && behind < SameFor {
			return v, true
		}
	}
	return "", false
}

// Answer is what we say of one fingerprint.
type Answer struct {
	Verdict string             `json:"verdict"`
	Threat  *threatlist.Threat `json:"threat"`
	Source  *string            `json:"source"`
}

const (
	VerdictThreat    = "threat"
	VerdictKnownGood = "known_good"
	VerdictAllowed   = "allowed"
	VerdictUnknown   = "unknown"
)

var fingerprint = regexp.MustCompile(`^[0-9a-f]{64}$`)

// Lookup answers for each fingerprint: allowed before known good, known good
// before a threat, the worst threat first.
func (s *Store) Lookup(ctx context.Context, hashes []string) (map[string]Answer, error) {
	out := make(map[string]Answer, len(hashes))
	own := Own
	rows, err := s.DB.Query(ctx, `SELECT sha256 FROM allowed WHERE ended_at IS NULL AND sha256=ANY($1)`, hashes)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var h string
		if err = rows.Scan(&h); err != nil {
			rows.Close()
			return nil, err
		}
		out[h] = Answer{Verdict: VerdictAllowed, Source: &own}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	good, err := s.KnownGood(ctx)
	if err != nil {
		return nil, err
	}
	rest := []string{}
	for _, h := range hashes {
		if _, done := out[h]; done {
			continue
		}
		who, err := isGood(good, h)
		if err != nil {
			return nil, err
		}
		if who != "" {
			out[h] = Answer{Verdict: VerdictKnownGood, Source: &who}
			continue
		}
		out[h] = Answer{Verdict: VerdictUnknown}
		rest = append(rest, h)
	}
	rows, err = s.DB.Query(ctx, `SELECT DISTINCT ON(e.value) e.value,t.id,t.name,t.kind,t.level,t.source,t.about,t.reference FROM entries e JOIN threats t ON t.id=e.threat JOIN sources s ON s.id=t.source WHERE e.type='sha256' AND e.value=ANY($1) AND `+served+` ORDER BY e.value,`+levelOrder, rest)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var h string
		t := &threatlist.Threat{}
		if err = rows.Scan(&h, &t.ID, &t.Name, &t.Kind, &t.Level, &t.Source, &t.About, &t.Reference); err != nil {
			return nil, err
		}
		out[h] = Answer{VerdictThreat, t, &t.Source}
	}
	return out, rows.Err()
}

// MostLookups is how many fingerprints one request may ask about.
const MostLookups = 1000

// lookup is POST /api/v1/lookup. Only fingerprints come in, and only how many
// were asked is kept.
func (s *Server) lookup(w http.ResponseWriter, r *http.Request) {
	id, ok := s.server(w, r)
	if !ok {
		return
	}
	bad := func(why string) { answer(w, 400, map[string]string{"error": "bad_request", "detail": why}) }
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 128<<10))
	if err != nil {
		bad("at most 1,000 fingerprints")
		return
	}
	var ask struct {
		SHA256 []string `json:"sha256"`
	}
	d := json.NewDecoder(strings.NewReader(string(raw)))
	d.DisallowUnknownFields()
	if d.Decode(&ask) != nil || d.More() {
		bad(`send {"sha256": ["<64 hex>"]}`)
		return
	}
	if len(ask.SHA256) == 0 || len(ask.SHA256) > MostLookups {
		bad("1 to 1,000 fingerprints")
		return
	}
	for i, h := range ask.SHA256 {
		ask.SHA256[i] = strings.ToLower(h)
		if !fingerprint.MatchString(ask.SHA256[i]) {
			bad("a fingerprint is 64 hexadecimal digits")
			return
		}
	}
	out, err := s.Store.Lookup(r.Context(), ask.SHA256)
	if err == nil {
		_, err = s.Store.DB.Exec(r.Context(), `INSERT INTO server_days(server,day,lookups,fingerprints) VALUES($1,$2,1,$3) ON CONFLICT(server,day) DO UPDATE SET lookups=server_days.lookups+1,fingerprints=server_days.fingerprints+excluded.fingerprints`, id, today(), len(out))
	}
	if err != nil {
		answer(w, 503, map[string]string{"error": "unavailable"})
		return
	}
	answer(w, 200, map[string]any{"sha256": out})
}
