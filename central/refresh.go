package central

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/sources"
	"github.com/jackc/pgx/v5"
)

// Own is the source of what we add by hand.
const Own = "own"

// EnsureSources gives every known source its row. New ones are due at once, and
// their first import waits for a person.
func (s *Store) EnsureSources(ctx context.Context) error {
	ids := []string{}
	for _, v := range sources.All {
		ids = append(ids, v.ID)
	}
	_, err := s.DB.Exec(ctx, `INSERT INTO sources(id,next_at) SELECT unnest($1::text[]),now() UNION ALL SELECT '`+Own+`','infinity' ON CONFLICT DO NOTHING`, ids)
	return err
}

// Recover closes the refreshes the service was stopped in the middle of.
func (s *Store) Recover(ctx context.Context) error {
	_, err := s.DB.Exec(ctx, `UPDATE refreshes SET state='failed',reason='The service was restarted',finished_at=now() WHERE state='running'`)
	return err
}

// goodLists keeps the known good fingerprints in memory, as the database has
// them: 28 MB for 860,000 files.
type goodLists struct {
	sync.Mutex
	at    map[string]int64
	lists map[string]*sources.HashFile
}

// KnownGood is everything we know to be fine: our own short list, the warning
// lists that are switched on, and what MoreGood adds.
func (s *Store) KnownGood(ctx context.Context) (sources.KnownGood, error) {
	s.good.Lock()
	defer s.good.Unlock()
	if s.good.at == nil {
		s.good.at, s.good.lists = map[string]int64{}, map[string]*sources.HashFile{}
	}
	rows, err := s.DB.Query(ctx, `SELECT k.source,k.refresh FROM known_good k JOIN sources s ON s.id=k.source WHERE s.enabled ORDER BY k.source`)
	if err != nil {
		return nil, err
	}
	now := map[string]int64{}
	for rows.Next() {
		var id string
		var refresh int64
		if err = rows.Scan(&id, &refresh); err != nil {
			rows.Close()
			return nil, err
		}
		now[id] = refresh
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	own := sources.OwnGood()
	out := sources.Several{&sources.HashFile{Who: Own, Size: own.Size, Bytes: own.Bytes}}
	for id, refresh := range now {
		if s.good.at[id] != refresh {
			var b []byte
			if err = s.DB.QueryRow(ctx, `SELECT hashes FROM known_good WHERE source=$1`, id).Scan(&b); err != nil {
				return nil, err
			}
			s.good.at[id], s.good.lists[id] = refresh, sources.InMemory(id, b)
		}
		out = append(out, s.good.lists[id])
	}
	for id := range s.good.at {
		if _, on := now[id]; !on {
			delete(s.good.at, id)
			delete(s.good.lists, id)
		}
	}
	if s.MoreGood != nil {
		out = append(out, s.MoreGood)
	}
	return out, nil
}
func isGood(good sources.KnownGood, sha256 string) (string, error) {
	b, err := hex.DecodeString(sha256)
	if err != nil || len(b) != 32 {
		return "", errors.New("not a SHA-256 fingerprint")
	}
	who, ok, err := good.Has([32]byte(b))
	if !ok {
		who = ""
	}
	return who, err
}

// content is what a refresh keeps of a reading, so it can go live later or come
// back after an undo.
type content struct {
	Threats []sources.Threat `json:"threats,omitempty"`
	Good    []byte           `json:"good,omitempty"`
}

func pack(v any) ([]byte, error) {
	var out bytes.Buffer
	z := gzip.NewWriter(&out)
	err := json.NewEncoder(z).Encode(v)
	if err == nil {
		err = z.Close()
	}
	return out.Bytes(), err
}
func unpack(b []byte, v any) error {
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return err
	}
	raw, err := io.ReadAll(io.LimitReader(z, 256<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// Changed is one line of what a refresh does: a threat, and how many entries
// come or go with it.
type Changed struct {
	Name  string `json:"n"`
	Count int    `json:"c"`
}

type identity struct{ Key, Type, Value, Issuer string }

// verdict is what the checks say of a reading. No reason to hold it means it
// goes live by itself.
type verdict struct {
	added, removed int
	sample         []Changed
	reasons        []string
	// fine is how many of the new files we know to be fine: kept, never served.
	fine int
}

// Thresholds of AV-CONTRACT section 1.
const (
	mostShrink = 20
	mostGrowth = 50
)

// judgeSize counts what goes and what comes, not only the difference: a list
// replaced whole by another of the same size must not pass.
func judgeSize(first bool, before, added, removed int) []string {
	if first {
		return []string{"First import"}
	}
	if before > 0 && removed*100 > before*mostShrink {
		return []string{fmt.Sprintf("It shrank by %d%%", removed*100/before)}
	}
	if before > 0 && added*100 > before*mostGrowth {
		return []string{fmt.Sprintf("It grew by %d%%", added*100/before)}
	}
	return nil
}
func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// Refresh reads a source and, when every check passes, makes it live. Whatever
// goes wrong, what was live stays live.
func (s *Store) Refresh(ctx context.Context, src sources.Source, transport http.RoundTripper, actor string) (id int64, state string, err error) {
	if err = s.DB.QueryRow(ctx, `INSERT INTO refreshes(source,state,started_by) VALUES($1,'running',$2) RETURNING id`, src.ID, actor).Scan(&id); err != nil {
		return 0, "", err
	}
	state, err = s.refresh(ctx, id, src, transport)
	if err != nil {
		// The reading, the checks or the database: the same answer, and another try
		// tomorrow.
		c, done := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer done()
		_, e := s.DB.Exec(c, `UPDATE refreshes SET state='failed',reason=$2,finished_at=now() WHERE id=$1`, id, sources.Line(capital(err.Error()), 200))
		if e == nil {
			_, e = s.DB.Exec(c, `UPDATE sources SET next_at=now()+interval '1 day' WHERE id=$1`, src.ID)
		}
		return id, "failed", errors.Join(err, e)
	}
	return id, state, nil
}
func capital(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
func (s *Store) refresh(ctx context.Context, id int64, src sources.Source, transport http.RoundTripper) (string, error) {
	haul, err := src.Read(ctx, sources.NewFetcher(transport))
	if err != nil {
		return "", err
	}
	var accepted *string
	var live *int64
	var enabled bool
	if err = s.DB.QueryRow(ctx, `SELECT licence,live_refresh,enabled FROM sources WHERE id=$1`, src.ID).Scan(&accepted, &live, &enabled); err != nil {
		return "", err
	}
	kept := content{haul.Threats, haul.Good}
	body, err := pack(kept)
	if err != nil {
		return "", err
	}
	sum := digest(canonical(kept))
	v, err := s.judge(ctx, src, kept, live == nil)
	if err != nil {
		return "", err
	}
	want := src.LicenceText()
	if accepted != nil {
		want = *accepted
	}
	if haul.Licence == "" || !sources.SameLicence(haul.Licence, want) {
		v.reasons = append(v.reasons, "The licence changed")
	}
	if v.fine > 0 {
		haul.LeftOut["Known good files: kept, never served"] = v.fine
	}
	var undone bool
	if err = s.DB.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM refreshes WHERE source=$1 AND digest=$2 AND state='undone')`, src.ID, sum).Scan(&undone); err != nil {
		return "", err
	}
	if undone {
		v.reasons = append(v.reasons, "You undid this one")
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if err = lockSource(ctx, tx); err != nil {
		return "", err
	}
	var liveSum string
	if live != nil {
		if err = tx.QueryRow(ctx, `SELECT r.digest FROM sources s JOIN refreshes r ON r.id=s.live_refresh WHERE s.id=$1`, src.ID).Scan(&liveSum); err != nil {
			return "", err
		}
	}
	state := "waiting"
	if liveSum == sum && len(v.reasons) == 0 {
		state, body = "unchanged", nil
	}
	_, err = tx.Exec(ctx, `UPDATE refreshes SET state=$2,reason=$3,finished_at=now(),revision=$4,digest=$5,licence=$6,bytes=$7,threats=$8,entries=$9,added=$10,removed=$11,left_out=$12,sample=$13,content=$14 WHERE id=$1`,
		id, state, strings.Join(v.reasons, ", "), haul.Revision, sum, haul.Licence, haul.Bytes, len(haul.Threats), haul.Entries(), v.added, v.removed, canonical(haul.LeftOut), canonical(v.sample), body)
	if err != nil {
		return "", err
	}
	// A newer reading takes the place of one still waiting.
	if _, err = tx.Exec(ctx, `UPDATE refreshes SET state='replaced',reason='A newer one came',content=NULL WHERE source=$1 AND state='waiting' AND id<>$2`, src.ID, id); err != nil {
		return "", err
	}
	next := `UPDATE sources SET next_at=now()+make_interval(days=>every_days) WHERE id=$1`
	if state == "unchanged" {
		next = `UPDATE sources SET next_at=now()+make_interval(days=>every_days),fresh_at=now() WHERE id=$1`
	}
	if _, err = tx.Exec(ctx, next, src.ID); err != nil {
		return "", err
	}
	if state == "waiting" && len(v.reasons) == 0 {
		if err = s.goLive(ctx, tx, src, id, ""); err != nil {
			return "", err
		}
		state = "live"
	}
	return state, tx.Commit(ctx)
}

// lockSource: one change to the threat database at a time.
func lockSource(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(648251294)")
	return err
}

// judge compares a reading with what is live and with what we know to be fine.
func (s *Store) judge(ctx context.Context, src sources.Source, now content, first bool) (verdict, error) {
	var v verdict
	if src.Kind == sources.GoodFiles {
		var before []byte
		err := s.DB.QueryRow(ctx, `SELECT hashes FROM known_good WHERE source=$1`, src.ID).Scan(&before)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return v, err
		}
		v.added, v.removed = compareSorted(before, now.Good)
		v.reasons = judgeSize(first, len(before)/32, v.added, v.removed)
		return v, nil
	}
	rows, err := s.DB.Query(ctx, `SELECT t.key,t.name,e.type,e.value,e.issuer FROM entries e JOIN threats t ON t.id=e.threat WHERE t.source=$1 AND e.withdrawn_at IS NULL`, src.ID)
	if err != nil {
		return v, err
	}
	before, names := map[identity]string{}, map[string]int{}
	known := map[string]bool{}
	for rows.Next() {
		var i identity
		var name string
		if err = rows.Scan(&i.Key, &name, &i.Type, &i.Value, &i.Issuer); err != nil {
			rows.Close()
			return v, err
		}
		before[i] = name
		known[i.Value] = true
	}
	if err = rows.Err(); err != nil {
		return v, err
	}
	total := 0
	var fresh []string
	for _, t := range now.Threats {
		for _, m := range t.Matches {
			total++
			i := identity{t.Key, m.Type, m.Value, m.Issuer}
			if _, ok := before[i]; ok {
				delete(before, i)
				continue
			}
			v.added++
			names[t.Name]++
			if m.Type == sources.SHA256 && !known[m.Value] {
				known[m.Value] = true
				fresh = append(fresh, m.Value)
			}
		}
	}
	gone := map[string]int{}
	for _, name := range before {
		gone[name]--
		v.removed++
	}
	v.sample = append(biggest(names), biggest(gone)...)
	v.reasons = judgeSize(first, total-v.added+v.removed, v.added, v.removed)
	good, err := s.KnownGood(ctx)
	if err != nil {
		return v, err
	}
	for _, h := range fresh {
		who, err := isGood(good, h)
		if err != nil {
			return v, err
		}
		if who != "" {
			v.fine++
		}
	}
	// A first import waits for a person anyway, who sees the number.
	if v.fine > 0 && !first {
		v.reasons = append(v.reasons, count(v.fine, "new one is a known good file", "new ones are known good files"))
	}
	var allowed int
	if err = s.DB.QueryRow(ctx, `SELECT count(*) FROM allowed WHERE ended_at IS NULL AND sha256=ANY($1)`, fresh).Scan(&allowed); err != nil {
		return v, err
	}
	if allowed > 0 {
		v.reasons = append(v.reasons, count(allowed, "new one is on our allowed list", "new ones are on our allowed list"))
	}
	return v, nil
}

// biggest is the eight names with the most entries coming or going.
func biggest(m map[string]int) []Changed {
	out := []Changed{}
	for n, c := range m {
		out = append(out, Changed{n, c})
	}
	size := func(c int) int { return max(c, -c) }
	sort.Slice(out, func(i, j int) bool {
		return size(out[i].Count) > size(out[j].Count) || out[i].Count == out[j].Count && out[i].Name < out[j].Name
	})
	return out[:min(len(out), 8)]
}
func compareSorted(a, b []byte) (added, removed int) {
	for len(a) > 0 || len(b) > 0 {
		switch {
		case len(a) == 0:
			return added + len(b)/32, removed
		case len(b) == 0:
			return added, removed + len(a)/32
		}
		switch bytes.Compare(a[:32], b[:32]) {
		case 0:
			a, b = a[32:], b[32:]
		case -1:
			a = a[32:]
			removed++
		default:
			b = b[32:]
			added++
		}
	}
	return
}

// goLive puts a kept reading into the database. What the source no longer names
// is withdrawn, never deleted; what a person withdrew stays withdrawn.
func (s *Store) goLive(ctx context.Context, tx pgx.Tx, src sources.Source, refresh int64, actor string) error {
	var body []byte
	var revision string
	var licence *string
	if err := tx.QueryRow(ctx, `SELECT content,revision,licence FROM refreshes WHERE id=$1 AND source=$2`, refresh, src.ID).Scan(&body, &revision, &licence); err != nil {
		return err
	}
	if body == nil {
		return errors.New("this reading was not kept; refresh the source instead")
	}
	var now content
	if err := unpack(body, &now); err != nil {
		return err
	}
	if src.Kind == sources.GoodFiles {
		if _, err := tx.Exec(ctx, `INSERT INTO known_good VALUES($1,$2,$3) ON CONFLICT(source) DO UPDATE SET refresh=excluded.refresh,hashes=excluded.hashes`, src.ID, refresh, now.Good); err != nil {
			return err
		}
	} else if err := putThreats(ctx, tx, src.ID, src.Licence, revision, refresh, now.Threats); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE refreshes SET state='replaced' WHERE source=$1 AND state='live'`, src.ID); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE refreshes SET state='live',decided_by=nullif($2,''),decided_at=now() WHERE id=$1`, refresh, actor); err != nil {
		return err
	}
	// A licence a person has seen and accepted becomes the one to compare with.
	if _, err := tx.Exec(ctx, `UPDATE sources SET live_refresh=$2,fresh_at=now(),licence=CASE WHEN $3='' THEN licence ELSE $4 END,accepted_at=CASE WHEN $3='' THEN accepted_at ELSE now() END,accepted_by=CASE WHEN $3='' THEN accepted_by ELSE $3 END WHERE id=$1`, src.ID, refresh, actor, licence); err != nil {
		return err
	}
	// Three readings back can be undone to; older ones keep their figures only.
	_, err := tx.Exec(ctx, `UPDATE refreshes SET content=NULL WHERE source=$1 AND content IS NOT NULL AND state<>'live' AND id NOT IN (SELECT id FROM refreshes WHERE source=$1 AND content IS NOT NULL AND state<>'live' ORDER BY id DESC LIMIT 3)`, src.ID)
	return err
}

// putThreats writes a source's threats and their entries. A threat keeps the id
// it was first given for as long as its source calls it by the same name.
func putThreats(ctx context.Context, tx pgx.Tx, source, licence, revision string, refresh int64, list []sources.Threat) error {
	ids, taken := map[string]string{}, map[string]bool{}
	rows, err := tx.Query(ctx, `SELECT id,key FROM threats WHERE source=$1`, source)
	if err != nil {
		return err
	}
	for rows.Next() {
		var id, key string
		if err = rows.Scan(&id, &key); err != nil {
			rows.Close()
			return err
		}
		ids[key], taken[id] = id, true
	}
	if err = rows.Err(); err != nil {
		return err
	}
	var tid, tkey, tkind, tlevel, tname, tabout, tref []string
	var ethreat, etype, evalue, eissuer, efile, enote, eheld, efiles []string
	for _, t := range list {
		id := ids[t.Key]
		if id == "" {
			if id = source + ":" + t.Slug; taken[id] {
				id += "-" + digest([]byte(t.Key))[:8]
			}
			taken[id] = true
		}
		tid, tkey, tkind, tlevel = append(tid, id), append(tkey, t.Key), append(tkind, t.Kind), append(tlevel, t.Level)
		tname, tabout, tref = append(tname, t.Name), append(tabout, t.About), append(tref, t.Reference)
		for _, m := range t.Matches {
			ethreat, etype, evalue, eissuer = append(ethreat, id), append(etype, m.Type), append(evalue, m.Value), append(eissuer, m.Issuer)
			efile, enote, eheld, efiles = append(efile, m.File), append(enote, m.Note), append(eheld, m.Held), append(efiles, m.Files)
		}
	}
	_, err = tx.Exec(ctx, `INSERT INTO threats(id,source,key,kind,level,name,about,reference,licence,revision,refresh)
 SELECT i,$8,k,d,l,n,a,r,$9,$10,$11 FROM unnest($1::text[],$2::text[],$3::text[],$4::text[],$5::text[],$6::text[],$7::text[]) AS x(i,k,d,l,n,a,r)
 ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,level=excluded.level,name=excluded.name,about=excluded.about,reference=excluded.reference,licence=excluded.licence,revision=excluded.revision,refresh=excluded.refresh,
  withdrawn_at=CASE WHEN threats.withdrawn_by='source' THEN NULL ELSE threats.withdrawn_at END,withdrawn_by=CASE WHEN threats.withdrawn_by='source' THEN NULL ELSE threats.withdrawn_by END`,
		tid, tkey, tkind, tlevel, tname, tabout, tref, source, licence, revision, refresh)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO entries(threat,type,value,issuer,file,note,held,revision,refresh,files)
 SELECT t,y,v,i,f,n,h,$8,$9,o FROM unnest($1::text[],$2::text[],$3::text[],$4::text[],$5::text[],$6::text[],$7::text[],$10::text[]) AS x(t,y,v,i,f,n,h,o)
 ON CONFLICT(threat,type,value,issuer) DO UPDATE SET file=excluded.file,note=excluded.note,held=excluded.held,files=excluded.files,revision=excluded.revision,refresh=excluded.refresh,withdrawn_at=NULL`,
		ethreat, etype, evalue, eissuer, efile, enote, eheld, revision, refresh, efiles)
	if err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `UPDATE entries e SET withdrawn_at=now() FROM threats t WHERE t.id=e.threat AND t.source=$1 AND e.withdrawn_at IS NULL AND e.refresh IS DISTINCT FROM $2`, source, refresh); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE threats SET withdrawn_at=now(),withdrawn_by='source' WHERE source=$1 AND withdrawn_at IS NULL AND refresh IS DISTINCT FROM $2`, source, refresh)
	return err
}

// Sweep marks every fingerprint that is a known good file, and takes the mark
// off where it no longer is one. Marked entries are never served. An Authenticode
// fingerprint is marked with any file it stands for, or a known good driver would
// still be found by the other of its two names.
func (s *Store) Sweep(ctx context.Context) error {
	good, err := s.KnownGood(ctx)
	if err != nil {
		return err
	}
	rows, err := s.DB.Query(ctx, `SELECT DISTINCT type,value,good,files FROM entries WHERE type IN ('sha256','authentihash') AND withdrawn_at IS NULL`)
	if err != nil {
		return err
	}
	var kinds, values, marks []string
	for rows.Next() {
		var kind, value, mark, files string
		if err = rows.Scan(&kind, &value, &mark, &files); err != nil {
			rows.Close()
			return err
		}
		if kind == sources.SHA256 {
			files = value
		}
		who := ""
		for _, file := range strings.Fields(files) {
			if who == "" {
				if who, err = isGood(good, file); err != nil {
					rows.Close()
					return err
				}
			}
		}
		if who != mark {
			kinds, values, marks = append(kinds, kind), append(values, value), append(marks, who)
		}
	}
	if err = rows.Err(); err != nil || len(values) == 0 {
		return err
	}
	_, err = s.DB.Exec(ctx, `UPDATE entries e SET good=x.g FROM unnest($1::text[],$2::text[],$3::text[]) AS x(k,v,g) WHERE e.type=x.k AND e.value=x.v`, kinds, values, marks)
	return err
}

// Accept puts a waiting reading live, on a person's word.
func (s *Store) Accept(ctx context.Context, p Principal, source string, refresh int64) error {
	return s.decide(ctx, p, source, "source.accepted", func(tx pgx.Tx, src sources.Source) (string, error) {
		var state, reason string
		if err := tx.QueryRow(ctx, `SELECT state,reason FROM refreshes WHERE id=$1 AND source=$2`, refresh, source).Scan(&state, &reason); err != nil {
			return "", err
		}
		if state != "waiting" {
			return "", ErrConflict
		}
		return reason, s.goLive(ctx, tx, src, refresh, p.Subject)
	})
}

// AcceptAll accepts every reading that waits, of the sources that are on: ten
// first imports are one decision.
func (s *Store) AcceptAll(ctx context.Context, p Principal) error {
	rows, err := s.DB.Query(ctx, `SELECT r.source,r.id FROM refreshes r JOIN sources s ON s.id=r.source WHERE r.state='waiting' AND s.enabled ORDER BY r.source`)
	if err != nil {
		return err
	}
	type waiting struct {
		source string
		id     int64
	}
	list, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (w waiting, err error) { err = row.Scan(&w.source, &w.id); return })
	if err != nil {
		return err
	}
	if len(list) == 0 {
		return ErrConflict
	}
	for _, w := range list {
		if err = s.Accept(ctx, p, w.source, w.id); err != nil {
			return fmt.Errorf("%s: %w", SourceName(w.source), err)
		}
	}
	return nil
}

// Refuse leaves a waiting reading out; what is live stays.
func (s *Store) Refuse(ctx context.Context, p Principal, source string, refresh int64) error {
	return s.decide(ctx, p, source, "source.refused", func(tx pgx.Tx, _ sources.Source) (string, error) {
		tag, err := tx.Exec(ctx, `UPDATE refreshes SET state='refused',decided_by=$3,decided_at=now(),content=NULL WHERE id=$1 AND source=$2 AND state='waiting'`, refresh, source, p.Subject)
		if err == nil && tag.RowsAffected() != 1 {
			err = ErrConflict
		}
		return "", err
	})
}

// Undo puts a source back to the reading before the live one.
func (s *Store) Undo(ctx context.Context, p Principal, source string) error {
	return s.decide(ctx, p, source, "source.undone", func(tx pgx.Tx, src sources.Source) (string, error) {
		var live, before int64
		err := tx.QueryRow(ctx, `SELECT live_refresh FROM sources WHERE id=$1 AND live_refresh IS NOT NULL`, source).Scan(&live)
		if err == nil {
			err = tx.QueryRow(ctx, `SELECT id FROM refreshes WHERE source=$1 AND state='replaced' AND content IS NOT NULL AND id<$2 ORDER BY id DESC LIMIT 1`, source, live).Scan(&before)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			return "", errors.New("there is no earlier one to go back to")
		}
		if err != nil {
			return "", err
		}
		if err = s.goLive(ctx, tx, src, before, p.Subject); err != nil {
			return "", err
		}
		_, err = tx.Exec(ctx, `UPDATE refreshes SET state='undone',decided_by=$2,decided_at=now() WHERE id=$1`, live, p.Subject)
		return "", err
	})
}

// SwitchSource turns a source on or off. Off, nothing of it is served and it is
// not read; its entries stay.
func (s *Store) SwitchSource(ctx context.Context, p Principal, source string, on bool) error {
	action := "source.off"
	if on {
		action = "source.on"
	}
	return s.decide(ctx, p, source, action, func(tx pgx.Tx, _ sources.Source) (string, error) {
		_, err := tx.Exec(ctx, `UPDATE sources SET enabled=$2 WHERE id=$1`, source, on)
		return "", err
	})
}

// RefreshSoon makes a source due now.
func (s *Store) RefreshSoon(ctx context.Context, p Principal, source string) error {
	return s.decide(ctx, p, source, "source.refresh", func(tx pgx.Tx, _ sources.Source) (string, error) {
		_, err := tx.Exec(ctx, `UPDATE sources SET next_at=now() WHERE id=$1`, source)
		return "", err
	})
}
func (s *Store) decide(ctx context.Context, p Principal, source, action string, change func(pgx.Tx, sources.Source) (string, error)) error {
	src, ok := sources.ByID(source)
	if !ok {
		return errors.New("there is no such source")
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = current(ctx, tx, p, false); err != nil {
		return err
	}
	if err = lockSource(ctx, tx); err != nil {
		return err
	}
	detail, err := change(tx, src)
	if err != nil {
		return err
	}
	if err = audit(ctx, tx, p.Subject, action, source, detail); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Keeper does what nobody should have to remember: reads the sources when they
// are due, publishes what changed and signs the list again every day.
type Keeper struct {
	Store     *Store
	Publisher *Publisher
	// Transport is for tests; nil is the internet.
	Transport http.RoundTripper
	soon      chan struct{}
	once      sync.Once
}

func (k *Keeper) bell() chan struct{} {
	k.once.Do(func() { k.soon = make(chan struct{}, 1) })
	return k.soon
}

// Ring has the keeper look at once instead of within the minute.
func (k *Keeper) Ring() {
	select {
	case k.bell() <- struct{}{}:
	default:
	}
}

// Run works until the context ends.
func (k *Keeper) Run(ctx context.Context) {
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	for {
		if err := k.Once(ctx); err != nil && ctx.Err() == nil {
			log.Printf("Keeper: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-k.bell():
		}
	}
}

// Once does what is due now, one source at a time.
func (k *Keeper) Once(ctx context.Context) error {
	for ctx.Err() == nil {
		var id string
		err := k.Store.DB.QueryRow(ctx, `SELECT id FROM sources WHERE enabled AND next_at<=now() ORDER BY (id='misp') DESC,next_at,id LIMIT 1`).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			break
		}
		if err != nil {
			return err
		}
		src, ok := sources.ByID(id)
		if !ok {
			// A source an older or newer version of this service knows.
			if _, err = k.Store.DB.Exec(ctx, `UPDATE sources SET next_at='infinity' WHERE id=$1`, id); err != nil {
				return err
			}
			continue
		}
		_, state, err := k.Store.Refresh(ctx, src, k.Transport, "keeper")
		if err != nil {
			log.Printf("Refresh of %s: %v", id, err)
			if state != "failed" {
				return err
			}
		}
		if state == "live" {
			if err = k.Store.Publish(ctx, k.Publisher, src.Name+" refreshed"); err != nil {
				log.Printf("Threat list: %v", err)
			}
		}
	}
	return k.Store.Renew(ctx, k.Publisher)
}
