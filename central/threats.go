package central

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/sources"
	"github.com/jackc/pgx/v5"
)

// current makes sure, inside the change's own transaction, that the person may
// still do this: the account, the role and the session may have ended since the
// page was drawn.
func current(ctx context.Context, tx pgx.Tx, p Principal, admin bool) error {
	var role string
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT role,enabled FROM admins WHERE subject=$1 FOR SHARE`, p.Subject).Scan(&role, &enabled); err != nil || !enabled || admin && role != "admin" {
		return ErrDenied
	}
	if p.TokenHash != "" {
		var one int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM sessions WHERE token_hash=$1 AND subject=$2 AND expires_at>now() FOR SHARE`, p.TokenHash, p.Subject).Scan(&one); err != nil {
			return ErrDenied
		}
	}
	return nil
}

// change runs one person's change with its line in the activity log.
func (s *Store) change(ctx context.Context, p Principal, admin bool, action, target, detail string, do func(pgx.Tx) error) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = current(ctx, tx, p, admin); err != nil {
		return err
	}
	if err = do(tx); err != nil {
		return err
	}
	if err = audit(ctx, tx, p.Subject, action, target, detail); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ThreatRow is a threat in the grid.
type ThreatRow struct {
	ID, Name, Kind, Level, Source, About, Reference, Licence, Revision string
	CameAt                                                             time.Time
	Withdrawn                                                          *time.Time
	WithdrawnBy, WithdrawnNote, CreatedBy                              string
	Entries, Served                                                    int
}

// Entry is one thing a threat is matched on.
type Entry struct {
	Type, Value, Issuer, File, Note, Held, Good, Revision string
	CameAt                                                time.Time
	Withdrawn                                             *time.Time
	Allowed                                               bool
	// Also are the other sources that name the same fingerprint.
	Also []string
}

// Filter is what the grid is asked for.
type Filter struct {
	Q, Kind, Level, Source, State string
	Page                          int
}

const PageSize = 50

func (f Filter) Any() bool {
	return f.Q != "" || f.Kind != "" || f.Level != "" || f.Source != "" || f.State != ""
}

// Query is the filter as an address, with another page.
func (f Filter) Query(page int) string {
	v := url.Values{}
	for k, x := range map[string]string{"q": f.Q, "kind": f.Kind, "level": f.Level, "source": f.Source, "state": f.State} {
		if x != "" {
			v.Set(k, x)
		}
	}
	if page > 1 {
		v.Set("page", fmt.Sprint(page))
	}
	if len(v) == 0 {
		return "/threats"
	}
	return "/threats?" + v.Encode()
}

var likeEscape = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

// Search finds threats by a fingerprint, a file, a tool, a driver or a name.
func (s *Store) Search(ctx context.Context, f Filter) (list []ThreatRow, total int, err error) {
	where, args := []string{"true"}, []any{}
	arg := func(v any) string { args = append(args, v); return fmt.Sprintf("$%d", len(args)) }
	if q := strings.TrimSpace(f.Q); q != "" {
		if h := strings.ToLower(q); regexp.MustCompile(`^[0-9a-f:]{30,}$`).MatchString(h) {
			where = append(where, "t.id IN (SELECT threat FROM entries WHERE value="+arg(sources.CleanSerial(h))+" OR value="+arg(h)+")")
		} else {
			p := arg("%" + likeEscape.Replace(q) + "%")
			where = append(where, "(t.name ILIKE "+p+" OR t.id ILIKE "+p+" OR t.about ILIKE "+p+" OR t.id IN (SELECT threat FROM entries WHERE value ILIKE "+p+" OR file ILIKE "+p+" OR note ILIKE "+p+"))")
		}
	}
	for column, v := range map[string]string{"t.kind": f.Kind, "t.level": f.Level, "t.source": f.Source} {
		if v != "" {
			where = append(where, column+"="+arg(v))
		}
	}
	switch f.State {
	case "withdrawn":
		where = append(where, "t.withdrawn_at IS NOT NULL")
	case "left":
		where = append(where, "t.withdrawn_at IS NULL AND EXISTS(SELECT 1 FROM entries e WHERE e.threat=t.id AND e.withdrawn_at IS NULL AND (e.good<>'' OR e.held<>''))")
	case "twice":
		where = append(where, "t.withdrawn_at IS NULL AND EXISTS(SELECT 1 FROM entries e JOIN entries o ON o.value=e.value AND o.type=e.type AND o.withdrawn_at IS NULL JOIN threats u ON u.id=o.threat WHERE e.threat=t.id AND e.type='sha256' AND e.withdrawn_at IS NULL AND u.source<>t.source)")
	default:
		where = append(where, "t.withdrawn_at IS NULL")
	}
	cond := strings.Join(where, " AND ")
	if err = s.DB.QueryRow(ctx, `SELECT count(*) FROM threats t WHERE `+cond, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	page := max(f.Page, 1)
	rows, err := s.DB.Query(ctx, threatColumns+` WHERE `+cond+` ORDER BY array_position(ARRAY['critical','high','medium','low'],t.level),t.came_at DESC,lower(t.name),t.id LIMIT `+arg(PageSize)+` OFFSET `+arg((page-1)*PageSize), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	list = []ThreatRow{}
	for rows.Next() {
		t, err := scanThreat(rows)
		if err != nil {
			return nil, 0, err
		}
		list = append(list, t)
	}
	return list, total, rows.Err()
}

const threatColumns = `SELECT t.id,t.name,t.kind,t.level,t.source,t.about,t.reference,t.licence,t.revision,t.came_at,t.withdrawn_at,COALESCE(t.withdrawn_by,''),t.withdrawn_note,COALESCE(t.created_by,''),
 (SELECT count(*) FROM entries e WHERE e.threat=t.id AND e.withdrawn_at IS NULL),
 (SELECT count(*) FROM entries e JOIN sources s ON s.id=t.source WHERE e.threat=t.id AND ` + served + `)
 FROM threats t`

func scanThreat(row pgx.Row) (t ThreatRow, err error) {
	err = row.Scan(&t.ID, &t.Name, &t.Kind, &t.Level, &t.Source, &t.About, &t.Reference, &t.Licence, &t.Revision, &t.CameAt, &t.Withdrawn, &t.WithdrawnBy, &t.WithdrawnNote, &t.CreatedBy, &t.Entries, &t.Served)
	return
}

// MostEntries is how many of a threat's entries its page shows at a time.
const MostEntries = 50

// Threat returns one threat with a page of its entries.
func (s *Store) Threat(ctx context.Context, id string, page int) (t ThreatRow, list []Entry, all int, err error) {
	if t, err = scanThreat(s.DB.QueryRow(ctx, threatColumns+` WHERE t.id=$1`, id)); err != nil {
		return
	}
	if err = s.DB.QueryRow(ctx, `SELECT count(*) FROM entries WHERE threat=$1`, id).Scan(&all); err != nil {
		return
	}
	rows, err := s.DB.Query(ctx, `SELECT e.type,e.value,e.issuer,e.file,e.note,e.held,e.good,e.revision,e.came_at,e.withdrawn_at,
 EXISTS(SELECT 1 FROM allowed a WHERE a.sha256=e.value AND a.ended_at IS NULL),
 ARRAY(SELECT DISTINCT u.source FROM entries o JOIN threats u ON u.id=o.threat WHERE o.value=e.value AND o.type=e.type AND o.withdrawn_at IS NULL AND u.source<>$2 ORDER BY 1)
 FROM entries e WHERE e.threat=$1 ORDER BY e.withdrawn_at IS NOT NULL,array_position(ARRAY['name','file','publisher','domain','sha256','authentihash','certificate'],e.type),e.file='',lower(e.file),e.value LIMIT $3 OFFSET $4`, id, t.Source, MostEntries, (max(page, 1)-1)*MostEntries)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var e Entry
		if err = rows.Scan(&e.Type, &e.Value, &e.Issuer, &e.File, &e.Note, &e.Held, &e.Good, &e.Revision, &e.CameAt, &e.Withdrawn, &e.Allowed, &e.Also); err != nil {
			return
		}
		list = append(list, e)
	}
	err = rows.Err()
	return
}

// OwnThreat is one added by hand.
type OwnThreat struct{ What, Name, Level, Why, Reference, Values, Issuer string }

var ownKinds = map[string]string{"file": sources.Malware, "driver": sources.Driver, "certificate": sources.Certificate, "tool": sources.RemoteTool}

// AddThreat adds one of our own. It says no to a file we know is fine.
func (s *Store) AddThreat(ctx context.Context, p Principal, v OwnThreat) (string, error) {
	kind := ownKinds[v.What]
	v.Name, v.Why, v.Reference = sources.Line(v.Name, 120), strings.TrimSpace(v.Why), strings.TrimSpace(v.Reference)
	if kind == "" || len(v.Name) < 2 {
		return "", errors.New("say what it is and give it a name")
	}
	if _, ok := map[string]bool{"critical": true, "high": true, "medium": true, "low": true}[v.Level]; !ok {
		return "", errors.New("choose a level")
	}
	if n := len([]rune(v.Why)); n < 3 || n > 140 {
		return "", errors.New("say why in one line of at most 140 characters")
	}
	if v.Reference != "" && (!strings.HasPrefix(v.Reference, "https://") || len(v.Reference) > 300) {
		return "", errors.New("the link must start with https://")
	}
	var m []sources.Match
	for _, line := range strings.FieldsFunc(v.Values, func(r rune) bool { return r == '\n' || r == '\r' || r == ',' }) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		e := sources.Match{Value: strings.ToLower(line)}
		switch v.What {
		case "file", "driver":
			e.Type = sources.SHA256
			if hash, ok := strings.CutPrefix(e.Value, "authenticode:"); ok && v.What == "driver" {
				e.Type, e.Value = sources.Authentihash, strings.TrimSpace(hash)
			}
			if !fingerprint.MatchString(e.Value) {
				return "", errors.New("a fingerprint is 64 hexadecimal digits: " + sources.Line(line, 40))
			}
		case "certificate":
			e.Type, e.Value, e.Issuer = sources.Serial, sources.CleanSerial(line), sources.Line(v.Issuer, 160)
			if !regexp.MustCompile(`^[0-9a-f]{1,64}$`).MatchString(e.Value) {
				return "", errors.New("a serial number is hexadecimal digits: " + sources.Line(line, 40))
			}
			if len(e.Value) < 16 && e.Issuer == "" {
				return "", errors.New("a serial this short needs its issuer: others may have the same one")
			}
		case "tool":
			e.Type, e.Value = sources.Name, sources.Line(line, 100)
			if regexp.MustCompile(`(?i)\.(exe|msi|sys)$`).MatchString(line) {
				e.Type, e.Value = sources.File, strings.ToLower(e.Value)
			} else if !strings.Contains(line, " ") && regexp.MustCompile(`(?i)^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$`).MatchString(line) {
				e.Type, e.Value = sources.Domain, strings.ToLower(e.Value)
			}
		}
		m = append(m, e)
	}
	if len(m) == 0 || len(m) > 500 {
		return "", errors.New("give at least one to match on, and at most 500")
	}
	good, err := s.KnownGood(ctx)
	if err != nil {
		return "", err
	}
	for _, e := range m {
		if e.Type != sources.SHA256 {
			continue
		}
		who, err := isGood(good, e.Value)
		if err != nil {
			return "", err
		}
		if who != "" {
			return "", errors.New(e.Value[:12] + "… is a file we know is fine" + goodWords(who, e.Value))
		}
	}
	id := ""
	err = s.change(ctx, p, false, "threat.added", v.Name, v.Why, func(tx pgx.Tx) error {
		if err := lockSource(ctx, tx); err != nil {
			return err
		}
		id = Own + ":" + sources.Slug(v.Name)
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM threats WHERE id=$1)`, id).Scan(&taken); err != nil {
			return err
		}
		if taken {
			id += "-" + digest([]byte(randomToken()))[:8]
		}
		if _, err := tx.Exec(ctx, `INSERT INTO threats(id,source,key,kind,level,name,about,reference,licence,created_by) VALUES($1,$2,$1,$3,$4,$5,$6,$7,'Ceratine',$8)`, id, Own, kind, v.Level, v.Name, sources.Line(v.Why, 140), v.Reference, p.Subject); err != nil {
			return err
		}
		for _, e := range m {
			if _, err := tx.Exec(ctx, `INSERT INTO entries(threat,type,value,issuer) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, id, e.Type, e.Value, e.Issuer); err != nil {
				return err
			}
		}
		return nil
	})
	return id, err
}
func goodWords(who, hash string) string {
	if g, ok := sources.OwnGoodFile(hash); ok {
		return ": " + g.Name + ", " + g.Why
	}
	return " (" + SourceName(who) + ")"
}

// SourceName is a source's name for a person to read.
func SourceName(id string) string {
	if id == Own {
		return "Ceratine"
	}
	if src, ok := sources.ByID(id); ok {
		return src.Name
	}
	return id
}

// WithdrawThreat takes a threat off the list, whatever its source says from now
// on. PutBack undoes that.
func (s *Store) WithdrawThreat(ctx context.Context, p Principal, id, why string) error {
	why = sources.Line(why, 300)
	if len(why) < 3 {
		return errors.New("say why")
	}
	return s.change(ctx, p, false, "threat.withdrawn", id, why, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE threats SET withdrawn_at=now(),withdrawn_by=$2,withdrawn_note=$3 WHERE id=$1 AND withdrawn_at IS NULL`, id, p.Subject, why)
		if err == nil && tag.RowsAffected() != 1 {
			err = ErrConflict
		}
		return err
	})
}
func (s *Store) PutBack(ctx context.Context, p Principal, id string) error {
	return s.change(ctx, p, false, "threat.back", id, "", func(tx pgx.Tx) error {
		// Its source may have dropped it meanwhile: then it stays withdrawn.
		tag, err := tx.Exec(ctx, `UPDATE threats t SET withdrawn_at=NULL,withdrawn_by=NULL,withdrawn_note='' WHERE id=$1 AND withdrawn_at IS NOT NULL AND withdrawn_by<>'source' AND EXISTS(SELECT 1 FROM entries e WHERE e.threat=t.id AND e.withdrawn_at IS NULL)`, id)
		if err == nil && tag.RowsAffected() != 1 {
			err = errors.New("its source no longer names it")
		}
		return err
	})
}

// Allow lets fingerprints through for every customer. EndAllow stops that.
func (s *Store) Allow(ctx context.Context, p Principal, hashes []string, name, why string) error {
	name, why = sources.Line(name, 120), sources.Line(why, 300)
	if len(why) < 3 {
		return errors.New("say why")
	}
	if len(hashes) == 0 || len(hashes) > 500 {
		return errors.New("give 1 to 500 fingerprints")
	}
	if name == "" {
		name = "Unnamed file"
	}
	for i, h := range hashes {
		if hashes[i] = strings.ToLower(strings.TrimSpace(h)); !fingerprint.MatchString(hashes[i]) {
			return errors.New("a fingerprint is 64 hexadecimal digits")
		}
	}
	return s.change(ctx, p, false, "file.allowed", name, fmt.Sprintf("%s: %s", count(len(hashes), "fingerprint", "fingerprints"), why), func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO allowed(sha256,name,note,allowed_by) SELECT DISTINCT h,$2,$3,$4 FROM unnest($1::text[]) h ON CONFLICT(sha256) DO UPDATE SET name=excluded.name,note=excluded.note,allowed_by=excluded.allowed_by,allowed_at=now(),ended_at=NULL,ended_by=NULL`, hashes, name, why, p.Subject)
		return err
	})
}
func (s *Store) EndAllow(ctx context.Context, p Principal, hash string) error {
	return s.change(ctx, p, false, "file.not-allowed", hash, "", func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE allowed SET ended_at=now(),ended_by=$2 WHERE sha256=$1 AND ended_at IS NULL`, hash, p.Subject)
		if err == nil && tag.RowsAffected() != 1 {
			err = ErrConflict
		}
		return err
	})
}

// AllowedFile is one on our allowed list.
type AllowedFile struct {
	SHA256, Name, Note, By string
	At                     time.Time
}

func (s *Store) Allowed(ctx context.Context) ([]AllowedFile, error) {
	rows, err := s.DB.Query(ctx, `SELECT a.sha256,a.name,a.note,COALESCE(u.name,a.allowed_by),a.allowed_at FROM allowed a LEFT JOIN admins u ON u.subject=a.allowed_by WHERE ended_at IS NULL ORDER BY allowed_at DESC LIMIT 500`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AllowedFile{}
	for rows.Next() {
		var a AllowedFile
		if err = rows.Scan(&a.SHA256, &a.Name, &a.Note, &a.By, &a.At); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RefreshRow is one reading of a source.
type RefreshRow struct {
	ID                                   int64
	Source, State, Reason, By, DecidedBy string
	StartedAt                            time.Time
	FinishedAt                           *time.Time
	Revision                             string
	Bytes                                int64
	Threats, Entries, Added, Removed     int
	LeftOut                              map[string]int
	Sample                               []Changed
	Kept                                 bool
}

const refreshColumns = `SELECT r.id,r.source,r.state,r.reason,COALESCE(a.name,r.started_by),COALESCE(d.name,r.decided_by,''),r.started_at,r.finished_at,r.revision,r.bytes,r.threats,r.entries,r.added,r.removed,r.left_out,r.sample,r.content IS NOT NULL FROM refreshes r LEFT JOIN admins a ON a.subject=r.started_by LEFT JOIN admins d ON d.subject=r.decided_by `

func (s *Store) refreshes(ctx context.Context, tail string, args ...any) ([]RefreshRow, error) {
	rows, err := s.DB.Query(ctx, refreshColumns+tail, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RefreshRow{}
	for rows.Next() {
		var r RefreshRow
		var left, sample []byte
		if err = rows.Scan(&r.ID, &r.Source, &r.State, &r.Reason, &r.By, &r.DecidedBy, &r.StartedAt, &r.FinishedAt, &r.Revision, &r.Bytes, &r.Threats, &r.Entries, &r.Added, &r.Removed, &left, &sample, &r.Kept); err != nil {
			return nil, err
		}
		if err = errors.Join(json.Unmarshal(left, &r.LeftOut), json.Unmarshal(sample, &r.Sample)); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SourceState is a source as its card shows it.
type SourceState struct {
	sources.Source
	Enabled          bool
	EveryDays        int
	FreshAt          *time.Time
	NextAt           time.Time
	AcceptedBy       string
	Entries, Threats int
	Live, Waiting    *RefreshRow
	Last             *RefreshRow
	CanUndo          bool
}

// Fresh: read within its own interval, with a day to spare.
func (v SourceState) Fresh() bool {
	return v.Enabled && v.FreshAt != nil && time.Since(*v.FreshAt) < time.Duration(v.EveryDays+1)*24*time.Hour
}
func (v SourceState) Running() bool { return v.Last != nil && v.Last.State == "running" }
func (v SourceState) Due() bool     { return v.Enabled && !v.NextAt.After(time.Now()) }

// State in one word, for the badge.
func (v SourceState) State() string {
	switch {
	case !v.Enabled:
		return "off"
	case v.Running() || v.Due():
		return "refreshing"
	case v.Waiting != nil:
		return "waiting"
	case v.Last != nil && v.Last.State == "failed":
		return "failed"
	case v.Fresh():
		return "fresh"
	case v.FreshAt == nil:
		return "new"
	}
	return "old"
}

// SourceStates returns every source, in the order of the audit.
func (s *Store) SourceStates(ctx context.Context) ([]SourceState, error) {
	type row struct {
		SourceState
	}
	byID := map[string]*SourceState{}
	rows, err := s.DB.Query(ctx, `SELECT s.id,s.enabled,s.every_days,s.fresh_at,CASE WHEN s.next_at='infinity' THEN now()+interval '100 years' ELSE s.next_at END,COALESCE(a.name,s.accepted_by,''),
 COALESCE((SELECT count(*) FROM entries e JOIN threats t ON t.id=e.threat WHERE t.source=s.id AND t.withdrawn_at IS NULL AND e.withdrawn_at IS NULL),0)+COALESCE((SELECT length(hashes)/32 FROM known_good WHERE source=s.id),0),
 COALESCE((SELECT count(*) FROM threats t WHERE t.source=s.id AND t.withdrawn_at IS NULL),0),
 EXISTS(SELECT 1 FROM refreshes r WHERE r.source=s.id AND r.state='replaced' AND r.content IS NOT NULL AND r.id<s.live_refresh)
 FROM sources s LEFT JOIN admins a ON a.subject=s.accepted_by`)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		v := &SourceState{}
		var id string
		if err = rows.Scan(&id, &v.Enabled, &v.EveryDays, &v.FreshAt, &v.NextAt, &v.AcceptedBy, &v.Entries, &v.Threats, &v.CanUndo); err != nil {
			rows.Close()
			return nil, err
		}
		byID[id] = v
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	list, err := s.refreshes(ctx, `WHERE r.id IN (SELECT live_refresh FROM sources UNION SELECT max(id) FROM refreshes GROUP BY source UNION SELECT id FROM refreshes WHERE state='waiting')`)
	if err != nil {
		return nil, err
	}
	for i := range list {
		r := &list[i]
		v := byID[r.Source]
		if v == nil {
			continue
		}
		if r.State == "live" {
			v.Live = r
		}
		if r.State == "waiting" {
			v.Waiting = r
		}
		if v.Last == nil || r.ID > v.Last.ID {
			v.Last = r
		}
	}
	out := []SourceState{}
	for _, src := range sources.All {
		if v := byID[src.ID]; v != nil {
			v.Source = src
			out = append(out, *v)
		}
	}
	return out, nil
}

// KindCount is one bar of the home page's chart.
type KindCount struct {
	Kind             string
	Threats, Entries int
}

// ByKind counts what is live by kind.
func (s *Store) ByKind(ctx context.Context) ([]KindCount, error) {
	rows, err := s.DB.Query(ctx, `SELECT t.kind,count(DISTINCT t.id),count(*) FROM threats t JOIN sources s ON s.id=t.source JOIN entries e ON e.threat=t.id WHERE `+served+` GROUP BY t.kind`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	got := map[string]KindCount{}
	for rows.Next() {
		var k KindCount
		if err = rows.Scan(&k.Kind, &k.Threats, &k.Entries); err != nil {
			return nil, err
		}
		got[k.Kind] = k
	}
	out := []KindCount{}
	for _, k := range []string{sources.Malware, sources.Driver, sources.Certificate, sources.RemoteTool} {
		v := got[k]
		v.Kind = k
		out = append(out, v)
	}
	return out, rows.Err()
}

// Line is one in the activity log.
type Line struct {
	At                                    time.Time
	Actor, Action, Target, Detail, Object string
}

// Activity returns a page of the log, newest first, with names for people,
// customers and threats where they are known.
func (s *Store) Activity(ctx context.Context, page int) ([]Line, bool, error) {
	rows, err := s.DB.Query(ctx, `SELECT l.created_at,COALESCE(a.name,l.actor),l.action,l.target,l.detail,COALESCE(b.name,c.name,t.name,'') FROM audit l
 LEFT JOIN admins a ON a.subject=l.actor LEFT JOIN admins b ON b.subject=l.target LEFT JOIN customers c ON c.id=l.target LEFT JOIN threats t ON t.id=l.target
 ORDER BY l.id DESC LIMIT $1 OFFSET $2`, PageSize+1, (max(page, 1)-1)*PageSize)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	out := []Line{}
	for rows.Next() {
		var l Line
		if err = rows.Scan(&l.At, &l.Actor, &l.Action, &l.Target, &l.Detail, &l.Object); err != nil {
			return nil, false, err
		}
		switch {
		case l.Detail == l.Object:
			l.Detail = ""
		case l.Action == "staff.updated":
			// Written by the first version of this service.
			l.Detail = accessWords(strings.TrimPrefix(strings.Fields(l.Detail + " x")[0], "role="), !strings.Contains(l.Detail, "enabled=false"))
		}
		if l.Action == "access.synced" || strings.HasPrefix(l.Action, "session.") {
			l.Target, l.Detail = "", ""
		}
		out = append(out, l)
	}
	if err = rows.Err(); err != nil {
		return nil, false, err
	}
	if len(out) > PageSize {
		return out[:PageSize], true, nil
	}
	return out, false, nil
}
