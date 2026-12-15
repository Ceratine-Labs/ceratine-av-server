package central

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/engine"
	"github.com/Ceratine-Labs/ceratine-av-server/worker"
	"github.com/jackc/pgx/v5"
)

type Fixture struct {
	Name    string   `json:"name"`
	Data    string   `json:"base64"`
	Matches []string `json:"matches"`
}
type CaseResult struct {
	Name    string   `json:"name"`
	Passed  bool     `json:"passed"`
	Outcome string   `json:"outcome"`
	Matches []string `json:"matches"`
}
type Validation struct {
	ID           int64
	Passed       bool
	Cases        []CaseResult
	Actor, Build string
	CreatedAt    time.Time
}
type Validator interface {
	Validate(context.Context, []byte, []Fixture) ([]CaseResult, error)
	BuildID() string
}
type NativeValidator struct{ Executable, Build string }

func (v NativeValidator) BuildID() string { return v.Build }
func (v NativeValidator) Validate(ctx context.Context, rules []byte, fixtures []Fixture) ([]CaseResult, error) {
	if err := v.verifyBuild(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	session, err := worker.Open(ctx, v.Executable, rules)
	if err != nil {
		return nil, err
	}
	defer session.Close()
	results := []CaseResult{}
	exercised := map[string]bool{}
	for _, f := range fixtures {
		data, err := base64.StdEncoding.Strict().DecodeString(f.Data)
		if err != nil {
			return nil, err
		}
		result, err := session.Scan(data)
		if err != nil {
			return nil, err
		}
		expected := append([]string{}, f.Matches...)
		got := append([]string{}, result.Matches...)
		sort.Strings(expected)
		sort.Strings(got)
		passed := (result.Outcome == "complete_no_match" || result.Outcome == "complete_matches") && strings.Join(expected, "\x00") == strings.Join(got, "\x00")
		results = append(results, CaseResult{f.Name, passed, result.Outcome, got})
		if passed {
			for _, id := range got {
				exercised[id] = true
			}
		}
	}
	// Rule documents have already passed strict compilation in the worker.
	var inventory struct {
		Rules []struct {
			ID   string `json:"id"`
			Kind string `json:"kind"`
		} `json:"rules"`
	}
	if err := json.Unmarshal(rules, &inventory); err != nil {
		return nil, err
	}
	for _, rule := range inventory.Rules {
		if rule.Kind == "detection" && !exercised[rule.ID] {
			results = append(results, CaseResult{Name: rule.ID, Passed: false, Outcome: "no_passing_positive_case"})
		}
	}
	return results, nil
}
func (v NativeValidator) verifyBuild() error {
	f, err := os.Open(v.Executable)
	if err != nil {
		return errors.New("worker executable unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 128<<20 {
		return errors.New("invalid worker executable")
	}
	h := sha256.New()
	if _, err = io.Copy(h, io.LimitReader(f, (128<<20)+1)); err != nil {
		return err
	}
	if fmt.Sprintf("%x", h.Sum(nil)) != v.Build {
		return errors.New("worker changed; restart with the reviewed executable")
	}
	return nil
}
func validateFixtures(fixtures []Fixture) error {
	if len(fixtures) < 2 || len(fixtures) > 64 {
		return errors.New("provide 2–64 benign test cases, including a match and a non-match")
	}
	total := 0
	positive, negative := false, false
	names := map[string]bool{}
	for _, f := range fixtures {
		if len(f.Name) < 1 || len(f.Name) > 100 || names[f.Name] || len(f.Matches) > 200 {
			return errors.New("invalid or duplicate test case")
		}
		names[f.Name] = true
		data, err := base64.StdEncoding.Strict().DecodeString(f.Data)
		if err != nil || len(data) > 1<<20 {
			return errors.New("invalid or oversized test bytes")
		}
		total += len(data)
		if len(f.Matches) == 0 {
			negative = true
		} else {
			positive = true
		}
		seen := map[string]bool{}
		for _, id := range f.Matches {
			if len(id) < 1 || len(id) > 64 || seen[id] {
				return errors.New("invalid expected matches")
			}
			seen[id] = true
		}
	}
	if total > 2<<20 || !positive || !negative {
		return errors.New("tests need a match and a non-match within 2 MiB total")
	}
	return nil
}

type Item struct {
	Fingerprint, Kind, ID, State, Reviewer, Note string
	Document, Previous                           json.RawMessage
	ReviewedAt                                   *time.Time
	Change                                       string
}
type Artifact struct {
	Hash, Label, Actor, FixturesHash string
	CreatedAt                        time.Time
	Rules                            []byte
	Fixtures                         []Fixture
	Items                            []Item
	Removed                          []string
	Validation                       *Validation
}
type Release struct {
	Signed                   bool `json:"signed"`
	Sequence                 int64
	Hash, Label, Actor, Note string
	CreatedAt, ExpiresAt     time.Time
	RevokedAt                *time.Time
	State                    string
}
type Audit struct {
	Actor, Action, Target, Detail string
	At                            time.Time
}

// Index only after the worker has strictly validated these exact bytes. A rule's
// review identity includes the full source records, so a changed licence or
// notice cannot inherit approval through an unchanged rule body.
func indexItems(rules []byte) ([]Item, error) {
	var doc struct {
		Provenance []json.RawMessage `json:"provenance"`
		Rules      []json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(rules, &doc); err != nil {
		return nil, err
	}
	items := []Item{}
	sources := map[string]string{}
	for _, raw := range doc.Provenance {
		var v map[string]any
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, err
		}
		id, ok := v["id"].(string)
		if !ok {
			return nil, errors.New("invalid source index")
		}
		b := canonical(v)
		fp := digest(append([]byte("source\x00"), b...))
		sources[id] = fp
		items = append(items, Item{Fingerprint: fp, Kind: "source", ID: id, Document: b, State: "review"})
	}
	for _, raw := range doc.Rules {
		var v map[string]any
		if err := json.Unmarshal(raw, &v); err != nil {
			return nil, err
		}
		id, ok := v["id"].(string)
		if !ok {
			return nil, errors.New("invalid rule index")
		}
		refs, ok := v["sources"].([]any)
		if !ok {
			return nil, errors.New("invalid source references")
		}
		fps := []string{}
		for _, ref := range refs {
			key, ok := ref.(string)
			if !ok || sources[key] == "" {
				return nil, errors.New("missing source")
			}
			fps = append(fps, sources[key])
		}
		sort.Strings(fps)
		b := canonical(v)
		fp := digest(append([]byte("rule\x00"+strings.Join(fps, "\x00")+"\x00"), b...))
		items = append(items, Item{Fingerprint: fp, Kind: "rule", ID: id, Document: b, State: "review"})
	}
	return items, nil
}
func (s *Store) Stage(ctx context.Context, validator Validator, actor, label string, rules []byte, fixtures []Fixture) (string, error) {
	if len(label) < 1 || len(label) > 120 || len(rules) < 1 || len(rules) > engine.MaxRulesBytes {
		return "", errors.New("provide a label and a rule document up to 1 MiB")
	}
	if err := validateFixtures(fixtures); err != nil {
		return "", err
	}
	results, err := validator.Validate(ctx, rules, fixtures)
	if err != nil {
		return "", fmt.Errorf("isolated validation unavailable or rules invalid: %w", err)
	}
	items, err := indexItems(rules)
	if err != nil {
		return "", err
	}
	hash := digest(rules)
	tests := canonical(fixtures)
	testsHash := digest(tests)
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return "", err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `INSERT INTO artifacts(hash,label,rules,fixtures,fixtures_hash,created_by) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, hash, label, rules, tests, testsHash, actor); err != nil {
		return "", err
	}
	var oldTests string
	if err = tx.QueryRow(ctx, `SELECT fixtures_hash FROM artifacts WHERE hash=$1 FOR UPDATE`, hash).Scan(&oldTests); err != nil {
		return "", err
	}
	if oldTests != testsHash {
		return "", errors.New("this artifact already exists with another test suite; replace its tests explicitly")
	}
	for _, i := range items {
		if _, err = tx.Exec(ctx, `INSERT INTO catalogue_items(fingerprint,kind,item_id,document) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, i.Fingerprint, i.Kind, i.ID, []byte(i.Document)); err != nil {
			return "", err
		}
		if _, err = tx.Exec(ctx, `INSERT INTO artifact_items VALUES($1,$2) ON CONFLICT DO NOTHING`, hash, i.Fingerprint); err != nil {
			return "", err
		}
	}
	if err = saveValidation(ctx, tx, hash, testsHash, actor, validator.BuildID(), results); err != nil {
		return "", err
	}
	if err = audit(ctx, tx, actor, "artifact.staged", hash, label); err != nil {
		return "", err
	}
	return hash, tx.Commit(ctx)
}
func saveValidation(ctx context.Context, tx pgx.Tx, hash, testsHash, actor, build string, results []CaseResult) error {
	passed := len(results) > 0
	for _, r := range results {
		passed = passed && r.Passed
	}
	_, err := tx.Exec(ctx, `INSERT INTO validations(artifact_hash,fixtures_hash,passed,report,actor,engine_build) VALUES($1,$2,$3,$4,$5,$6)`, hash, testsHash, passed, canonical(results), actor, build)
	return err
}
func (s *Store) Validate(ctx context.Context, v Validator, actor, hash string) error {
	a, err := s.Artifact(ctx, hash)
	if err != nil {
		return err
	}
	// An interrupted retest must supersede an older passing run. Persist the
	// incomplete attempt before starting work, including before cancellation.
	start, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	if err = saveValidation(ctx, start, hash, a.FixturesHash, actor, v.BuildID(), []CaseResult{{Name: "Validation started", Passed: false, Outcome: "incomplete"}}); err != nil {
		start.Rollback(ctx)
		return err
	}
	if err = audit(ctx, start, actor, "artifact.test_started", hash, a.FixturesHash); err != nil {
		start.Rollback(ctx)
		return err
	}
	if err = start.Commit(ctx); err != nil {
		return err
	}
	results, err := v.Validate(ctx, a.Rules, a.Fixtures)
	if err != nil {
		// A failed or unavailable retest must supersede an older passing run.
		// Persist only a bounded generic diagnostic, never sample content.
		results = []CaseResult{{Name: "Worker validation", Passed: false, Outcome: "unavailable"}}
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = saveValidation(ctx, tx, hash, a.FixturesHash, actor, v.BuildID(), results); err != nil {
		return err
	}
	if err = audit(ctx, tx, actor, "artifact.tested", hash, a.FixturesHash); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) ReplaceTests(ctx context.Context, actor, hash string, fixtures []Fixture) error {
	if err := validateFixtures(fixtures); err != nil {
		return err
	}
	b := canonical(fixtures)
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	result, err := tx.Exec(ctx, `UPDATE artifacts SET fixtures=$2,fixtures_hash=$3,fixtures_updated_at=now() WHERE hash=$1`, hash, b, digest(b))
	if err != nil {
		return err
	}
	if result.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	if err = audit(ctx, tx, actor, "artifact.tests_replaced", hash, digest(b)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) Review(ctx context.Context, actor, fingerprint, state, note string) error {
	if (state != "approved" && state != "rejected" && state != "review") || len(strings.TrimSpace(note)) < 3 || len(note) > 2000 {
		return errors.New("a review decision and note are required")
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE catalogue_items SET state=$2,reviewed_by=$3,reviewed_at=now(),review_note=$4 WHERE fingerprint=$1`, fingerprint, state, actor, note)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return pgx.ErrNoRows
	}
	if state != "approved" {
		// Withdrawing a permission/rule decision also withdraws every live
		// approval containing it. Historical release rows remain intact.
		_, err = tx.Exec(ctx, `UPDATE releases SET revoked_at=now(),revoked_by=$2,revoke_note=$3 WHERE revoked_at IS NULL AND artifact_hash IN (SELECT artifact_hash FROM artifact_items WHERE fingerprint=$1)`, fingerprint, actor, "Review withdrawn: "+note)
		if err != nil {
			return err
		}
	}
	if err = audit(ctx, tx, actor, "item."+state, fingerprint, note); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) Promote(ctx context.Context, p Principal, hash, build, note string) (int64, error) {
	return s.promote(ctx, p, hash, build, note, nil)
}
func (s *Store) promote(ctx context.Context, p Principal, hash, build, note string, publisher *Publisher) (int64, error) {
	if !p.Fresh() {
		return 0, errors.New("fresh administrator authentication with a second factor is required")
	}
	if len(strings.TrimSpace(note)) < 3 || len(note) > 2000 {
		return 0, errors.New("release review note required")
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback(ctx)
	if err = currentAdmin(ctx, tx, p); err != nil {
		return 0, err
	}
	// All approval rows are locked through commit. Concurrent rejection cannot
	// race the release. Sequence allocation is serialized to preserve ordering.
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(648251292)"); err != nil {
		return 0, err
	}
	var fixturesHash string
	var fixturesUpdated time.Time
	if err = tx.QueryRow(ctx, `SELECT fixtures_hash,fixtures_updated_at FROM artifacts WHERE hash=$1 FOR UPDATE`, hash).Scan(&fixturesHash, &fixturesUpdated); err != nil {
		return 0, err
	}
	rows, err := tx.Query(ctx, `SELECT i.state,i.reviewed_at FROM catalogue_items i JOIN artifact_items a USING(fingerprint) WHERE a.artifact_hash=$1 ORDER BY i.fingerprint FOR UPDATE OF i`, hash)
	if err != nil {
		return 0, err
	}
	count := 0
	valid := true
	for rows.Next() {
		var state string
		var reviewed *time.Time
		if err = rows.Scan(&state, &reviewed); err != nil {
			rows.Close()
			return 0, err
		}
		count++
		valid = valid && state == "approved" && reviewed != nil && time.Since(*reviewed) < 7*24*time.Hour
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return 0, err
	}
	if !valid || count == 0 {
		return 0, errors.New("every source and rule needs approval within the last seven days")
	}
	var validation int64
	var passed bool
	var tested time.Time
	err = tx.QueryRow(ctx, `SELECT id,passed,created_at FROM validations WHERE artifact_hash=$1 AND fixtures_hash=$2 AND engine_build=$3 AND created_at>=$4 ORDER BY id DESC LIMIT 1`, hash, fixturesHash, build, fixturesUpdated).Scan(&validation, &passed, &tested)
	if err != nil || !passed || time.Since(tested) > 24*time.Hour {
		return 0, errors.New("passing tests on the current engine build within 24 hours are required")
	}
	var seq int64
	err = tx.QueryRow(ctx, `INSERT INTO releases(artifact_hash,validation_id,approved_by,note,expires_at) VALUES($1,$2,$3,$4,now()+interval '7 days') RETURNING sequence`, hash, validation, p.Subject, note).Scan(&seq)
	if err != nil {
		return 0, err
	}
	if publisher != nil {
		if err = publisher.sign(ctx, tx, seq); err != nil {
			return 0, err
		}
		if err = audit(ctx, tx, p.Subject, "release.published", fmt.Sprint(seq), note); err != nil {
			return 0, err
		}
	}
	if err = audit(ctx, tx, p.Subject, "release.approved", fmt.Sprint(seq), note); err != nil {
		return 0, err
	}
	return seq, tx.Commit(ctx)
}
func (s *Store) Revoke(ctx context.Context, p Principal, seq int64, note string) error {
	if !p.Fresh() {
		return ErrDenied
	}
	if len(strings.TrimSpace(note)) < 3 || len(note) > 2000 {
		return errors.New("revocation note required")
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err = currentAdmin(ctx, tx, p); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE releases SET revoked_at=now(),revoked_by=$2,revoke_note=$3 WHERE sequence=$1 AND revoked_at IS NULL`, seq, p.Subject, note)
	if err != nil {
		return err
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	if err = audit(ctx, tx, p.Subject, "release.revoked", fmt.Sprint(seq), note); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func currentAdmin(ctx context.Context, tx pgx.Tx, p Principal) error {
	var role string
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT role,enabled FROM admins WHERE subject=$1 FOR SHARE`, p.Subject).Scan(&role, &enabled); err != nil {
		return ErrDenied
	}
	if !enabled || role != "admin" {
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
func (s *Store) Artifact(ctx context.Context, hash string) (Artifact, error) {
	var a Artifact
	var fixtures []byte
	err := s.DB.QueryRow(ctx, `SELECT hash,label,created_by,created_at,rules,fixtures,fixtures_hash FROM artifacts WHERE hash=$1`, hash).Scan(&a.Hash, &a.Label, &a.Actor, &a.CreatedAt, &a.Rules, &fixtures, &a.FixturesHash)
	if err != nil {
		return a, err
	}
	if err = json.Unmarshal(fixtures, &a.Fixtures); err != nil {
		return a, err
	}
	rows, err := s.DB.Query(ctx, `SELECT i.fingerprint,i.kind,i.item_id,i.document,i.state,coalesce(i.reviewed_by,''),i.reviewed_at,i.review_note FROM catalogue_items i JOIN artifact_items a USING(fingerprint) WHERE a.artifact_hash=$1 ORDER BY i.kind DESC,i.item_id`, hash)
	if err != nil {
		return a, err
	}
	for rows.Next() {
		var i Item
		if err = rows.Scan(&i.Fingerprint, &i.Kind, &i.ID, &i.Document, &i.State, &i.Reviewer, &i.ReviewedAt, &i.Note); err != nil {
			rows.Close()
			return a, err
		}
		a.Items = append(a.Items, i)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return a, err
	}
	var v Validation
	var report []byte
	err = s.DB.QueryRow(ctx, `SELECT id,passed,report,actor,engine_build,created_at FROM validations WHERE artifact_hash=$1 AND fixtures_hash=$2 AND created_at>=(SELECT fixtures_updated_at FROM artifacts WHERE hash=$1) ORDER BY id DESC LIMIT 1`, hash, a.FixturesHash).Scan(&v.ID, &v.Passed, &report, &v.Actor, &v.Build, &v.CreatedAt)
	if err == nil {
		if err = json.Unmarshal(report, &v.Cases); err != nil {
			return a, err
		}
		a.Validation = &v
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return a, err
	}
	prior := map[string]string{}
	previousDocuments := map[string]json.RawMessage{}
	rows, err = s.DB.Query(ctx, `SELECT i.kind,i.item_id,i.fingerprint,i.document FROM catalogue_items i JOIN artifact_items a USING(fingerprint) WHERE a.artifact_hash=(SELECT artifact_hash FROM releases ORDER BY sequence DESC LIMIT 1)`)
	if err != nil {
		return a, err
	}
	for rows.Next() {
		var kind, id, fp string
		var document json.RawMessage
		if err = rows.Scan(&kind, &id, &fp, &document); err != nil {
			rows.Close()
			return a, err
		}
		prior[kind+"/"+id] = fp
		previousDocuments[kind+"/"+id] = document
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return a, err
	}
	for idx := range a.Items {
		i := &a.Items[idx]
		key := i.Kind + "/" + i.ID
		i.Change = "added"
		if prior[key] == i.Fingerprint {
			i.Change = "unchanged"
		} else if prior[key] != "" {
			i.Change = "changed"
			i.Previous = previousDocuments[key]
		}
		delete(prior, key)
	}
	for key := range prior {
		a.Removed = append(a.Removed, key)
	}
	sort.Strings(a.Removed)
	return a, nil
}
func (s *Store) Artifacts(ctx context.Context) ([]Artifact, error) {
	rows, err := s.DB.Query(ctx, `SELECT hash,label,created_by,created_at FROM artifacts ORDER BY created_at DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Artifact{}
	for rows.Next() {
		var a Artifact
		if err = rows.Scan(&a.Hash, &a.Label, &a.Actor, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
func (s *Store) Releases(ctx context.Context) ([]Release, error) {
	rows, err := s.DB.Query(ctx, `SELECT r.sequence,r.artifact_hash,a.label,r.approved_by,r.note,r.created_at,r.expires_at,r.revoked_at,EXISTS(SELECT 1 FROM native_publications n WHERE n.sequence=r.sequence) FROM releases r JOIN artifacts a ON a.hash=r.artifact_hash ORDER BY sequence DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Release{}
	for rows.Next() {
		var r Release
		if err = rows.Scan(&r.Sequence, &r.Hash, &r.Label, &r.Actor, &r.Note, &r.CreatedAt, &r.ExpiresAt, &r.RevokedAt, &r.Signed); err != nil {
			return nil, err
		}
		r.State = "approved"
		if !r.ExpiresAt.After(time.Now()) {
			r.State = "expired"
		}
		if r.RevokedAt != nil {
			r.State = "revoked"
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
func (s *Store) Audits(ctx context.Context) ([]Audit, error) {
	rows, err := s.DB.Query(ctx, `SELECT actor,action,target,detail,created_at FROM audit ORDER BY id DESC LIMIT 100`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Audit{}
	for rows.Next() {
		var a Audit
		if err = rows.Scan(&a.Actor, &a.Action, &a.Target, &a.Detail, &a.At); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
func pretty(raw []byte) string {
	var b bytes.Buffer
	if json.Indent(&b, raw, "", "  ") != nil {
		return string(raw)
	}
	return b.String()
}
