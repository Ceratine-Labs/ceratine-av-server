package central

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/engine"
	"github.com/Ceratine-Labs/ceratine-av-server/worker"
)

// The rule format's catalogue. The site no longer uses it; the engine will.

func fixtureData(t *testing.T) ([]byte, []Fixture) {
	t.Helper()
	b, e := os.ReadFile("../engine/testdata/semantics-v1/rules/exact.json")
	if e != nil {
		t.Fatal(e)
	}
	return b, []Fixture{{"benign marker", base64.StdEncoding.EncodeToString([]byte("CERATINE")), []string{"Exact"}}, {"clean sample", base64.StdEncoding.EncodeToString([]byte("ordinary text")), []string{}}}
}

// realValidator runs the rules in the isolated worker. Where the system does not
// let the worker start (a stock Ubuntu desktop refuses its namespaces), they run
// in the test's own process: the catalogue is what is tested here, and
// worker/ tests the isolation.
type testValidator struct {
	NativeValidator
	inside bool
}

func (v testValidator) Validate(ctx context.Context, rules []byte, fixtures []Fixture) ([]CaseResult, error) {
	if !v.inside {
		return v.NativeValidator.Validate(ctx, rules, fixtures)
	}
	if err := v.verifyBuild(); err != nil {
		return nil, err
	}
	program, err := engine.Compile(ctx, rules)
	if err != nil {
		return nil, err
	}
	out := []CaseResult{}
	for _, f := range fixtures {
		data, err := base64.StdEncoding.DecodeString(f.Data)
		if err != nil {
			return nil, err
		}
		r := program.Evaluate(ctx, data, engine.Limits{})
		out = append(out, CaseResult{f.Name, slices.Equal(r.Matches, f.Matches) || len(r.Matches)+len(f.Matches) == 0, r.Outcome, r.Matches})
	}
	return out, nil
}
func realValidator(t *testing.T) testValidator {
	t.Helper()
	path := os.Getenv("CERATINE_TEST_WORKER")
	if path == "" {
		t.Skip("CERATINE_TEST_WORKER required")
	}
	b, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	v := testValidator{NativeValidator{path, digest(b)}, false}
	rules, fixtures := fixtureData(t)
	if _, e = v.Validate(context.Background(), rules, fixtures); errors.Is(e, worker.ErrUnavailable) {
		t.Log("the worker cannot isolate itself on this system; the rules run in the test's own process")
		v.inside = true
	}
	return v
}

func approve(t *testing.T, s *Store, hash string) {
	t.Helper()
	a, e := s.Artifact(context.Background(), hash)
	if e != nil {
		t.Fatal(e)
	}
	for _, i := range a.Items {
		if e = s.Review(context.Background(), "reviewer", i.Fingerprint, "approved", "Original benign test fixture; permission and notice reviewed."); e != nil {
			t.Fatal(e)
		}
	}
}

func TestCatalogueReviewAndRelease(t *testing.T) {
	s := testStore(t)
	v := realValidator(t)
	ctx := context.Background()
	p := grant(t, s, "administrator", "admin")
	rules, fixtures := fixtureData(t)
	hash, err := s.Stage(ctx, v, p.Subject, "Original marker v1", rules, fixtures)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Artifact(ctx, hash)
	if err != nil || a.Validation == nil || !a.Validation.Passed || len(a.Items) != 2 {
		t.Fatalf("stage: %+v %v", a.Validation, err)
	}
	if _, err = s.Promote(ctx, p, hash, v.BuildID(), "Before review"); err == nil {
		t.Fatal("unreviewed release approved")
	}
	approve(t, s, hash)
	stale := p
	stale.AuthTime = time.Now().Add(-10 * time.Minute)
	if _, err = s.Promote(ctx, stale, hash, v.BuildID(), "Stale identity"); err == nil {
		t.Fatal("stale authentication accepted")
	}
	weak := p
	weak.ACR = "1"
	if _, err = s.Promote(ctx, weak, hash, v.BuildID(), "No second factor"); err == nil {
		t.Fatal("weak authentication accepted")
	}
	reviewer := p
	reviewer.Role = "reviewer"
	if _, err = s.Promote(ctx, reviewer, hash, v.BuildID(), "Reviewer publish"); err == nil {
		t.Fatal("reviewer published")
	}
	if _, err = s.Promote(ctx, p, hash, "another-build", "Wrong worker build"); err == nil {
		t.Fatal("other engine's evidence accepted")
	}
	seq, err := s.Promote(ctx, p, hash, v.BuildID(), "Reviewed initial marker release")
	if err != nil {
		t.Fatal(err)
	}
	sameHash, err := s.Stage(ctx, v, p.Subject, "Duplicate", rules, fixtures)
	if err != nil || sameHash != hash {
		t.Fatal("dedup", err)
	}
	var count int
	s.DB.QueryRow(ctx, "SELECT count(*) FROM catalogue_items").Scan(&count)
	if count != 2 {
		t.Fatal("duplicate catalogue rows", count)
	}
	changed := bytes.Replace(rules, []byte(`"revision": "design-v1"`), []byte(`"revision": "design-v2"`), 1)
	updated, err := s.Stage(ctx, v, p.Subject, "Source revision v2", changed, fixtures)
	if err != nil {
		t.Fatal(err)
	}
	a, err = s.Artifact(ctx, updated)
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range a.Items {
		if i.State != "review" || i.Change != "changed" {
			t.Fatalf("changed source inherited approval: %+v", i)
		}
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Without new review"); err == nil {
		t.Fatal("new provenance bypassed review")
	}
	approve(t, s, updated)
	seq2, err := s.Promote(ctx, p, updated, v.BuildID(), "Reviewed source update")
	if err != nil || seq2 <= seq {
		t.Fatal("update promote", err)
	}
	failed := append([]Fixture{}, fixtures...)
	failed[0].Matches = []string{"WrongRule"}
	if err = s.ReplaceTests(ctx, p.Subject, updated, failed); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Before retesting"); err == nil {
		t.Fatal("changed suite retained validation")
	}
	if err = s.Validate(ctx, v, p.Subject, updated); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Failed tests"); err == nil {
		t.Fatal("failed tests permitted release")
	}
	if err = s.ReplaceTests(ctx, p.Subject, updated, fixtures); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Restored old test suite"); err == nil {
		t.Fatal("restoring old tests reused an old pass")
	}
	if err = s.Validate(ctx, v, p.Subject, updated); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(ctx, "UPDATE validations SET created_at=now()-interval '25 hours' WHERE artifact_hash=$1", updated); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Stale evidence"); err == nil {
		t.Fatal("stale tests accepted")
	}
	if err = s.Validate(ctx, v, p.Subject, updated); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(ctx, "UPDATE catalogue_items SET reviewed_at=now()-interval '8 days' WHERE fingerprint IN (SELECT fingerprint FROM artifact_items WHERE artifact_hash=$1)", updated); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Promote(ctx, p, updated, v.BuildID(), "Stale review"); err == nil {
		t.Fatal("stale review accepted")
	}
	if err = s.Revoke(ctx, p, seq2, "Withdraw test approval"); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DB.Exec(ctx, "UPDATE releases SET created_at=now()-interval '8 days',expires_at=now()-interval '1 day' WHERE sequence=$1", seq); err != nil {
		t.Fatal(err)
	}
	releases, err := s.Releases(ctx)
	if err != nil || len(releases) != 2 || releases[0].State != "revoked" || releases[1].State != "expired" {
		t.Fatalf("history %+v %v", releases, err)
	}
	audits, err := s.Audits(ctx)
	if err != nil || len(audits) < 10 {
		t.Fatal("audit missing", err)
	}
}

type interruptedValidator struct {
	build  string
	cancel context.CancelFunc
}

func (v interruptedValidator) BuildID() string { return v.build }
func (v interruptedValidator) Validate(ctx context.Context, _ []byte, _ []Fixture) ([]CaseResult, error) {
	v.cancel()
	return nil, ctx.Err()
}
func TestInterruptedValidationAndWithdrawnReview(t *testing.T) {
	s := testStore(t)
	v := realValidator(t)
	ctx := context.Background()
	p := grant(t, s, "administrator", "admin")
	rules, fixtures := fixtureData(t)
	hash, e := s.Stage(ctx, v, p.Subject, "Cancellation fixture", rules, fixtures)
	if e != nil {
		t.Fatal(e)
	}
	approve(t, s, hash)
	c, cancel := context.WithCancel(ctx)
	_ = s.Validate(c, interruptedValidator{v.BuildID(), cancel}, p.Subject, hash)
	if _, e = s.Promote(ctx, p, hash, v.BuildID(), "After cancellation"); e == nil {
		t.Fatal("interrupted retest reused old pass")
	}
	if e = s.Validate(ctx, v, p.Subject, hash); e != nil {
		t.Fatal(e)
	}
	seq, e := s.Promote(ctx, p, hash, v.BuildID(), "Fresh successful retest")
	if e != nil {
		t.Fatal(e)
	}
	a, e := s.Artifact(ctx, hash)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Review(ctx, "reviewer", a.Items[0].Fingerprint, "rejected", "Permission withdrawn"); e != nil {
		t.Fatal(e)
	}
	r, e := s.Releases(ctx)
	if e != nil || len(r) != 1 || r[0].Sequence != seq || r[0].State != "revoked" {
		t.Fatal("withdrawal left approval live", e)
	}
	changed := v
	changed.Build = strings.Repeat("0", 64)
	if _, e = changed.Validate(ctx, rules, fixtures); e == nil {
		t.Fatal("changed worker accepted")
	}
}
