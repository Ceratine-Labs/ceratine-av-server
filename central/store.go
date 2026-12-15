// Package central is the threat database at av.ceratine.com: its PostgreSQL
// store, the refreshes that fill it, the signed threat list it publishes and the
// Admin site. Customers' machines and profiles have no table or endpoint here:
// they live in each customer's own VPN Center.
package central

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/mail"
	"strings"
	"time"

	"github.com/Ceratine-Labs/ceratine-av-server/sources"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

var ErrDenied = errors.New("admin access denied")
var ErrConflict = errors.New("the record changed; reload and review it again")

type Store struct {
	DB *pgxpool.Pool
	// MoreGood is the place for NIST's NSRL: one more list of files known to be
	// fine, however large, behind the same one method.
	MoreGood sources.KnownGood
	good     goodLists
}

func OpenStore(ctx context.Context, dsn string) (*Store, error) {
	c, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL configuration")
	}
	c.MaxConns = 4
	c.ConnConfig.RuntimeParams["statement_timeout"] = "30000"
	c.ConnConfig.RuntimeParams["lock_timeout"] = "5000"
	db, err := pgxpool.NewWithConfig(ctx, c)
	if err != nil {
		return nil, err
	}
	if err = db.Ping(ctx); err != nil {
		db.Close()
		return nil, errors.New("PostgreSQL connection unavailable")
	}
	return &Store{DB: db}, nil
}

// Migrate is an explicit operator command, never an HTTP startup side effect.
func (s *Store) Migrate(ctx context.Context) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(648251290)"); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (name text PRIMARY KEY, sha256 text NOT NULL)`); err != nil {
		return err
	}
	entries, _ := migrations.ReadDir("migrations")
	for _, e := range entries {
		raw, err := migrations.ReadFile("migrations/" + e.Name())
		if err != nil {
			return err
		}
		var hash string
		err = tx.QueryRow(ctx, "SELECT sha256 FROM schema_migrations WHERE name=$1", e.Name()).Scan(&hash)
		if err == nil {
			if hash != digest(raw) {
				return errors.New("applied migration checksum mismatch")
			}
			continue
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if _, err = tx.Exec(ctx, string(raw)); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, "INSERT INTO schema_migrations VALUES($1,$2)", e.Name(), digest(raw)); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}
func (s *Store) CheckSchema(ctx context.Context) error {
	entries, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	for _, entry := range entries {
		raw, err := migrations.ReadFile("migrations/" + entry.Name())
		if err != nil {
			return err
		}
		var hash string
		if err = s.DB.QueryRow(ctx, "SELECT sha256 FROM schema_migrations WHERE name=$1", entry.Name()).Scan(&hash); err != nil || hash != digest(raw) {
			return errors.New("database schema is missing or different; apply the reviewed migrations")
		}
	}
	return nil
}
func digest(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func canonical(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}
func audit(ctx context.Context, tx pgx.Tx, actor, action, target, detail string) error {
	_, err := tx.Exec(ctx, `INSERT INTO audit(actor,action,target,detail) VALUES($1,$2,$3,$4)`, actor, action, target, detail)
	return err
}

// Admin is a person who may sign in. Role "admin" may do everything, "reviewer"
// works on threats and sources only.
type Admin struct {
	Subject, Email, Name, Role string
	Enabled                    bool
	UpdatedAt                  time.Time
}
type Principal struct {
	Admin
	TokenHash, CSRF, SID, ACR string
	AuthTime, ExpiresAt       time.Time
}

func (s *Store) Admins(ctx context.Context) ([]Admin, error) {
	rows, err := s.DB.Query(ctx, `SELECT subject,email,name,role,enabled,updated_at FROM admins ORDER BY name,subject LIMIT 501`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Admin{}
	for rows.Next() {
		var v Admin
		if err := rows.Scan(&v.Subject, &v.Email, &v.Name, &v.Role, &v.Enabled, &v.UpdatedAt); err != nil {
			return nil, err
		}
		result = append(result, v)
	}
	return result, rows.Err()
}
func checkAdmin(v Admin) error {
	a, err := mail.ParseAddress(v.Email)
	if err != nil || a.Address != v.Email || len(v.Email) > 254 || len(v.Subject) < 1 || len(v.Subject) > 255 || len(strings.TrimSpace(v.Name)) < 1 || len(v.Name) > 200 || (v.Role != "admin" && v.Role != "reviewer") {
		return errors.New("give a name, an email address and a role")
	}
	return nil
}
func (s *Store) SetAdmin(ctx context.Context, actor string, v Admin) error {
	v.Email = strings.ToLower(strings.TrimSpace(v.Email))
	if err := checkAdmin(v); err != nil {
		return err
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serializes last-admin checks and full reports with changes to the admins.
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(648251291)"); err != nil {
		return err
	}
	var oldRole string
	var enabled bool
	err = tx.QueryRow(ctx, "SELECT role,enabled FROM admins WHERE subject=$1", v.Subject).Scan(&oldRole, &enabled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if enabled && oldRole == "admin" && (!v.Enabled || v.Role != "admin") {
		var count int
		if err = tx.QueryRow(ctx, "SELECT count(*) FROM admins WHERE enabled AND role='admin'").Scan(&count); err != nil {
			return err
		}
		if count <= 1 {
			return errors.New("keep at least one full admin")
		}
	}
	var count int
	if err = tx.QueryRow(ctx, "SELECT count(*) FROM admins").Scan(&count); err != nil {
		return err
	}
	if count >= 500 && oldRole == "" {
		return errors.New("there are 500 admins already")
	}
	_, err = tx.Exec(ctx, `INSERT INTO admins(subject,email,name,role,enabled) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(subject) DO UPDATE SET email=excluded.email,name=excluded.name,role=excluded.role,enabled=excluded.enabled,updated_at=now()`, v.Subject, v.Email, v.Name, v.Role, v.Enabled)
	if err != nil {
		return errors.New("somebody else already signs in with this email address")
	}
	if _, err = tx.Exec(ctx, "DELETE FROM sessions WHERE subject=$1", v.Subject); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO settings VALUES('access_sync','{"state":"pending"}') ON CONFLICT(key) DO UPDATE SET value=excluded.value`); err != nil {
		return err
	}
	if err = audit(ctx, tx, actor, "admin.saved", v.Subject, accessWords(v.Role, v.Enabled)); err != nil {
		return err
	}
	return tx.Commit(ctx)
}
func (s *Store) Principal(ctx context.Context, token string) (Principal, error) {
	var p Principal
	if len(token) != 43 {
		return p, ErrDenied
	}
	p.TokenHash = digest([]byte(token))
	err := s.DB.QueryRow(ctx, `SELECT u.subject,u.email,u.name,u.role,u.enabled,u.updated_at,s.csrf,s.sid,s.acr,s.auth_time,s.expires_at
 FROM sessions s JOIN admins u ON u.subject=s.subject WHERE s.token_hash=$1 AND s.expires_at>now() AND u.enabled`, p.TokenHash).Scan(&p.Subject, &p.Email, &p.Name, &p.Role, &p.Enabled, &p.UpdatedAt, &p.CSRF, &p.SID, &p.ACR, &p.AuthTime, &p.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrDenied
	}
	return p, err
}

// SecondFactorFor is how long a second factor counts for what needs one.
const SecondFactorFor = 10 * time.Minute

// SteppedUp tells whether the person proved a second factor a moment ago.
func (p Principal) SteppedUp() bool {
	age := time.Since(p.AuthTime)
	return p.ACR == "2" && age >= -time.Minute && age < SecondFactorFor
}

// Fresh is an administrator who did.
func (p Principal) Fresh() bool { return p.Role == "admin" && p.SteppedUp() }

// Draft is a form on its way back to the person who sent it.
type Draft struct {
	Path, Error string
	Form        map[string][]string
}

// KeepDraft stores a form for a quarter of an hour and returns its name. Only
// the same person can fetch it.
func (s *Store) KeepDraft(ctx context.Context, subject string, d Draft) (string, error) {
	id := randomToken()
	_, err := s.DB.Exec(ctx, `WITH old AS (DELETE FROM drafts WHERE subject=$2 AND id_hash IN (SELECT id_hash FROM drafts WHERE subject=$2 ORDER BY expires_at DESC OFFSET 9))
 INSERT INTO drafts(id_hash,subject,path,form,error,expires_at) VALUES($1,$2,$3,$4,$5,now()+interval '15 minutes')`, digest([]byte(id)), subject, d.Path, canonical(d.Form), d.Error)
	return id, err
}

// Draft returns a kept form. It stays until it expires, so a reload shows it again.
func (s *Store) Draft(ctx context.Context, subject, id string) (Draft, error) {
	var d Draft
	var form []byte
	if len(id) != 43 {
		return d, pgx.ErrNoRows
	}
	err := s.DB.QueryRow(ctx, `SELECT path,error,form FROM drafts WHERE id_hash=$1 AND subject=$2 AND expires_at>now()`, digest([]byte(id)), subject).Scan(&d.Path, &d.Error, &form)
	if err == nil {
		err = json.Unmarshal(form, &d.Form)
	}
	return d, err
}

// Cleanup runs from the service at bounded intervals. Audit/catalogue/release
// history is retained; only transient authentication records are removed.
func (s *Store) Cleanup(ctx context.Context) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM drafts WHERE expires_at<now(); DELETE FROM sessions WHERE expires_at<now(); DELETE FROM logout_replays WHERE expires_at<now()`)
	return err
}

// accessWords is what somebody may do, as the pages and the log say it.
func accessWords(role string, enabled bool) string {
	switch {
	case !enabled:
		return "No access"
	case role == "admin":
		return "Full access"
	}
	return "Threats only"
}
