// Package central is the staff-only PostgreSQL catalogue. Customer profiles and
// machine assignments intentionally have no tables or endpoints in this service.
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
	"fmt"
	"net/mail"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrations embed.FS

var ErrDenied = errors.New("admin access denied")
var ErrConflict = errors.New("the record changed; reload and review it again")

type Store struct{ DB *pgxpool.Pool }

func OpenStore(ctx context.Context, dsn string) (*Store, error) {
	c, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, errors.New("invalid PostgreSQL configuration")
	}
	c.MaxConns = 4
	c.ConnConfig.RuntimeParams["statement_timeout"] = "10000"
	c.ConnConfig.RuntimeParams["lock_timeout"] = "5000"
	db, err := pgxpool.NewWithConfig(ctx, c)
	if err != nil {
		return nil, err
	}
	if err = db.Ping(ctx); err != nil {
		db.Close()
		return nil, errors.New("PostgreSQL connection unavailable")
	}
	return &Store{db}, nil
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

type Staff struct {
	Subject, Email, Name, Role string
	Enabled                    bool
	UpdatedAt                  time.Time
}
type Principal struct {
	Staff
	TokenHash, CSRF, SID, ACR string
	AuthTime, ExpiresAt       time.Time
}

func (s *Store) Staff(ctx context.Context) ([]Staff, error) {
	rows, err := s.DB.Query(ctx, `SELECT subject,email,name,role,enabled,updated_at FROM staff ORDER BY name,subject LIMIT 501`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []Staff{}
	for rows.Next() {
		var v Staff
		if err := rows.Scan(&v.Subject, &v.Email, &v.Name, &v.Role, &v.Enabled, &v.UpdatedAt); err != nil {
			return nil, err
		}
		result = append(result, v)
	}
	return result, rows.Err()
}
func (s *Store) SetStaff(ctx context.Context, actor string, v Staff) error {
	v.Email = strings.ToLower(strings.TrimSpace(v.Email))
	a, err := mail.ParseAddress(v.Email)
	if err != nil || a.Address != v.Email || len(v.Email) > 254 || len(v.Subject) < 1 || len(v.Subject) > 255 || len(v.Name) < 1 || len(v.Name) > 200 || (v.Role != "admin" && v.Role != "reviewer") {
		return errors.New("valid subject, email, name and administrative role required")
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Serializes last-admin checks and full mapping reports with staff edits.
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(648251291)"); err != nil {
		return err
	}
	var oldRole string
	var enabled bool
	err = tx.QueryRow(ctx, "SELECT role,enabled FROM staff WHERE subject=$1", v.Subject).Scan(&oldRole, &enabled)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if enabled && oldRole == "admin" && (!v.Enabled || v.Role != "admin") {
		var count int
		if err = tx.QueryRow(ctx, "SELECT count(*) FROM staff WHERE enabled AND role='admin'").Scan(&count); err != nil {
			return err
		}
		if count <= 1 {
			return errors.New("keep at least one enabled administrator")
		}
	}
	var count int
	if err = tx.QueryRow(ctx, "SELECT count(*) FROM staff").Scan(&count); err != nil {
		return err
	}
	if count >= 500 && oldRole == "" {
		return errors.New("administrative account limit reached")
	}
	_, err = tx.Exec(ctx, `INSERT INTO staff(subject,email,name,role,enabled) VALUES($1,$2,$3,$4,$5)
 ON CONFLICT(subject) DO UPDATE SET email=excluded.email,name=excluded.name,role=excluded.role,enabled=excluded.enabled,updated_at=now()`, v.Subject, v.Email, v.Name, v.Role, v.Enabled)
	if err != nil {
		return errors.New("admin access update refused; check the unique email and subject")
	}
	if _, err = tx.Exec(ctx, "DELETE FROM sessions WHERE subject=$1", v.Subject); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `INSERT INTO settings VALUES('access_sync','{"state":"pending"}') ON CONFLICT(key) DO UPDATE SET value=excluded.value`); err != nil {
		return err
	}
	if err = audit(ctx, tx, actor, "staff.updated", v.Subject, fmt.Sprintf("role=%s enabled=%t", v.Role, v.Enabled)); err != nil {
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
 FROM sessions s JOIN staff u ON u.subject=s.subject WHERE s.token_hash=$1 AND s.expires_at>now() AND u.enabled`, p.TokenHash).Scan(&p.Subject, &p.Email, &p.Name, &p.Role, &p.Enabled, &p.UpdatedAt, &p.CSRF, &p.SID, &p.ACR, &p.AuthTime, &p.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return p, ErrDenied
	}
	return p, err
}
func (p Principal) Fresh() bool {
	return p.Role == "admin" && p.ACR == "2" && time.Since(p.AuthTime) >= -time.Minute && time.Since(p.AuthTime) < 5*time.Minute
}

// Cleanup runs from the service at bounded intervals. Audit/catalogue/release
// history is retained; only transient authentication records are removed.
func (s *Store) Cleanup(ctx context.Context) error {
	_, err := s.DB.Exec(ctx, `DELETE FROM auth_flows WHERE expires_at<now(); DELETE FROM sessions WHERE expires_at<now(); DELETE FROM logout_replays WHERE expires_at<now()`)
	return err
}
