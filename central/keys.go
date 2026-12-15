package central

import (
	"context"
	"crypto/ed25519"
	"errors"

	"github.com/Ceratine-Labs/ceratine-av-server/release"
	"github.com/jackc/pgx/v5"
)

// The signing keys. Two public halves are known at any time: the one in use and
// the next. Every client carries both from its first day, so a lost or leaked
// key is replaced without visiting a machine. The next key's private half is
// made and kept away from this server until the day it takes over.

// Keys is who signs, and who signs next.
type Keys struct {
	Registry string
	Epoch    uint64
	KeyID    string
	Public   []byte
	// Next is the spare, or zero while none is pinned.
	NextEpoch  uint64
	NextPublic []byte
}
type querier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func keys(ctx context.Context, q querier, lock bool) (Keys, error) {
	var k Keys
	share := ""
	if lock {
		share = " FOR SHARE"
	}
	err := q.QueryRow(ctx, `SELECT registry_id,key_epoch,key_id,public_key FROM native_registry WHERE singleton`+share).Scan(&k.Registry, &k.Epoch, &k.KeyID, &k.Public)
	if err != nil {
		return k, errors.New("there is no signing key yet")
	}
	err = q.QueryRow(ctx, `SELECT k.epoch,k.key_id,k.public_key FROM publisher_rotations r JOIN publisher_keys k USING(epoch) ORDER BY epoch DESC LIMIT 1`).Scan(&k.Epoch, &k.KeyID, &k.Public)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return k, err
	}
	err = q.QueryRow(ctx, `SELECT epoch,public_key FROM publisher_keys WHERE epoch>$1 ORDER BY epoch LIMIT 1`, k.Epoch).Scan(&k.NextEpoch, &k.NextPublic)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return k, err
	}
	return k, nil
}

// Keys returns the keys as the database has them.
func (s *Store) Keys(ctx context.Context) (Keys, error) { return keys(ctx, s.DB, false) }

// Trust is what a client must carry: the registry and both public halves. It
// travels with the client's own build, never with a list.
func (k Keys) Trust(stream string, floor uint64) release.Trust {
	t := release.Trust{RegistryID: k.Registry, StreamID: stream, MinimumRelease: floor, MinimumEpoch: k.Epoch, Keys: []release.PinnedKey{{Epoch: k.Epoch, PublicKey: k.Public}}}
	if k.NextEpoch != 0 {
		t.Keys = append(t.Keys, release.PinnedKey{Epoch: k.NextEpoch, PublicKey: k.NextPublic})
	}
	return t
}
func (p *Publisher) public() ed25519.PublicKey { return p.key.Public().(ed25519.PublicKey) }
func (p *Publisher) trust(stream string, floor uint64) release.Trust {
	return Keys{Registry: p.config.RegistryID, Epoch: p.config.KeyEpoch, Public: p.public()}.Trust(stream, floor)
}

// identity makes sure the key this service holds is the one the database says
// signs now.
func (p *Publisher) identity(ctx context.Context, tx pgx.Tx) (Keys, error) {
	k, err := keys(ctx, tx, true)
	if err != nil {
		return k, err
	}
	if k.Registry != p.config.RegistryID || k.Epoch != p.config.KeyEpoch || k.KeyID != release.KeyID(p.public()) {
		return k, errors.New("the signing key in the configuration is not the one in use")
	}
	return k, nil
}

// CheckPublisher is identity at start.
func (s *Store) CheckPublisher(ctx context.Context, p *Publisher) error {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	_, err = p.identity(ctx, tx)
	return err
}

// PinNext records the public half of the spare key, and gives it the next number.
func (s *Store) PinNext(ctx context.Context, public []byte) (Keys, error) {
	if len(public) != ed25519.PublicKeySize {
		return Keys{}, errors.New("give the spare key's public half, as feed-keygen prints it")
	}
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return Keys{}, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(648251292)"); err != nil {
		return Keys{}, err
	}
	k, err := keys(ctx, tx, true)
	if err != nil {
		return k, err
	}
	if k.NextEpoch != 0 {
		return k, errors.New("a spare key is pinned already; rotate to it before pinning another")
	}
	id := release.KeyID(public)
	if id == k.KeyID {
		return k, errors.New("that is the key in use; the spare must be another")
	}
	if _, err = tx.Exec(ctx, `INSERT INTO publisher_keys(epoch,key_id,public_key) VALUES($1,$2,$3)`, k.Epoch+1, id, public); err != nil {
		return k, errors.New("this key was used before; make a new one")
	}
	if err = audit(ctx, tx, "operator", "key.pinned", id, ""); err != nil {
		return k, err
	}
	k.NextEpoch, k.NextPublic = k.Epoch+1, public
	return k, tx.Commit(ctx)
}

// Rotate makes the spare key the one that signs. The configuration must already
// hold its private half. The old key never signs again, and clients that met the
// new one refuse it.
func (s *Store) Rotate(ctx context.Context, p *Publisher) (Keys, error) {
	tx, err := s.DB.Begin(ctx)
	if err != nil {
		return Keys{}, err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(648251292)"); err != nil {
		return Keys{}, err
	}
	k, err := keys(ctx, tx, true)
	if err != nil {
		return k, err
	}
	if k.NextEpoch == 0 {
		return k, errors.New("no spare key is pinned")
	}
	if k.Registry != p.config.RegistryID || p.config.KeyEpoch != k.NextEpoch || release.KeyID(p.public()) != release.KeyID(k.NextPublic) {
		return k, errors.New("the configuration does not hold the pinned spare key: set key_path to it and key_epoch to its number")
	}
	if _, err = tx.Exec(ctx, `INSERT INTO publisher_rotations(epoch) VALUES($1)`, k.NextEpoch); err != nil {
		return k, err
	}
	if err = audit(ctx, tx, "operator", "key.rotated", release.KeyID(k.NextPublic), ""); err != nil {
		return k, err
	}
	if err = tx.Commit(ctx); err != nil {
		return k, err
	}
	return s.Keys(ctx)
}
