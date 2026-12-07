package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// ErrKeyExists is returned by AddKey for a name that is taken.
var ErrKeyExists = errors.New("key exists")

// KeyRow is a key without its hash.
type KeyRow struct {
	Name      string
	Role      string
	CreatedAt time.Time
}

// AddKey stores the hash of a key under a name; ErrKeyExists when the name is taken.
func (s *Store) AddKey(ctx context.Context, name, role, hash string, now time.Time) error {
	_, err := s.q.AddKey(ctx, dbq.AddKeyParams{Name: name, Role: role, KeyHash: hash, CreatedAt: now.Truncate(time.Millisecond)})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrKeyExists
	}
	return db.CleanError(err)
}

// RemoveKey deletes the key; ErrNotFound when there is none of that name.
func (s *Store) RemoveKey(ctx context.Context, name string) error {
	n, err := s.q.RemoveKey(ctx, name)
	if err != nil {
		return db.CleanError(err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// Keys lists all keys by name.
func (s *Store) Keys(ctx context.Context) ([]KeyRow, error) {
	rows, err := s.q.ListKeys(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make([]KeyRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, KeyRow{Name: r.Name, Role: r.Role, CreatedAt: r.CreatedAt})
	}
	return out, nil
}

// KeyByHash returns the key with this hash; ErrNotFound when there is none.
func (s *Store) KeyByHash(ctx context.Context, hash string) (KeyRow, error) {
	r, err := s.q.KeyByHash(ctx, hash)
	if errors.Is(err, sql.ErrNoRows) {
		return KeyRow{}, ErrNotFound
	}
	if err != nil {
		return KeyRow{}, db.CleanError(err)
	}
	return KeyRow{Name: r.Name, Role: r.Role, CreatedAt: r.CreatedAt}, nil
}
