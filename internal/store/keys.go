package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"regexp"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
)

// ErrKeyExists is returned by AddKey and MakeKey for a name that is taken.
var ErrKeyExists = errors.New("key exists")

// ErrBadKeyName and ErrBadKeyRole are MakeKey's refusals of a name or a role; their texts are
// shown as they are.
var (
	ErrBadKeyName = errors.New("the name must be 1 to 40 characters of a-z, 0-9, dots, underscores and hyphens, starting with a letter or a digit")
	ErrBadKeyRole = errors.New("the role must be client or agent")
)

// keyNameRule is PulsarProtect's rule for a key name, the same as a user's.
var keyNameRule = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,39}$`)

// CheckKey says whether a key of this name and role may be made: nil, ErrBadKeyName or
// ErrBadKeyRole.
func CheckKey(name, role string) error {
	if !keyNameRule.MatchString(name) {
		return ErrBadKeyName
	}
	if role != "client" && role != "agent" {
		return ErrBadKeyRole
	}
	return nil
}

// MakeKey makes a key of 32 random bytes for the name and role, stores only its hash and
// returns the row as stored and the key, which is never stored or readable again. It is the one maker of keys: the
// CLI's key-add and the admin's Keys page both use it. The errors are CheckKey's,
// ErrKeyExists, or a database error.
func (s *Store) MakeKey(ctx context.Context, name, role string, now time.Time) (KeyRow, string, error) {
	if err := CheckKey(name, role); err != nil {
		return KeyRow{}, "", err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return KeyRow{}, "", errors.New("could not make a key")
	}
	key := base64.RawURLEncoding.EncodeToString(b)
	row, err := s.addKey(ctx, name, role, httpx.TokenHash(key), now)
	if err != nil {
		return KeyRow{}, "", err
	}
	return row, key, nil
}

// KeyRow is a key without its hash.
type KeyRow struct {
	Name      string
	Role      string
	CreatedAt time.Time
}

// AddKey stores the hash of a key under a name; ErrKeyExists when the name is taken.
func (s *Store) AddKey(ctx context.Context, name, role, hash string, now time.Time) error {
	_, err := s.addKey(ctx, name, role, hash, now)
	return err
}

// addKey is AddKey answering the row as stored.
func (s *Store) addKey(ctx context.Context, name, role, hash string, now time.Time) (KeyRow, error) {
	r, err := s.q.AddKey(ctx, dbq.AddKeyParams{Name: name, Role: role, KeyHash: hash, CreatedAt: now.Truncate(time.Millisecond)})
	if errors.Is(err, sql.ErrNoRows) {
		return KeyRow{}, ErrKeyExists
	}
	if err != nil {
		return KeyRow{}, db.CleanError(err)
	}
	return KeyRow{Name: r.Name, Role: r.Role, CreatedAt: r.CreatedAt}, nil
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
