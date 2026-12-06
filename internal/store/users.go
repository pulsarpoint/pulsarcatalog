package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// ErrUserExists is returned by AddUser for a name that is taken.
var ErrUserExists = errors.New("user exists")

// User is a local user with the encoded argon2id hash of the password.
type User struct {
	ID           int64
	Username     string
	PasswordHash string
}

// AddUser creates a user; ErrUserExists when the name is taken.
func (s *Store) AddUser(ctx context.Context, name, hash string, now time.Time) error {
	_, err := s.q.AddUser(ctx, dbq.AddUserParams{Username: name, PasswordHash: hash, CreatedAt: now.Truncate(time.Millisecond)})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUserExists
	}
	return db.CleanError(err)
}

// SetPassword replaces the user's hash and deletes the user's sessions, in one
// transaction. ErrNotFound when there is no such user.
func (s *Store) SetPassword(ctx context.Context, name, hash string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	n, err := q.SetPassword(ctx, dbq.SetPasswordParams{Username: name, PasswordHash: hash})
	if err != nil {
		return db.CleanError(err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if err := q.DeleteUserSessions(ctx, name); err != nil {
		return db.CleanError(err)
	}
	return db.CleanError(tx.Commit())
}

// UserByName returns the user; ErrNotFound when there is none.
func (s *Store) UserByName(ctx context.Context, name string) (User, error) {
	u, err := s.q.UserByName(ctx, name)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, db.CleanError(err)
	}
	return User{ID: u.ID, Username: u.Username, PasswordHash: u.PasswordHash}, nil
}

// CreateSession stores the hash of a session token for the user.
func (s *Store) CreateSession(ctx context.Context, tokenHash, username string, expires time.Time) error {
	return db.CleanError(s.q.CreateSession(ctx, dbq.CreateSessionParams{
		TokenHash: tokenHash, Username: username, ExpiresAt: expires.Truncate(time.Millisecond)}))
}

// SessionUser returns the user of the session. A session at or past its expiry is deleted
// and is ErrNotFound, like one that does not exist.
func (s *Store) SessionUser(ctx context.Context, tokenHash string, now time.Time) (string, error) {
	r, err := s.q.SessionByHash(ctx, tokenHash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", db.CleanError(err)
	}
	if !now.Before(r.ExpiresAt) {
		if err := s.q.DeleteSession(ctx, tokenHash); err != nil {
			return "", db.CleanError(err)
		}
		return "", ErrNotFound
	}
	return r.Username, nil
}

// DeleteSession deletes the session; no error when there is none.
func (s *Store) DeleteSession(ctx context.Context, tokenHash string) error {
	return db.CleanError(s.q.DeleteSession(ctx, tokenHash))
}

// TakeToken takes one token from the bucket key, which refills at perHour up to burst; a
// key seen for the first time starts full. Refill and take are one SQL statement.
func (s *Store) TakeToken(ctx context.Context, key string, perHour, burst float64, now time.Time) (bool, error) {
	_, err := s.q.TakeToken(ctx, dbq.TakeTokenParams{Key: key, PerHour: perHour, Burst: burst, Now: now.Truncate(time.Millisecond)})
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, db.CleanError(err)
	}
	return true, nil
}
