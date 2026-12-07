package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
)

// lockPublish is the key of the session advisory lock a publish holds for its whole cycle,
// so two publishes never interleave and latest.json never moves back. It is not
// lockCatalogue (an import or a merge does not wait for a bucket) nor the migration lock.
const lockPublish = 7050202

// SessionLock is a session advisory lock held on a connection of its own, by a publish or by
// a schedule's run.
type SessionLock struct {
	c   *sql.Conn
	ctx context.Context
	key int64
}

// PublishLock is the publish lock held by one publish.
type PublishLock = SessionLock

// LockPublish waits for the publish lock. See lockSession.
func (s *Store) LockPublish(ctx context.Context) (*PublishLock, error) {
	l, _, err := s.lockSession(ctx, lockPublish, false)
	return l, err
}

// TryLockPublish takes the publish lock without waiting: taken is false (and the lock nil)
// when another publish holds it.
func (s *Store) TryLockPublish(ctx context.Context) (l *PublishLock, taken bool, err error) {
	return s.lockSession(ctx, lockPublish, true)
}

// lockSession takes the session lock of key, waiting for it (try false: the wait ends with
// ctx) or giving up at once (try true: the lock is nil and taken is false when another
// session holds it). The lock is a session lock on a connection of its own, as db.Migrate
// holds its lock: the session's lock, statement and idle-session timeouts are set to 0
// first, so no server or role setting ends it while the holder waits, builds and uploads. A
// process that dies ends its session and so releases it.
func (s *Store) lockSession(ctx context.Context, key int64, try bool) (l *SessionLock, taken bool, err error) {
	c, err := s.db.Conn(ctx)
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	if _, err := c.ExecContext(ctx, `SELECT set_config('lock_timeout', '0', false), set_config('statement_timeout', '0', false), set_config('idle_session_timeout', '0', false)`); err != nil {
		discard(c)
		return nil, false, db.CleanError(err)
	}
	if try {
		if err := c.QueryRowContext(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&taken); err != nil {
			discard(c)
			return nil, false, db.CleanError(err)
		}
		if !taken {
			// the session is not changed beyond its timeouts, but it is closed like every lock session
			discard(c)
			return nil, false, nil
		}
	} else if _, err := c.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
		discard(c)
		return nil, false, db.CleanError(err)
	}
	return &SessionLock{c: c, ctx: ctx, key: key}, true, nil
}

// errLockLost is Held's answer when the lock's session still answers but no longer holds it.
var errLockLost = errors.New("the lock was lost")

// Held checks, on the lock's own session (a bigint key is stored as classid, its high 32 bits, and objid, its low 32 bits), that the lock is still held: a session that ended
// (killed, or its connection lost) took the lock with it, and another publisher may hold it.
func (l *SessionLock) Held(ctx context.Context) error {
	var held bool
	err := l.c.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks WHERE locktype = 'advisory' AND pid = pg_backend_pid()
		AND granted AND classid::bigint = (($1::bigint >> 32) & 4294967295) AND objid::bigint = ($1::bigint & 4294967295) AND objsubid = 1)`, l.key).Scan(&held)
	if err != nil {
		return fmt.Errorf("%w: %w", errLockLost, db.CleanError(err))
	}
	if !held {
		return errLockLost
	}
	return nil
}

// Release unlocks, even when the lock's ctx has ended, and closes the session instead of
// giving it back to the pool: its timeouts are 0, and a session that could not unlock would
// still hold the lock.
func (l *SessionLock) Release() {
	if _, err := l.c.ExecContext(context.WithoutCancel(l.ctx), `SELECT pg_advisory_unlock($1)`, l.key); err != nil {
		slog.Warn("releasing a session lock: " + db.CleanError(err).Error())
	}
	discard(l.c)
}

// discard closes c's session instead of returning it to the pool.
func discard(c *sql.Conn) {
	_ = c.Raw(func(any) error { return driver.ErrBadConn })
	c.Close()
}

// TakePublishPending clears the pending flag before a publish reads the tables, so a merge
// or a replaced_by change that commits while the publish runs sets it again.
func (s *Store) TakePublishPending(ctx context.Context) error {
	return db.CleanError(s.q.TakePublishPending(ctx))
}

// PublishFailed sets the pending flag again and keeps the failure's text, which never
// holds a bucket name or an endpoint.
func (s *Store) PublishFailed(ctx context.Context, lastError string) error {
	return db.CleanError(s.q.PublishFailed(ctx, lastError))
}

// PublishSucceeded clears the last failure.
func (s *Store) PublishSucceeded(ctx context.Context) error {
	return db.CleanError(s.q.PublishSucceeded(ctx))
}

// PublishState says whether a publish is pending and what the last one failed with ("" when
// it did not fail).
func (s *Store) PublishState(ctx context.Context) (pending bool, lastError string, err error) {
	r, err := s.q.PublishState(ctx)
	if err != nil {
		return false, "", db.CleanError(err)
	}
	return r.Pending, r.LastError, nil
}

// PublishSnapshot builds the snapshot in one read-only REPEATABLE READ transaction, so every
// table is read at the same moment. Its sources are the version of the newest merged import
// of each source.
func (s *Store) PublishSnapshot(ctx context.Context) (publish.Snapshot, publish.Report, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return publish.Snapshot{}, publish.Report{}, db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	rows, err := q.PublishSourceVersions(ctx)
	if err != nil {
		return publish.Snapshot{}, publish.Report{}, db.CleanError(err)
	}
	sources := make(map[string]string, len(rows))
	for _, r := range rows {
		sources[r.Source] = r.Version
	}
	return publish.Build(ctx, q, sources)
}

// NewestPublished returns the newest published version and its content hash; 0 and "" when
// nothing was published yet.
func (s *Store) NewestPublished(ctx context.Context) (int64, string, error) {
	r, err := s.q.NewestPublishedVersion(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, "", nil
	}
	if err != nil {
		return 0, "", db.CleanError(err)
	}
	return r.Version, r.ContentSha256, nil
}

// NextPublishedVersion takes the next version number, which is above floor (the highest
// version the caller knows of: the bucket's latest.json and the newest published_versions
// row); a sequence that is not past floor (a restored database) is moved past it. A number
// once taken is never given again, even when the publish that took it fails.
func (s *Store) NextPublishedVersion(ctx context.Context, floor int64) (int64, error) {
	v, err := s.q.NextPublishedVersion(ctx, floor)
	return v, db.CleanError(err)
}

// PublishedVersion is one row of published_versions.
type PublishedVersion struct {
	Version       int64
	ContentSHA256 string
	FileSHA256    string
	Bytes         int64
	CreatedAt     time.Time
	Report        []byte // the build's report as JSON
}

// InsertPublished records a version whose snapshot and latest.json are written.
func (s *Store) InsertPublished(ctx context.Context, v PublishedVersion) error {
	return db.CleanError(s.q.InsertPublishedVersion(ctx, dbq.InsertPublishedVersionParams{Version: v.Version,
		ContentSha256: v.ContentSHA256, FileSha256: v.FileSHA256, Bytes: v.Bytes,
		CreatedAt: v.CreatedAt.UTC().Truncate(time.Millisecond), Report: v.Report}))
}
