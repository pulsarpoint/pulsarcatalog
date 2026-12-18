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
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// lockPublish is the key of the session advisory lock a make holds for its whole cycle (the
// build of the snapshot and the record of the version), so two makes never interleave. It is
// not lockCatalogue (an import or a merge does not wait for a make), a target's push lock
// (a push never holds this one) nor the migration lock.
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

// PublishFailed sets the pending flag again and keeps the failure's text (a make touches no
// bucket; its failures are the database's).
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
func (s *Store) PublishSnapshot(ctx context.Context, opts publish.Options) (publish.Snapshot, publish.Report, error) {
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
	return publish.Build(ctx, q, sources, opts)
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
// version the caller knows of: version_floor and the newest published_versions row); a
// sequence that is not past floor (a restored database) is moved past it. A number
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
	Report        []byte         // the build's report as JSON
	Icons         []publish.Icon // the version's icon list, kept beside its file
}

// RecordVersion records version v and replaces the published file with file and the icon list
// kept beside it with v.Icons, in one transaction on the publish lock's own session: the commit
// happens only while the lock is held (a session that lost it is gone, and its transaction with
// it), so two makes never both record. The file row and the list are replaced only by a newer
// version's. After the commit the blobs only the replaced list named are removed (PruneIconBlobs).
func (s *Store) RecordVersion(ctx context.Context, lock *PublishLock, v PublishedVersion, file []byte) error {
	if err := s.recordVersion(ctx, lock, v, file); err != nil {
		return err
	}
	s.prune(ctx)
	return nil
}

func (s *Store) recordVersion(ctx context.Context, lock *PublishLock, v PublishedVersion, file []byte) error {
	tx, err := lock.c.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	ic := CountIcons(v.Icons)
	if err := q.InsertPublishedVersion(ctx, dbq.InsertPublishedVersionParams{Version: v.Version, ContentSha256: v.ContentSHA256,
		FileSha256: v.FileSHA256, Bytes: v.Bytes, CreatedAt: v.CreatedAt.UTC().Truncate(time.Millisecond), Report: v.Report,
		IconNamesProduct: ic.Products, IconNamesVendor: ic.Vendors, IconFiles: ic.Files}); err != nil {
		return db.CleanError(err)
	}
	replaced, err := q.PutPublishedFile(ctx, dbq.PutPublishedFileParams{Version: v.Version, File: file, Sha256: v.FileSHA256, Bytes: v.Bytes})
	if err != nil {
		return db.CleanError(err)
	}
	if replaced > 0 {
		if err := q.DeletePublishedIcons(ctx); err != nil {
			return db.CleanError(err)
		}
		rows, err := publishedIconRows(v.Icons)
		if err != nil {
			return err
		}
		if err := q.InsertPublishedIcons(ctx, dbq.InsertPublishedIconsParams{Version: v.Version, Rows: rows}); err != nil {
			return db.CleanError(err)
		}
	}
	return db.CleanError(tx.Commit())
}

// PublishedFile is the file of the newest version, kept in the database.
type PublishedFile struct {
	Version   int64
	File      []byte // nil from PublishedFileInfo
	SHA256    string
	Bytes     int64
	CreatedAt time.Time
	Icons     *IconCounts // PublishedFileInfo only; nil when the version's icons were not counted
}

// IconCounts is how many icons a version names, by kind, and in how many distinct files.
type IconCounts struct {
	Names    int64 `json:"names"`    // Products + Vendors
	Products int64 `json:"products"` // product icon names
	Vendors  int64 `json:"vendors"`  // vendor logo names
	Files    int64 `json:"files"`    // distinct files (one content named twice is one file)
}

// CountIcons counts a version's icon list.
func CountIcons(icons []publish.Icon) IconCounts {
	var c IconCounts
	files := map[string]bool{}
	for _, i := range icons {
		switch i.Kind {
		case source.IconProduct:
			c.Products++
		case source.IconVendor:
			c.Vendors++
		}
		files[i.SHA256] = true
	}
	c.Names, c.Files = c.Products+c.Vendors, int64(len(files))
	return c
}

// iconCounts reads the three columns of a version; nil when the version was made before they
// were kept (NULL).
func iconCounts(products, vendors, files sql.NullInt64) *IconCounts {
	if !products.Valid || !vendors.Valid || !files.Valid {
		return nil
	}
	return &IconCounts{Names: products.Int64 + vendors.Int64, Products: products.Int64, Vendors: vendors.Int64, Files: files.Int64}
}

// PublishedFile reads the file of the newest version; ok is false when no version is made yet.
func (s *Store) PublishedFile(ctx context.Context) (PublishedFile, bool, error) {
	r, err := s.q.PublishedFile(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return PublishedFile{}, false, nil
	}
	if err != nil {
		return PublishedFile{}, false, db.CleanError(err)
	}
	return PublishedFile{Version: r.Version, File: r.File, SHA256: r.Sha256, Bytes: r.Bytes, CreatedAt: r.CreatedAt}, true, nil
}

// PublishedFileInfo is PublishedFile without the file's bytes (the page's newest version).
func (s *Store) PublishedFileInfo(ctx context.Context) (PublishedFile, bool, error) {
	r, err := s.q.PublishedFileInfo(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return PublishedFile{}, false, nil
	}
	if err != nil {
		return PublishedFile{}, false, db.CleanError(err)
	}
	return PublishedFile{Version: r.Version, SHA256: r.Sha256, Bytes: r.Bytes, CreatedAt: r.CreatedAt,
		Icons: iconCounts(r.IconNamesProduct, r.IconNamesVendor, r.IconFiles)}, true, nil
}

// VersionFloor reads publish_state.version_floor: the next version is above it.
func (s *Store) VersionFloor(ctx context.Context) (int64, error) {
	r, err := s.q.PublishState(ctx)
	return r.VersionFloor, db.CleanError(err)
}

// RaisePublishFloor raises the floor to v (never lowers it) and sets pending: a target names
// version v, ahead of the database, so the next version made is above it.
func (s *Store) RaisePublishFloor(ctx context.Context, v int64) error {
	return db.CleanError(s.q.RaisePublishFloor(ctx, v))
}
