package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"path"
	"strconv"
	"strings"

	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/pgx/v5" // pgx/v5 database driver
	"github.com/golang-migrate/migrate/v4/source/iofs"
	"github.com/jackc/pgx/v5/pgconn"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// migrateLockKey is the key of the session advisory lock Migrate holds from before its first
// read to after Up. golang-migrate's own lock id is below 1<<32, so this key (above it) is
// never the same lock; the import and merge lock (a later task) must take another key.
const migrateLockKey = 1<<40 + 7_050_112

// Migrate applies all pending migrations. dsn must be a postgres:// or postgresql:// URL. Nothing to do is success. A dirty database is an
// error. Several processes may start at once, so Migrate takes a lock of its own first and
// holds it to the end: the second waits and then finds a finished database. The wait ends
// with ctx, whose error is then returned with nothing changed. The lock is a session lock
// on a connection of its own; a process that dies ends its session and so releases it.
func Migrate(ctx context.Context, dsn string) error {
	if !isURL(dsn) {
		return fmt.Errorf("migrate: %w", errUnreadableAddress)
	}
	l, err := lockMigrations(ctx, dsn)
	if err != nil {
		return fmt.Errorf("migrate: %w", CleanError(err))
	}
	defer l.release(ctx)
	src, err := iofs.New(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("migrations: %w", err)
	}
	// the pgx/v5 driver registers under the "pgx5" scheme
	m, err := migrate.NewWithSourceInstance("iofs", src, pgx5URL(dsn))
	if err != nil {
		// golang-migrate's own text may quote the setting; only a connect error pgx gave is
		// told apart (CleanError cleans it), anything else is one fixed phrase
		var ce *pgconn.ConnectError
		if errors.As(err, &ce) {
			return fmt.Errorf("migrate: %w", CleanError(err))
		}
		return errors.New("migrate: the database could not be opened")
	}
	defer m.Close()
	done := make(chan error, 1)
	go func() { done <- m.Up() }()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, migrate.ErrNoChange) {
			return fmt.Errorf("migrate: %w", CleanError(err))
		}
		return nil
	case <-ctx.Done():
		m.GracefulStop <- true
		<-done
		return ctx.Err()
	}
}

// migrationLock is the lock's connection (a pool of one, so the lock lives on one session).
type migrationLock struct {
	d *sql.DB
	c *sql.Conn
}

func lockMigrations(ctx context.Context, dsn string) (*migrationLock, error) {
	d, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, errUnreadableAddress
	}
	d.SetMaxOpenConns(1)
	c, err := d.Conn(ctx)
	if err != nil {
		d.Close()
		return nil, err
	}
	l := &migrationLock{d, c}
	if _, err := c.ExecContext(ctx, `SELECT set_config('lock_timeout', '0', false), set_config('statement_timeout', '0', false), set_config('idle_session_timeout', '0', false)`); err != nil {
		l.close()
		return nil, err
	}
	if _, err := c.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, int64(migrateLockKey)); err != nil {
		l.close()
		return nil, fmt.Errorf("waiting for another migrator: %w", err)
	}
	return l, nil
}

func (l *migrationLock) close() { l.c.Close(); l.d.Close() }

// release unlocks even when ctx has ended (the unlock must not be cancelled with it) and has
// no time bound of its own: closing the connection ends the session and the lock with it.
func (l *migrationLock) release(ctx context.Context) {
	if _, err := l.c.ExecContext(context.WithoutCancel(ctx), `SELECT pg_advisory_unlock($1)`, int64(migrateLockKey)); err != nil {
		slog.Warn("migrate: releasing the migration lock: " + CleanError(err).Error())
	}
	l.close()
}

func pgx5URL(dsn string) string {
	for _, p := range []string{"postgres://", "postgresql://"} {
		if len(dsn) > len(p) && dsn[:len(p)] == p {
			return "pgx5://" + dsn[len(p):]
		}
	}
	return dsn
}

// MigrationsHash is a short fingerprint of the embedded migration files (test templates are
// named after it, so a changed schema gets a fresh template).
func MigrationsHash() string {
	h := sha256.New()
	files, _ := fs.Glob(migrationsFS, "migrations/*.sql")
	for _, f := range files {
		b, _ := migrationsFS.ReadFile(f)
		h.Write([]byte(f))
		h.Write(b)
	}
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// LatestVersion is the number of the newest embedded migration: the version a database
// migrated by this build records in schema_migrations.
func LatestVersion() int64 {
	files, _ := fs.Glob(migrationsFS, "migrations/*.up.sql")
	var latest int64
	for _, f := range files {
		n, err := strconv.ParseInt(strings.SplitN(path.Base(f), "_", 2)[0], 10, 64)
		if err == nil && n > latest {
			latest = n
		}
	}
	return latest
}

// MigrateTo migrates the database at dsn up to version and no further: the tests of a
// migration fill a database as the version before it left one, then Migrate it. It takes the
// same lock as Migrate; nothing at version already is success.
func MigrateTo(ctx context.Context, dsn string, version uint) error {
	if !isURL(dsn) {
		return fmt.Errorf("migrate: %w", errUnreadableAddress)
	}
	l, err := lockMigrations(ctx, dsn)
	if err != nil {
		return fmt.Errorf("migrate: %w", CleanError(err))
	}
	defer l.release(ctx)
	src, err := iofs.New(migrationsFS, "migrations")
	if err != nil {
		return fmt.Errorf("migrations: %w", err)
	}
	m, err := migrate.NewWithSourceInstance("iofs", src, pgx5URL(dsn))
	if err != nil {
		return errors.New("migrate: the database could not be opened")
	}
	defer m.Close()
	if err := m.Migrate(version); err != nil && !errors.Is(err, migrate.ErrNoChange) {
		return fmt.Errorf("migrate: %w", CleanError(err))
	}
	return nil
}
