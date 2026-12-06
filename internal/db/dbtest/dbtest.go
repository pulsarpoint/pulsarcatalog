// Package dbtest hands out throwaway Postgres databases for tests.
package dbtest

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
)

const (
	// compose.dev.yml's postgres-test (make test-db)
	defaultServer = "postgres://pc:pc@127.0.0.1:55444/postgres?sslmode=disable"
	lockKey       = 7_050_111 // advisory lock: packages run in parallel, one builds the template
)

var (
	templateName = "pc_template_" + db.MigrationsHash()
	once         sync.Once
	onceErr      error
)

func serverDSN() string {
	if v := os.Getenv("PC_TEST_DATABASE_URL"); v != "" {
		return v
	}
	return defaultServer
}

func dsnFor(server, name string) string {
	u, err := url.Parse(server)
	if err != nil {
		return server
	}
	u.Path = "/" + name
	return u.String()
}

func admin(t testing.TB) *sql.DB {
	t.Helper()
	a, err := sql.Open("pgx", serverDSN())
	if err != nil {
		t.Fatal("test database address cannot be parsed")
	}
	a.SetMaxOpenConns(1)
	// no bound of our own: the wait ends with the test's context (the go test timeout)
	if err := a.PingContext(t.Context()); err != nil {
		a.Close()
		t.Fatalf("Postgres for tests does not answer: make test-db (%v)", db.CleanError(err))
	}
	t.Cleanup(func() { a.Close() })
	return a
}

// buildTemplate creates and migrates the template once per test binary. The advisory lock
// serializes test binaries of other packages that start at the same time.
func buildTemplate(a *sql.DB) error {
	ctx := context.Background()
	if _, err := a.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, lockKey); err != nil {
		return err
	}
	defer a.ExecContext(ctx, `SELECT pg_advisory_unlock($1)`, lockKey)

	var exists bool
	if err := a.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname=$1)`, templateName).Scan(&exists); err != nil {
		return err
	}
	if !exists { // named after the migrations' hash, so an existing one is current (Migrate completes a crashed build)
		if _, err := a.ExecContext(ctx, `CREATE DATABASE `+templateName); err != nil {
			return err
		}
	}
	return db.Migrate(ctx, dsnFor(serverDSN(), templateName))
}

func create(t testing.TB, template bool) string {
	t.Helper()
	a := admin(t)
	if template {
		once.Do(func() { onceErr = buildTemplate(a) })
		if onceErr != nil {
			t.Fatalf("test template database: %v", onceErr)
		}
	}
	var b [8]byte
	rand.Read(b[:])
	name := "t_" + hex.EncodeToString(b[:])
	q := `CREATE DATABASE ` + name
	if template {
		q += ` TEMPLATE ` + templateName
	}
	// a template can only be copied when nobody is connected to it (SQLSTATE 55006), and
	// another package's binary may be copying it right now: poll until it is free or the
	// test's context ends
	var err error
	for {
		if _, err = a.ExecContext(t.Context(), q); err == nil || !strings.Contains(err.Error(), "55006") {
			break
		}
		select {
		case <-t.Context().Done():
		case <-time.After(100 * time.Millisecond):
		}
		if t.Context().Err() != nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("create test database: %v", err)
	}
	t.Cleanup(func() {
		c, err := sql.Open("pgx", serverDSN())
		if err != nil {
			return
		}
		defer c.Close()
		c.Exec(fmt.Sprintf(`DROP DATABASE IF EXISTS %s WITH (FORCE)`, name))
	})
	return dsnFor(serverDSN(), name)
}

// New returns the DSN of a fresh, migrated database that is dropped when the test ends.
func New(t testing.TB) string { return create(t, true) }

// NewEmpty returns the DSN of a fresh database without any tables.
func NewEmpty(t testing.TB) string { return create(t, false) }
