package db_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
)

func TestMigrateGivesTheBaseTables(t *testing.T) {
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	for _, table := range []string{"imports", "source_records", "users", "sessions"} {
		var n int
		if err := d.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_name = $1`, table).Scan(&n); err != nil || n != 1 {
			t.Errorf("table %s: %d (%v)", table, n, err)
		}
	}
}

func TestOpenWorksInUTC(t *testing.T) {
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var tz string
	if err := d.QueryRow(`SHOW TimeZone`).Scan(&tz); err != nil || tz != "UTC" {
		t.Errorf("time zone %q (%v)", tz, err)
	}
}

func TestOpenErrorNamesNoAddress(t *testing.T) {
	_, err := db.Open(t.Context(), "postgres://secretuser:secretpw@127.0.0.1:1/nodb?sslmode=disable&connect_timeout=1")
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, s := range []string{"secretuser", "secretpw", "127.0.0.1"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error leaks %q: %v", s, err)
		}
	}
}

func TestMigrateErrorNamesNoAddress(t *testing.T) {
	err := db.Migrate(t.Context(), "postgres://secretuser:secretpw@127.0.0.1:1/nodb?sslmode=disable&connect_timeout=1")
	if err == nil {
		t.Fatal("expected an error")
	}
	for _, s := range []string{"secretuser", "secretpw", "127.0.0.1"} {
		if strings.Contains(err.Error(), s) {
			t.Errorf("error leaks %q: %v", s, err)
		}
	}
}

func TestMigrateTwiceIsNoChange(t *testing.T) {
	dsn := dbtest.New(t)
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateConcurrentStarts(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	errs := make(chan error, 2)
	for range 2 {
		go func() { errs <- db.Migrate(t.Context(), dsn) }()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Errorf("Migrate: %v", err)
		}
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM information_schema.tables WHERE table_name = 'imports'`).Scan(&n); err != nil || n != 1 {
		t.Errorf("imports tables: %d (%v)", n, err)
	}
}

func TestMigrateCancelledContext(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	done := make(chan error, 1)
	go func() { done <- db.Migrate(ctx, dsn) }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("expected an error")
		}
	case <-time.After(30 * time.Second): // only to fail instead of hanging the test run
		t.Fatal("Migrate hangs on a cancelled context")
	}
}

// A database address pgx cannot parse is named by no part of it.
func TestAnUnreadableAddressIsNotRepeated(t *testing.T) {
	const dsn = "postgres://secretuser:secretpw@secrethost:badport/secretdb"
	_, openErr := db.Open(t.Context(), dsn)
	migrateErr := db.Migrate(t.Context(), dsn)
	for name, err := range map[string]error{"Open": openErr, "Migrate": migrateErr} {
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		for _, s := range []string{"secretuser", "secretpw", "secrethost", "secretdb", "badport"} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: the error names %q: %v", name, s, err)
			}
		}
	}
}
