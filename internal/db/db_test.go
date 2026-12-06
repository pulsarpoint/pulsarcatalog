package db_test

import (
	"context"
	"fmt"
	"net/url"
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

// A database setting that cannot be read, a URL pgx cannot parse or a setting that is not a
// URL at all, is named by no part of it.
func TestAnUnreadableAddressIsNotRepeated(t *testing.T) {
	for _, dsn := range []string{
		"postgres://secretuser:secretpw@secrethost:badport/secretdb",
		"host=secrethost user=secretuser password=secret:pw dbname=secretdb",
	} {
		_, openErr := db.Open(t.Context(), dsn)
		migrateErr := db.Migrate(t.Context(), dsn)
		for name, err := range map[string]error{"Open": openErr, "Migrate": migrateErr} {
			if err == nil {
				t.Errorf("%s(%s): no error", name, dsn)
				continue
			}
			for _, s := range []string{"secrethost", "secretuser", "secret:pw", "secretpw", "secretdb", "badport", "password"} {
				if strings.Contains(err.Error(), s) {
					t.Errorf("%s: the error names %q: %v", name, s, err)
				}
			}
			if strings.Count(err.Error(), "postgres:") > 1 {
				t.Errorf("%s: a doubled prefix: %v", name, err)
			}
		}
	}
}

// A key/value setting for a server that answers: pgx would read it, but it is not a URL, so
// it is refused before anything is tried and its text is never repeated.
func TestAKeyValueSettingIsRefused(t *testing.T) {
	u, err := url.Parse(dbtest.NewEmpty(t))
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := u.User.Password()
	kv := fmt.Sprintf("host=%s port=%s user=%s password=%s dbname=%s sslmode=disable application_name=secret:pw",
		u.Hostname(), u.Port(), u.User.Username(), pw, strings.TrimPrefix(u.Path, "/"))
	_, openErr := db.Open(t.Context(), kv)
	migrateErr := db.Migrate(t.Context(), kv)
	for name, err := range map[string]error{"Open": openErr, "Migrate": migrateErr} {
		if err == nil || !strings.Contains(err.Error(), "the database address cannot be read") {
			t.Errorf("%s: %v", name, err)
			continue
		}
		for _, s := range []string{"secret", "password", "host=", u.Hostname(), strings.TrimPrefix(u.Path, "/")} {
			if strings.Contains(err.Error(), s) {
				t.Errorf("%s: the error names %q: %v", name, s, err)
			}
		}
	}
}

// A URL pgx reads (two hosts) and golang-migrate cannot open: the open step's own text,
// which quotes the URL, is never returned.
func TestAMigrateOpenFailureIsAFixedPhrase(t *testing.T) {
	u, err := url.Parse(dbtest.NewEmpty(t))
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := u.User.Password()
	two := fmt.Sprintf("postgres://%s:%s@%s,%s%s?sslmode=disable", u.User.Username(), pw, u.Host, u.Host, u.Path)
	err = db.Migrate(t.Context(), two)
	if err == nil || err.Error() != "migrate: the database could not be opened" {
		t.Fatalf("err = %v", err)
	}
}
