package db_test

import (
	"strings"
	"testing"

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
