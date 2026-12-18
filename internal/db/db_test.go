package db_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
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

func TestALostConnectionNamesNoAddress(t *testing.T) {
	lost := &net.OpError{Op: "read", Net: "tcp",
		Source: &net.TCPAddr{IP: net.IPv4(10, 1, 2, 3), Port: 50123},
		Addr:   &net.TCPAddr{IP: net.IPv4(10, 9, 8, 7), Port: 55443},
		Err:    errors.New("connection reset by peer")}
	for name, in := range map[string]error{
		"wrapped":       fmt.Errorf("failed to receive message: %w", lost),
		"joined":        errors.Join(errors.New("conn closed"), fmt.Errorf("read: %w", lost)),
		"dns":           fmt.Errorf("x: %w", &net.DNSError{Err: "timeout", Name: "db.internal.example", Server: "10.9.8.53:53", IsTimeout: true}),
		"wrapped twice": fmt.Errorf("merge: writing products: %w", db.CleanError(fmt.Errorf("failed: %w", lost))),
	} {
		got := db.CleanError(in)
		if want := "postgres: the connection to the database was lost"; got == nil || !strings.HasSuffix(got.Error(), want) {
			t.Errorf("%s: %v", name, got)
		}
		for e := got; e != nil; e = errors.Unwrap(e) {
			for _, s := range []string{"10.9.8.7", "55443", "10.1.2.3", "50123", "db.internal.example", "10.9.8.53"} {
				if strings.Contains(e.Error(), s) {
					t.Errorf("%s: %q is in %q", name, s, e.Error())
				}
			}
		}
		var oe *net.OpError
		if errors.As(got, &oe) {
			t.Errorf("%s: the result still holds the socket error", name)
		}
	}
}

func TestAContextErrorStaysRecognisable(t *testing.T) {
	lost := &net.OpError{Op: "read", Net: "tcp", Addr: &net.TCPAddr{IP: net.IPv4(10, 9, 8, 7), Port: 55443}, Err: os.ErrDeadlineExceeded}
	for name, c := range map[string]struct {
		in   error
		want error
	}{
		"canceled":                 {fmt.Errorf("query: %w", context.Canceled), context.Canceled},
		"deadline":                 {fmt.Errorf("query: %w", context.DeadlineExceeded), context.DeadlineExceeded},
		"deadline with the socket": {errors.Join(context.DeadlineExceeded, lost), context.DeadlineExceeded},
		"canceled with the socket": {fmt.Errorf("%w: %w", context.Canceled, lost), context.Canceled},
	} {
		got := db.CleanError(c.in)
		if !errors.Is(got, c.want) {
			t.Errorf("%s: %v is not %v", name, got, c.want)
		}
		if strings.Contains(got.Error(), "10.9.8.7") || strings.Contains(got.Error(), "55443") {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// LatestVersion is the version a migrated database records: a restore compares a dump's
// version with it.
func TestLatestVersionIsWhatMigrateRecords(t *testing.T) {
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var v int64
	var dirty bool
	if err := d.QueryRow(`SELECT version, dirty FROM schema_migrations`).Scan(&v, &dirty); err != nil {
		t.Fatal(err)
	}
	if dirty || v != db.LatestVersion() || v < 14 {
		t.Errorf("schema_migrations %d (dirty %v), LatestVersion %d", v, dirty, db.LatestVersion())
	}
}

// The backup settings start as the owner decided (on, every 24 hours, the newest 30 kept),
// one row that cannot take a value below 1.
func TestBackupSettingsStartWithTheDefaults(t *testing.T) {
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	var enabled bool
	var every, keep int
	if err := d.QueryRow(`SELECT enabled, every_hours, keep FROM backup_settings`).Scan(&enabled, &every, &keep); err != nil {
		t.Fatal(err)
	}
	if !enabled || every != 24 || keep != 30 {
		t.Errorf("defaults %v %d %d", enabled, every, keep)
	}
	for _, q := range []string{`UPDATE backup_settings SET every_hours = 0`, `UPDATE backup_settings SET keep = 0`, `INSERT INTO backup_settings (enabled) VALUES (true)`} {
		if _, err := d.Exec(q); err == nil {
			t.Errorf("%s: accepted", q)
		}
	}
	if _, err := d.Exec(`INSERT INTO restores (restored_from, restored_at, restored_by, previous_database) VALUES ('x.dump', now(), 'owner', 'pc_before_x')`); err != nil {
		t.Errorf("restores: %v", err)
	}
}

// 0022 goes down and up again on an empty database (the down turns the source's name back).
func TestTheCustomSourceMigrationGoesDownAndUp(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateTo(t.Context(), dsn, 21); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
}

// 0023 counts the icons of the newest version, whose list is kept (published_icons); an older
// version's list was not kept, so its counts stay NULL ("not counted").
func TestTheIconCountsMigrationCountsTheNewestVersion(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	if err := db.MigrateTo(t.Context(), dsn, 22); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	for _, q := range []string{
		`INSERT INTO published_versions (version, content_sha256, file_sha256, bytes, created_at, report) VALUES
			(1, 'c', 'f', 1, now(), '{}'), (2, 'c', 'f', 1, now(), '{}')`,
		`INSERT INTO published_file (version, file, sha256, bytes) VALUES (2, '\x00', 'f', 1)`,
		`INSERT INTO icon_blobs (sha256, bytes, content_type, data) VALUES ('` + a + `', 1, 'image/png', '\x00'), ('` + b + `', 1, 'image/png', '\x01')`,
		`INSERT INTO published_icons (version, kind, name, sha256, bytes, content_type) VALUES
			(2, 'product', 'A.png', '` + a + `', 1, 'image/png'), (2, 'product', 'C.png', '` + a + `', 1, 'image/png'),
			(2, 'vendor', 'acme.png', '` + a + `', 1, 'image/png'), (2, 'vendor', 'beta.png', '` + b + `', 1, 'image/png')`,
	} {
		if _, err := d.ExecContext(t.Context(), q); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := d.QueryRowContext(t.Context(), `SELECT string_agg(version || ':' || COALESCE(icon_names_product::text, 'null') || ',' ||
		COALESCE(icon_names_vendor::text, 'null') || ',' || COALESCE(icon_files::text, 'null'), ' ' ORDER BY version) FROM published_versions`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "1:null,null,null 2:2,2,2" {
		t.Errorf("counts %q", got)
	}
}

// 0028 starts each list read before it as checked at its last import (the last change is a
// time it was read well), so a CVE's page does not say "never" for KEV after the upgrade; the
// CVE list stays unchecked: its records carry no SSVC until they are read again.
func TestTheExploitsMigrationChecksTheListsReadBefore(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	if err := db.MigrateTo(t.Context(), dsn, 27); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.ExecContext(t.Context(), `INSERT INTO sec_feeds (name, version, imported_at) VALUES
		('kev', 'k1', '2026-12-01T10:00:00.123Z'), ('eol', 'e1', '2026-12-02T11:00:00Z'), ('cvelist', 'c1', '2026-12-03T12:00:00Z')`); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := d.QueryRowContext(t.Context(), `SELECT string_agg(name || ':' || (checked_at IS NOT DISTINCT FROM imported_at) || ':' ||
		(checked_at IS NULL), ' ' ORDER BY name) FROM sec_feeds`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "cvelist:false:true eol:true:false kev:true:false" {
		t.Errorf("checked: %q", got)
	}
}

// 0029 seeds the two sources; going down removes its tables and the import runs it recorded,
// and up again brings the seeds back.
func TestTheNucleiMigrationGoesDownAndUp(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.ExecContext(t.Context(), `INSERT INTO schedule_runs (name) VALUES ('nuclei-source-1'), ('backup')`); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateTo(t.Context(), dsn, 28); err != nil {
		t.Fatal(err)
	}
	var runs string
	var tables int
	if err := d.QueryRowContext(t.Context(), `SELECT string_agg(name, ' ') FROM schedule_runs`).Scan(&runs); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_tables WHERE tablename LIKE '%nuclei%'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if runs != "backup" || tables != 0 {
		t.Errorf("after down: runs %q, nuclei tables %d", runs, tables)
	}
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := d.QueryRowContext(t.Context(), `SELECT string_agg(slug || ':' || name, ' ' ORDER BY id) FROM nuclei_sources`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "official:Official wordpress:WordPress (Wordfence)" {
		t.Errorf("sources %q", got)
	}
	// the import's staging tables: sec_ (a backup leaves their rows out) and unlogged
	if err := d.QueryRowContext(t.Context(), `SELECT string_agg(relname || ':' || relpersistence::text, ' ' ORDER BY relname) FROM pg_class
		WHERE relkind = 'r' AND relname LIKE 'sec_nuclei_staged_%'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != "sec_nuclei_staged_contents:u sec_nuclei_staged_files:u sec_nuclei_staged_templates:u" {
		t.Errorf("staging tables %q", got)
	}
}

// 0033: a target that was off pushed nothing, so its templates and its security data go off with
// it; what was on stays on, and nothing starts being pushed because of the upgrade.
func TestTheUpgradeSwitchesOffWhatWasNotPushed(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	if err := db.MigrateTo(t.Context(), dsn, 32); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.ExecContext(t.Context(), `INSERT INTO publish_targets (name, endpoint, endpoint_key, region, bucket, prefix, access_key, secret_key,
			enabled, nuclei, security, updated_by, updated_at) VALUES
		('a', 'https://s3.example', 'k', 'auto', 'a', '', '\x00', '\x00', false, true, true, 'o', now()),
		('b', 'https://s3.example', 'k', 'auto', 'b', '', '\x00', '\x00', true, true, false, 'o', now()),
		('c', 'https://s3.example', 'k', 'auto', 'c', '', '\x00', '\x00', false, false, false, 'o', now())`); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateTo(t.Context(), dsn, 33); err != nil {
		t.Fatal(err)
	}
	var got string
	if err := d.QueryRowContext(t.Context(), `SELECT string_agg(name || ':' || enabled || ',' || nuclei || ',' || security, ' ' ORDER BY name)
		FROM publish_targets`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if want := "a:false,false,false b:true,true,false c:false,false,false"; got != want {
		t.Errorf("switches %q, want %q", got, want)
	}
}

// 0034: a location always takes all three, so the three switch columns go; going down brings
// them back as true (every location then takes all three, as it did when it was removed).
func TestTheUpgradeDropsTheSwitches(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	if err := db.MigrateTo(t.Context(), dsn, 33); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	columns := func() string {
		t.Helper()
		var got string
		if err := d.QueryRowContext(t.Context(), `SELECT coalesce(string_agg(column_name, ' ' ORDER BY column_name), '') FROM information_schema.columns
			WHERE table_name = 'publish_targets' AND column_name IN ('enabled', 'nuclei', 'security')`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := columns(); got != "enabled nuclei security" {
		t.Fatalf("at 33: %q", got)
	}
	if _, err := d.ExecContext(t.Context(), `INSERT INTO publish_targets (name, endpoint, endpoint_key, region, bucket, prefix, access_key, secret_key,
			enabled, nuclei, security, updated_by, updated_at) VALUES
		('a', 'https://s3.example', 'k', 'auto', 'a', '', '\x00', '\x00', false, false, false, 'o', now())`); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	if got := columns(); got != "" {
		t.Errorf("after up: %q", got)
	}
	var n int
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM publish_targets`).Scan(&n); err != nil || n != 1 {
		t.Errorf("the location is kept: %d %v", n, err)
	}
	if err := db.MigrateTo(t.Context(), dsn, 33); err != nil {
		t.Fatal(err)
	}
	if got := columns(); got != "enabled nuclei security" {
		t.Errorf("after down: %q", got)
	}
	var on string
	if err := d.QueryRowContext(t.Context(), `SELECT enabled || ',' || nuclei || ',' || security FROM publish_targets`).Scan(&on); err != nil || on != "true,true,true" {
		t.Errorf("after down the location takes all three: %q %v", on, err)
	}
}

// 0035: the tasks table is there after up, refuses a kind or a status it does not know, and
// goes with a down.
func TestTheTasksMigrationGoesDownAndUp(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	tables := func() int {
		t.Helper()
		var n int
		if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_tables WHERE tablename = 'tasks'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if err := db.MigrateTo(t.Context(), dsn, 34); err != nil {
		t.Fatal(err)
	}
	if n := tables(); n != 0 {
		t.Fatalf("after down: %d tables tasks", n)
	}
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	if n := tables(); n != 1 {
		t.Fatalf("after up: %d tables tasks", n)
	}
	insert := func(kind, status string) error {
		_, err := d.ExecContext(t.Context(), `INSERT INTO tasks (kind, started_by, status, started_at) VALUES ($1, 'o', $2, now())`, kind, status)
		return err
	}
	if err := insert("check", "running"); err != nil {
		t.Fatalf("a good row: %v", err)
	}
	if err := insert("x", "running"); err == nil {
		t.Error("kind x was accepted")
	}
	if err := insert("check", "x"); err == nil {
		t.Error("status x was accepted")
	}
}

// 0036 goes down and up again; the table keeps one row per location and kind and goes with its
// location.
func TestTheTargetChecksMigrationGoesDownAndUp(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.ExecContext(t.Context(), `INSERT INTO publish_targets (name, endpoint, endpoint_key, region, bucket, prefix, access_key, secret_key, updated_by, updated_at)
		VALUES ('a', 'https://s3.example', 'k', 'auto', 'a', '', '\x00', '\x00', 'o', now())`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(t.Context(), `INSERT INTO target_checks (target_id, kind, checked_at, found) SELECT id, 'catalogue', now(), 'none' FROM publish_targets`); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO target_checks (target_id, kind, checked_at, found) SELECT id, 'catalogue', now(), 'none' FROM publish_targets`,
		`INSERT INTO target_checks (target_id, kind, checked_at, found) SELECT id, 'other', now(), 'none' FROM publish_targets`,
		`INSERT INTO target_checks (target_id, kind, checked_at, found) SELECT id, 'security', now(), 'maybe' FROM publish_targets`,
	} {
		if _, err := d.ExecContext(t.Context(), q); err == nil {
			t.Errorf("%s: accepted", q)
		}
	}
	if _, err := d.ExecContext(t.Context(), `DELETE FROM publish_targets`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM target_checks`).Scan(&n); err != nil || n != 0 {
		t.Errorf("checks after the location went: %d, %v", n, err)
	}
	if err := db.MigrateTo(t.Context(), dsn, 34); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_tables WHERE tablename = 'target_checks'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("table after down: %d, %v", n, err)
	}
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM target_checks`).Scan(&n); err != nil || n != 0 {
		t.Errorf("after up: %d, %v", n, err)
	}
}

// 0037 goes down and up again; a preference is one row per user and key, holds a JSON value and
// goes with its user.
func TestTheUserPrefsMigrationGoesDownAndUp(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if _, err := d.ExecContext(t.Context(), `INSERT INTO users (username, password_hash, created_at) VALUES ('ann', 'x', now()), ('bob', 'x', now())`); err != nil {
		t.Fatal(err)
	}
	put := func(user, key, value string) error {
		_, err := d.ExecContext(t.Context(), `INSERT INTO user_prefs (user_id, key, value, updated_at)
			SELECT id, $2, $3::jsonb, now() FROM users WHERE username = $1`, user, key, value)
		return err
	}
	if err := put("ann", "vuln_sort", `{"sort":"epss"}`); err != nil {
		t.Fatal(err)
	}
	if err := put("bob", "vuln_sort", `{"sort":"cve"}`); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{"the same key twice": put("ann", "vuln_sort", `{}`), "an empty key": put("ann", "", `{}`),
		"a value that is no JSON": put("ann", "other", `nope`)} {
		if err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if _, err := d.ExecContext(t.Context(), `DELETE FROM users WHERE username = 'ann'`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM user_prefs`).Scan(&n); err != nil || n != 1 {
		t.Errorf("rows after a user went: %d, %v (want bob's one)", n, err)
	}
	if err := db.MigrateTo(t.Context(), dsn, 36); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_tables WHERE tablename = 'user_prefs'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("table after down: %d, %v", n, err)
	}
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM user_prefs`).Scan(&n); err != nil || n != 0 {
		t.Errorf("after up: %d, %v", n, err)
	}
}

// 0038 goes down and up again; its indexes are speed only, so the rows stay and the five names
// come and go with it.
func TestTheSecurityListIndexesMigrationGoesDownAndUp(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	const names = `'sec_cves_listed', 'sec_nvd_modified', 'sec_nvd_id_prefix', 'sec_epss_id_prefix', 'sec_exploits_id_prefix'`
	count := func() int {
		var n int
		if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM pg_indexes WHERE indexname IN (`+names+`)`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := count(); n != 5 {
		t.Errorf("indexes after up: %d, want 5", n)
	}
	if _, err := d.ExecContext(t.Context(), `INSERT INTO sec_epss (cve_id, score, percentile) VALUES ('CVE-2025-0001', 0.5, 0.9)`); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateTo(t.Context(), dsn, 37); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Errorf("indexes after down: %d, want 0", n)
	}
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM sec_epss`).Scan(&rows); err != nil || rows != 1 {
		t.Errorf("rows after up: %d, %v", rows, err)
	}
	if n := count(); n != 5 {
		t.Errorf("indexes after up again: %d, want 5", n)
	}
}

// 0039: a product's CPE name carries its part. Up keeps the names of part a; two names with the
// same vendor and product but another part are two rows; going down drops the names of another
// part and the product's pair, and the views join on part a again.
func TestTheCPEPartMigrationGoesDownAndUp(t *testing.T) {
	dsn := dbtest.NewEmpty(t)
	if err := db.MigrateTo(t.Context(), dsn, 38); err != nil {
		t.Fatal(err)
	}
	d, err := db.Open(t.Context(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	exec := func(q string) {
		t.Helper()
		if _, err := d.ExecContext(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`INSERT INTO products (key, identity_key, name, name_from, cpe_vendor, cpe_product, first_seen) VALUES
		('p1', 'norm:p1', 'P1', 'product', 'canonical', 'ubuntu_linux', now()),
		('p2', 'norm:p2', 'P2', 'product', '', '', now())`)
	exec(`INSERT INTO product_cpes (cpe_vendor, cpe_product, product_key, source) VALUES ('canonical', 'ubuntu_linux', 'p1', 'local')`)
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
	one := func(q string) string {
		t.Helper()
		var got string
		if err := d.QueryRowContext(t.Context(), q).Scan(&got); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		return got
	}
	if got := one(`SELECT cpe_part FROM product_cpes`); got != "a" {
		t.Fatalf("after up the name has part %q", got)
	}
	exec(`INSERT INTO product_cpes (cpe_part, cpe_vendor, cpe_product, product_key, source) VALUES ('o', 'canonical', 'ubuntu_linux', 'p2', 'local')`)
	exec(`UPDATE products SET cpe_part = 'o', cpe_vendor = 'canonical', cpe_product = 'ubuntu_linux' WHERE key = 'p2'`)
	if _, err := d.ExecContext(t.Context(), `INSERT INTO product_cpes (cpe_part, cpe_vendor, cpe_product, product_key, source) VALUES ('a', 'canonical', 'ubuntu_linux', 'p2', 'local')`); err == nil {
		t.Error("the same a: name has two owners")
	}
	if _, err := d.ExecContext(t.Context(), `INSERT INTO product_cpes (cpe_part, cpe_vendor, cpe_product, product_key, source) VALUES ('x', 'v', 'p', 'p2', 'local')`); err == nil {
		t.Error("a part x is accepted")
	}
	if err := db.MigrateTo(t.Context(), dsn, 38); err != nil {
		t.Fatal(err)
	}
	if got := one(`SELECT string_agg(product_key || ':' || cpe_vendor, ' ') FROM product_cpes`); got != "p1:canonical" {
		t.Errorf("after down: %q", got)
	}
	if got := one(`SELECT string_agg(key || '=' || cpe_vendor || '/' || cpe_product, ' ' ORDER BY key) FROM products`); got != "p1=canonical/ubuntu_linux p2=/" {
		t.Errorf("after down the products: %q", got)
	}
	if got := one(`SELECT count(*) FROM information_schema.columns WHERE column_name = 'cpe_part'`); got != "0" {
		t.Errorf("after down %s cpe_part columns", got)
	}
	if got := one(`SELECT count(*) FROM pg_views WHERE viewname IN ('sec_product_cves', 'sec_product_eol')`); got != "2" {
		t.Errorf("after down %s views", got)
	}
	if err := db.Migrate(t.Context(), dsn); err != nil {
		t.Fatal(err)
	}
}
