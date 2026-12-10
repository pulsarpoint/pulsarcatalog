package schedule

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gocloud.dev/blob/memblob"
)

func TestPgEnvCarriesTheAddressWithoutAURL(t *testing.T) {
	t.Setenv("PGHOST", "elsewhere")
	env, err := pgEnv("postgres://u:p%40ss@db.example:5433/cat?sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		got[k] = v
	}
	want := map[string]string{"PGHOST": "db.example", "PGPORT": "5433", "PGUSER": "u", "PGPASSWORD": "p@ss", "PGDATABASE": "cat", "PGSSLMODE": "require"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if _, err := pgEnv("host=x dbname=y password=secret"); err == nil || strings.Contains(err.Error(), "secret") {
		t.Errorf("a key/value setting: %v", err)
	}
}

func TestTheDumpLeavesTheSecurityRowsOut(t *testing.T) {
	dir := t.TempDir()
	args := filepath.Join(dir, "args")
	pgDump := filepath.Join(dir, "pg_dump")
	script := fmt.Sprintf("#!/bin/sh\nfor a in \"$@\"; do echo \"$a\" >> %q; done\nprintf 'PGDMP-fake'\n", args)
	if err := os.WriteFile(pgDump, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	bk := memblob.OpenBucket(nil)
	t.Cleanup(func() { bk.Close() })
	s := New(Config{BackupBucket: bk, DatabaseURL: "postgres://u@db.example/cat", PgDump: pgDump,
		Clock: func() time.Time { return time.Date(2026, 12, 10, 3, 0, 0, 0, time.UTC) }})
	if _, err := s.dump(t.Context(), KindManual); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(args)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Split(strings.TrimSpace(string(raw)), "\n"); !slices.Contains(got, "--exclude-table-data=sec_*") {
		t.Errorf("pg_dump ran with %q", got)
	}
}
