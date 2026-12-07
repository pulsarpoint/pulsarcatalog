package schedule

import (
	"strings"
	"testing"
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
