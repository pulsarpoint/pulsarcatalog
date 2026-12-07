package schedule

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
)

// Backup is the daily database backup: `pg_dump --format=custom` written to
// backups/<YYYY-MM-DD>.dump in the backup bucket. The connection string goes to pg_dump in
// its environment, never on its command line (a command line is visible to every process of
// the machine). A dump that fails is not left in the bucket. Off without a backup bucket.
func (s *Schedules) Backup(ctx context.Context) {
	bk := s.c.BackupBucket
	if bk == nil {
		return
	}
	s.run(ctx, "backup", true, func(ctx context.Context) (string, error) {
		key := "backups/" + s.c.Clock().UTC().Format("2006-01-02") + ".dump"
		wctx, cancel := context.WithCancel(ctx)
		defer cancel()
		env, err := pgEnv(s.c.DatabaseURL) // before the writer: a failure here has nothing to close
		if err != nil {
			return "", err
		}
		w, err := bk.NewWriter(wctx, key, nil)
		if err != nil {
			return "", fmt.Errorf("backup: the bucket does not take %s", key)
		}
		cmd := exec.CommandContext(wctx, s.c.PgDump, "--format=custom")
		cmd.Env = env
		cmd.Stdout = w
		if err := cmd.Run(); err != nil {
			cancel() // the writer's context ends: the object is not committed
			_ = w.Close()
			return "", exitText("pg_dump", err)
		}
		if err := w.Close(); err != nil {
			return "", fmt.Errorf("backup: writing %s to the bucket failed", key)
		}
		return "wrote " + key, nil
	})
}

// pgEnv is the environment pg_dump runs with: the process's own without its PG* settings,
// and the database address as PGHOST, PGPORT, PGUSER, PGPASSWORD and PGDATABASE, and the
// URL's sslmode, sslrootcert, sslcert and sslkey. (libpq does not read a URL from PGDATABASE.)
// The error never quotes the URL.
func pgEnv(dsn string) ([]string, error) {
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return nil, errors.New("backup: the database address is not a postgres:// URL")
	}
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "PG") {
			env = append(env, kv)
		}
	}
	set := func(k, v string) {
		if v != "" {
			env = append(env, k+"="+v)
		}
	}
	set("PGHOST", u.Hostname())
	set("PGPORT", u.Port())
	set("PGUSER", u.User.Username())
	pw, _ := u.User.Password()
	set("PGPASSWORD", pw)
	set("PGDATABASE", strings.TrimPrefix(u.Path, "/"))
	q := u.Query()
	set("PGSSLMODE", q.Get("sslmode"))
	set("PGSSLROOTCERT", q.Get("sslrootcert"))
	set("PGSSLCERT", q.Get("sslcert"))
	set("PGSSLKEY", q.Get("sslkey"))
	return env, nil
}
