package schedule

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// The kinds of dump, the last part of its name.
const (
	KindScheduled     = "scheduled"
	KindManual        = "manual"
	KindBeforeRestore = "before-restore"
)

// A dump is `pg_dump --format=custom` named <prefix><YYYYMMDD>T<HHMMSS>Z-<kind>.dump (UTC).
// The name carries everything the list shows, so the list is read from the bucket alone.
const nameTime = "20060102T150405Z"

var dumpRule = regexp.MustCompile(`^([0-9]{8}T[0-9]{6}Z)-(` + KindScheduled + `|` + KindManual + `|` + KindBeforeRestore + `)\.dump$`)

// Dump is a dump in the bucket. Name is without the prefix: the prefix is a setting, and
// settings are never shown.
type Dump struct {
	Name  string
	Kind  string
	At    time.Time
	Bytes int64
}

// parseDump reads a name (without the prefix); ok is false for a name not of the pattern.
func parseDump(name string) (Dump, bool) {
	m := dumpRule.FindStringSubmatch(name)
	if m == nil {
		return Dump{}, false
	}
	at, err := time.Parse(nameTime, m[1])
	if err != nil {
		return Dump{}, false
	}
	return Dump{Name: name, Kind: m[2], At: at}, true
}

func dumpName(at time.Time, kind string) string {
	return at.UTC().Format(nameTime) + "-" + kind + ".dump"
}

// The backup's errors that are answers rather than failures.
var (
	ErrBusy          = errors.New("a backup or a restore is running")
	ErrNotConfigured = errors.New("the backup bucket is not set (PC_BACKUP_S3_*)")
)

// ErrBlocked is wrapped by the refusal of a backup or a restore whose bucket may not be used
// now (Config.BackupBlocked); the error's text says why.
var ErrBlocked = errors.New("the backup is off")

// blocked asks Config.BackupBlocked; an error reading it blocks too (with that reason).
func (s *Schedules) blocked(ctx context.Context) error {
	if s.c.BackupBlocked == nil {
		return nil
	}
	reason, err := s.c.BackupBlocked(ctx)
	switch {
	case err != nil:
		return fmt.Errorf("%w: whether its bucket is a publish target's could not be read: %v", ErrBlocked, err)
	case reason != "":
		return fmt.Errorf("%w: %s", ErrBlocked, reason)
	}
	return nil
}

// BackupConfigured says whether the backup has a bucket.
func (s *Schedules) BackupConfigured() bool { return s.c.BackupBucket != nil }

// bucketError is what a bucket's failure says: what was done and the error's class. The
// store's own text is dropped: an S3 client's quotes the request's address (endpoint and
// bucket), and may quote a key.
func bucketError(what string, err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("backup: %s: cancelled", what)
	}
	return fmt.Errorf("backup: %s failed (%s)", what, gcerrors.Code(err))
}

// Dumps lists the dumps of the bucket's prefix, newest first. Objects of another name or
// deeper than the prefix are not dumps.
func (s *Schedules) Dumps(ctx context.Context) ([]Dump, error) {
	bk := s.c.BackupBucket
	if bk == nil {
		return nil, ErrNotConfigured
	}
	out := []Dump{}
	it := bk.List(&blob.ListOptions{Prefix: s.c.BackupPrefix})
	for {
		o, err := it.Next(ctx)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, bucketError("listing the dumps", err)
		}
		if d, ok := parseDump(strings.TrimPrefix(o.Key, s.c.BackupPrefix)); ok && !o.IsDir {
			d.Bytes = o.Size
			out = append(out, d)
		}
	}
	slices.SortFunc(out, func(a, b Dump) int { return cmp.Or(b.At.Compare(a.At), strings.Compare(b.Name, a.Name)) })
	return out, nil
}

// Backup is the scheduled backup of serve's tick: off without a bucket or when the settings
// say so; due when the last start (a manual backup's too) is every_hours old, and at the next
// tick after a run that failed or never finished.
func (s *Schedules) Backup(ctx context.Context) {
	if s.c.BackupBucket == nil {
		return
	}
	if s.blocked(ctx) != nil {
		return // the page says why; the next tick asks again
	}
	set, err := s.c.Store.BackupSettings(ctx)
	if err != nil {
		s.c.Logf("schedule backup: reading its settings: %v", err)
		return
	}
	if !set.Enabled {
		return
	}
	s.run(ctx, "backup", hours(set.EveryHours), func(ctx context.Context) (string, error) {
		return s.backup(ctx, KindScheduled, set.Keep)
	})
}

// hours is n hours; a number too large for a Duration is the largest Duration (never due).
func hours(n int32) time.Duration {
	if int64(n) > math.MaxInt64/int64(time.Hour) {
		return math.MaxInt64
	}
	return time.Duration(n) * time.Hour
}

// StartBackup is "back up now": it takes the backup lock (ErrBusy when a backup or a restore
// holds it) and records the start, and returns the work, which the caller runs in the
// background; the work records the end and releases the lock.
func (s *Schedules) StartBackup(ctx context.Context) (func(), error) {
	if s.c.BackupBucket == nil {
		return nil, ErrNotConfigured
	}
	if err := s.blocked(ctx); err != nil {
		return nil, err
	}
	l, err := s.begin(ctx, "backup")
	if err != nil {
		return nil, err
	}
	return func() {
		defer l.Release()
		result := ""
		set, err := s.c.Store.BackupSettings(ctx)
		if err == nil {
			result, err = s.backup(ctx, KindManual, set.Keep)
		}
		s.finished(ctx, "backup", result, err)
	}, nil
}

// begin takes the backup lock without waiting and records the start of the run name.
func (s *Schedules) begin(ctx context.Context, name string) (*store.SessionLock, error) {
	l, taken, err := s.c.Store.TryLockSchedule(ctx, "backup")
	if err != nil {
		return nil, err
	}
	if !taken {
		return nil, ErrBusy
	}
	if err := s.c.Store.ScheduleStarted(ctx, name, s.c.Clock()); err != nil {
		l.Release()
		return nil, err
	}
	return l, nil
}

// backup is the run "backup": it writes a dump of the kind and then removes all but the
// newest keep dumps (never the one it wrote). It says what it did.
func (s *Schedules) backup(ctx context.Context, kind string, keep int32) (string, error) {
	if err := s.c.Store.ScheduleStep(ctx, "backup", "writing the dump"); err != nil {
		s.c.Logf("schedule backup: recording its step: %v", err)
	}
	name, err := s.dump(ctx, kind)
	if err != nil {
		return "", err
	}
	result := "wrote " + name
	n, err := s.prune(ctx, keep, name)
	if n > 0 {
		result += fmt.Sprintf("; removed %d older", n)
	}
	if err != nil {
		return result, fmt.Errorf("the dump is written; %w", err)
	}
	return result, nil
}

// dump writes `pg_dump --format=custom` of the database into the bucket and returns its name.
// The connection string goes to pg_dump in its environment, never on its command line (a
// command line is visible to every process of the machine). A dump that fails is not left in
// the bucket. A name that exists (two dumps of a kind in one second) is not written over.
func (s *Schedules) dump(ctx context.Context, kind string) (string, error) {
	bk := s.c.BackupBucket
	name := dumpName(s.c.Clock(), kind)
	key := s.c.BackupPrefix + name
	env, err := pgEnv(s.c.DatabaseURL) // before the writer: a failure here has nothing to close
	if err != nil {
		return "", err
	}
	switch there, err := bk.Exists(ctx, key); {
	case err != nil:
		return "", bucketError("looking for "+name, err)
	case there:
		return "", fmt.Errorf("backup: %s exists already; try again in a second", name)
	}
	wctx, cancel := context.WithCancel(ctx)
	defer cancel()
	w, err := bk.NewWriter(wctx, key, &blob.WriterOptions{ContentType: "application/octet-stream"})
	if err != nil {
		return "", bucketError("writing "+name, err)
	}
	// the rows of the sec_ tables are left out: they are the public lists the feeds bring back
	// (sec_* is strictly reserved for re-importable public feed tables, never human-curated
	// state); after a restore they are empty and the next tick imports them. Measured on
	// 2026-12-10 with all five lists imported: the dump is 40,835,932 bytes with the rows left
	// out and 187,781,321 bytes with them (the database without the lists: 40,817,898).
	cmd := exec.CommandContext(wctx, s.c.PgDump, "--format=custom", "--exclude-table-data=sec_*")
	cmd.Env = env
	cmd.Stdout = w
	if err := cmd.Run(); err != nil {
		cancel() // the writer's context ends: the object is not committed
		_ = w.Close()
		return "", exitText("pg_dump", err)
	}
	if err := w.Close(); err != nil {
		return "", bucketError("writing "+name, err)
	}
	return name, nil
}

// prune deletes every dump of the prefix but the newest keep (all kinds count) and the ones
// named in protect (the dump just written, which a name stamped later must not push out, and
// the dump a restore is about to read). It never touches an object whose name is not a
// dump's. It says how many it deleted.
func (s *Schedules) prune(ctx context.Context, keep int32, protect ...string) (int, error) {
	dumps, err := s.Dumps(ctx)
	if err != nil {
		return 0, err
	}
	n := 0
	for i, d := range dumps {
		if i < int(keep) || slices.Contains(protect, d.Name) {
			continue
		}
		if err := s.c.BackupBucket.Delete(ctx, s.c.BackupPrefix+d.Name); err != nil {
			return n, bucketError("removing "+d.Name, err)
		}
		n++
	}
	return n, nil
}

// pgEnv is the environment pg_dump and pg_restore run with: the process's own without its PG*
// settings, and the database address as PGHOST, PGPORT, PGUSER, PGPASSWORD and PGDATABASE,
// and the URL's sslmode, sslrootcert, sslcert and sslkey. (libpq does not read a URL from
// PGDATABASE.) The error never quotes the URL.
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
