package store

import (
	"fmt"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
)

// timeoutSettings are the session settings that could end the publish lock's session while
// it waits, builds and uploads.
var timeoutSettings = []string{"idle_session_timeout", "statement_timeout", "lock_timeout"}

func TestThePublishLockSessionHasNoTimeouts(t *testing.T) {
	ctx := t.Context()
	dsn := dbtest.New(t)
	st := storeOn(t, dsn)
	name := text(t, st, `SELECT current_database()`)
	for _, s := range timeoutSettings {
		if _, err := st.db.ExecContext(ctx, fmt.Sprintf(`ALTER DATABASE %q SET %s = '1min'`, name, s)); err != nil {
			t.Fatal(err)
		}
	}
	st = storeOn(t, dsn) // new sessions take the database's settings
	if v := text(t, st, `SHOW idle_session_timeout`); v != "1min" {
		t.Fatalf("a pool session has idle_session_timeout %q", v)
	}
	l, err := st.LockPublish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range timeoutSettings {
		var v string
		if err := l.c.QueryRowContext(ctx, `SHOW `+s).Scan(&v); err != nil {
			t.Fatal(err)
		}
		if v != "0" {
			t.Errorf("the lock's session has %s = %q", s, v)
		}
	}
	if err := l.Held(ctx); err != nil {
		t.Fatalf("held: %v", err)
	}
	var pid int
	if err := l.c.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	l.Release()
	// its settings stay with its session, so the session is closed, not given back to the pool
	for end := time.Now().Add(30 * time.Second); count(t, st, `SELECT count(*) FROM pg_stat_activity WHERE pid = $1`, pid) != 0; {
		if time.Now().After(end) {
			t.Fatal("the lock's session went back to the pool")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := count(t, st, `SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND objid = $1 AND database = (SELECT oid FROM pg_database WHERE datname = current_database())`, lockPublish); n != 0 {
		t.Fatal("the lock is still held")
	}
}

func TestALostPublishLockIsNotHeld(t *testing.T) {
	ctx := t.Context()
	st := newStore(t)
	l, err := st.LockPublish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Release()
	var pid int
	if err := l.c.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if count(t, st, `SELECT count(*) FROM (SELECT pg_terminate_backend($1::int)) x`, pid) != 1 {
		t.Fatal("not terminated")
	}
	if err := l.Held(ctx); err == nil {
		t.Fatal("a lock whose session ended is held")
	}
}

// Postgres stores a bigint advisory key as classid (high 32 bits) and objid (low 32 bits):
// Held must match both halves.
func TestHeldMatchesA64BitKey(t *testing.T) {
	ctx := t.Context()
	st := newStore(t)
	for _, key := range []int64{7050202, 1<<33 + 7, -(1<<33 + 7)} {
		l, taken, err := st.lockSession(ctx, key, true)
		if err != nil || !taken {
			t.Fatalf("key %d: %v %v", key, taken, err)
		}
		if err := l.Held(ctx); err != nil {
			t.Errorf("key %d: held: %v", key, err)
		}
		l.Release()
	}
}
