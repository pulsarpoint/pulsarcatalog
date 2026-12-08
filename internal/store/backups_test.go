package store_test

import (
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func newStoreAndDB(t *testing.T) (*store.Store, *sql.DB) {
	t.Helper()
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return store.New(d), d
}

func TestBackupSettingsAreSavedAndRead(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	got, err := st.BackupSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got != (store.BackupSettings{Enabled: true, EveryHours: 24, Keep: 30}) {
		t.Fatalf("defaults %+v", got)
	}
	want := store.BackupSettings{Enabled: false, EveryHours: 6, Keep: 3, UpdatedBy: "owner", UpdatedAt: at}
	if err := st.SaveBackupSettings(ctx, want); err != nil {
		t.Fatal(err)
	}
	if got, err = st.BackupSettings(ctx); err != nil || !got.UpdatedAt.Equal(at) {
		t.Fatalf("%+v %v", got, err)
	}
	got.UpdatedAt = at
	if got != want {
		t.Errorf("saved %+v, read %+v", want, got)
	}
	for _, bad := range []store.BackupSettings{{EveryHours: 0, Keep: 1}, {EveryHours: 1, Keep: 0}} {
		if err := st.SaveBackupSettings(ctx, bad); !errors.Is(err, store.ErrBadSettings) {
			t.Errorf("%+v: %v", bad, err)
		}
	}
}

func TestTheNewestRestoreIsRead(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if _, ok, err := st.NewestRestore(ctx); ok || err != nil {
		t.Fatalf("no restore yet: %v %v", ok, err)
	}
	for i, from := range []string{"a.dump", "b.dump"} {
		if err := st.InsertRestore(ctx, store.Restore{RestoredFrom: from, RestoredAt: at.Add(time.Duration(i) * time.Hour), RestoredBy: "owner", PreviousDatabase: "pc_before_" + from}); err != nil {
			t.Fatal(err)
		}
	}
	r, ok, err := st.NewestRestore(ctx)
	if err != nil || !ok || r.RestoredFrom != "b.dump" || r.PreviousDatabase != "pc_before_b.dump" || r.RestoredBy != "owner" || !r.RestoredAt.Equal(at.Add(time.Hour)) {
		t.Errorf("%+v %v %v", r, ok, err)
	}
}

func TestAScheduleRunIsWrittenWholeAndItsStepRecorded(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if err := st.ScheduleStarted(ctx, "restore", at); err != nil {
		t.Fatal(err)
	}
	if err := st.ScheduleStep(ctx, "restore", "downloading the dump"); err != nil {
		t.Fatal(err)
	}
	r, _, err := st.ScheduleRun(ctx, "restore")
	if err != nil || r.LastResult != "downloading the dump" || !r.LastFinished.IsZero() {
		t.Fatalf("%+v %v", r, err)
	}
	want := store.ScheduleRun{Name: "backup", LastStarted: at, LastFinished: at.Add(time.Minute), LastResult: "wrote x.dump"}
	if err := st.SetScheduleRun(ctx, want); err != nil {
		t.Fatal(err)
	}
	got, _, err := st.ScheduleRun(ctx, "backup")
	if err != nil || got.LastResult != want.LastResult || !got.LastStarted.Equal(at) || !got.LastFinished.Equal(at.Add(time.Minute)) || got.LastError != "" {
		t.Errorf("%+v %v", got, err)
	}
	// a run never finished stays so
	if err := st.SetScheduleRun(ctx, store.ScheduleRun{Name: "backup", LastStarted: at}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ = st.ScheduleRun(ctx, "backup"); !got.LastFinished.IsZero() {
		t.Errorf("finished %v", got.LastFinished)
	}
	if err := st.DeleteScheduleRun(ctx, "backup"); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := st.ScheduleRun(ctx, "backup"); ok || err != nil {
		t.Errorf("deleted: %v %v", ok, err)
	}
}

func TestTheBackupLockIsSeenFromAnotherSession(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if held, err := st.ScheduleLockHeld(ctx, "backup"); err != nil || held {
		t.Fatalf("before: %v %v", held, err)
	}
	l, taken, err := st.TryLockSchedule(ctx, "backup")
	if err != nil || !taken {
		t.Fatalf("%v %v", taken, err)
	}
	if held, err := st.ScheduleLockHeld(ctx, "backup"); err != nil || !held {
		t.Errorf("while held: %v %v", held, err)
	}
	if held, _ := st.ScheduleLockHeld(ctx, "registry"); held {
		t.Error("another schedule's lock is seen as held")
	}
	l.Release()
	if held, err := st.ScheduleLockHeld(ctx, "backup"); err != nil || held {
		t.Errorf("after: %v %v", held, err)
	}
}

func TestSessionsAreAllDeleted(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if err := st.AddUser(ctx, "owner", "h", at); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateSession(ctx, "tok", "owner", at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteAllSessions(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := st.SessionUser(ctx, "tok", at); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the session is still there: %v", err)
	}
}

// Only the databases this test created are touched: they are named after its own database.
func TestOldDatabasesAreThisDatabasesBeforeCopies(t *testing.T) {
	st, d := newStoreAndDB(t)
	ctx := t.Context()
	live, err := st.DatabaseName(ctx)
	if err != nil {
		t.Fatal(err)
	}
	older, newer := store.BeforeName(live, at), store.BeforeName(live, at.Add(24*time.Hour))
	if older != live+"_before_20261206t100000" {
		t.Fatalf("before name %q", older)
	}
	if r := store.RestoreName(live, at); r != live+"_restore_20261206t100000" {
		t.Fatalf("restore name %q", r)
	}
	made := []string{older, newer, store.RestoreName(live, at), live + "_beforex"}
	for _, n := range made {
		if _, err := d.ExecContext(ctx, `CREATE DATABASE `+pgx.Identifier{n}.Sanitize()); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, n := range made {
			d.Exec(fmt.Sprintf(`DROP DATABASE IF EXISTS %s WITH (FORCE)`, pgx.Identifier{n}.Sanitize()))
		}
	})
	list, more, err := st.OldDatabases(ctx, 1)
	if err != nil || more || len(list) != 2 || list[0].Name != newer || list[1].Name != older || list[0].Bytes <= 0 {
		t.Fatalf("%+v %v %v", list, more, err)
	}
	for _, n := range []string{live, store.RestoreName(live, at), live + "_beforex", "postgres", "other_before_20261206t100000"} {
		if err := st.DropOldDatabase(ctx, n); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("drop %q: %v", n, err)
		}
	}
	if err := st.DropOldDatabase(ctx, older); err != nil {
		t.Fatal(err)
	}
	if list, _, _ = st.OldDatabases(ctx, 1); len(list) != 1 || list[0].Name != newer {
		t.Errorf("after the drop: %+v", list)
	}
	if err := st.DropOldDatabase(ctx, older); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("dropped twice: %v", err)
	}
}

// A run that starts does not show the result of the run before it.
func TestAStartClearsThePreviousResult(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if err := st.SetScheduleRun(ctx, store.ScheduleRun{Name: "backup", LastStarted: at, LastFinished: at.Add(time.Minute), LastResult: "wrote old.dump"}); err != nil {
		t.Fatal(err)
	}
	if err := st.ScheduleStarted(ctx, "backup", at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if r, _, _ := st.ScheduleRun(ctx, "backup"); r.LastResult != "" {
		t.Errorf("a started run shows %q", r.LastResult)
	}
}
