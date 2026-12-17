package store_test

import (
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

var checkAt = time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)

func addTarget(t *testing.T, st *store.Store, name, bucket string) store.PublishTarget {
	t.Helper()
	p := target(name, "https://s3.example", bucket, "")
	id, err := st.InsertPublishTarget(t.Context(), p)
	if err != nil {
		t.Fatal(err)
	}
	p.ID = id
	return p
}

func TestSaveTargetCheckRecordsAndReplaces(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	a := addTarget(t, st, "a", "a")
	long := strings.Repeat("x", 1<<20+50)
	first := store.TargetCheck{Kind: store.CheckCatalogue, CheckedAt: checkAt, Found: store.FoundPointer, Pointer: long, Files: 5, Missing: 2}
	if ok, err := st.SaveTargetCheck(ctx, a, first); err != nil || !ok {
		t.Fatal(ok, err)
	}
	sec := store.TargetCheck{Kind: store.CheckSecurity, CheckedAt: checkAt, Found: store.FoundError, Error: "cannot list"}
	if ok, err := st.SaveTargetCheck(ctx, a, sec); err != nil || !ok {
		t.Fatal(ok, err)
	}
	got, err := st.TargetChecks(ctx, []int32{a.ID, 9999})
	if err != nil {
		t.Fatal(err)
	}
	c := got[a.ID][store.CheckCatalogue]
	if c.TargetID != a.ID || len(c.Pointer) != 1<<20 || c.Files != 5 || c.Missing != 2 || c.Found != store.FoundPointer || !c.CheckedAt.Equal(checkAt) {
		t.Fatalf("catalogue: %+v", c)
	}
	if s := got[a.ID][store.CheckSecurity]; s.Error != "cannot list" || s.Found != store.FoundError || len(got[a.ID]) != 2 || len(got) != 1 {
		t.Fatalf("security: %+v (%d, %d)", s, len(got[a.ID]), len(got))
	}
	// the next check of a kind replaces the last
	second := store.TargetCheck{Kind: store.CheckCatalogue, CheckedAt: checkAt.Add(time.Hour), Found: store.FoundNone}
	if ok, err := st.SaveTargetCheck(ctx, a, second); err != nil || !ok {
		t.Fatal(ok, err)
	}
	got, _ = st.TargetChecks(ctx, []int32{a.ID})
	if c := got[a.ID][store.CheckCatalogue]; c.Found != store.FoundNone || c.Pointer != "" || c.Files != 0 || !c.CheckedAt.Equal(checkAt.Add(time.Hour)) {
		t.Fatalf("replaced: %+v", c)
	}
	if empty, err := st.TargetChecks(ctx, nil); err != nil || len(empty) != 0 {
		t.Fatal(empty, err)
	}
}

func TestACheckOfAMovedLocationIsNotRecorded(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	a := addTarget(t, st, "a", "a")
	moved := target("a", "https://s3.example", "elsewhere", "")
	moved.ID = a.ID
	if err := st.UpdatePublishTarget(ctx, moved); err != nil {
		t.Fatal(err)
	}
	ok, err := st.SaveTargetCheck(ctx, a, store.TargetCheck{Kind: store.CheckTemplates, CheckedAt: checkAt, Found: store.FoundNone})
	if err != nil || ok {
		t.Fatalf("recorded %v, %v", ok, err)
	}
	if got, _ := st.TargetChecks(ctx, []int32{a.ID}); len(got) != 0 {
		t.Fatalf("rows: %v", got)
	}
}

func TestMovingALocationClearsItsChecks(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	a := addTarget(t, st, "a", "a")
	b := addTarget(t, st, "b", "b")
	for _, p := range []store.PublishTarget{a, b} {
		for _, k := range []store.CheckKind{store.CheckCatalogue, store.CheckTemplates, store.CheckSecurity} {
			if ok, err := st.SaveTargetCheck(ctx, p, store.TargetCheck{Kind: k, CheckedAt: checkAt, Found: store.FoundNone}); err != nil || !ok {
				t.Fatal(ok, err)
			}
		}
	}
	// an edit that keeps the place keeps the checks
	same := target("a2", "https://S3.example:443", "a", "")
	same.ID, same.AccessKey, same.SecretKey = a.ID, nil, nil
	if err := st.UpdatePublishTarget(ctx, same); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.TargetChecks(ctx, []int32{a.ID}); len(got[a.ID]) != 3 {
		t.Fatalf("after a rename: %v", got)
	}
	moved := target("a2", "https://s3.example", "a", "pc")
	moved.ID, moved.AccessKey, moved.SecretKey = a.ID, nil, nil
	if err := st.UpdatePublishTarget(ctx, moved); err != nil {
		t.Fatal(err)
	}
	got, err := st.TargetChecks(ctx, []int32{a.ID, b.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(got[a.ID]) != 0 || len(got[b.ID]) != 3 {
		t.Fatalf("after a move: %v", got)
	}
}

func TestRemovingALocationRemovesItsChecks(t *testing.T) {
	st, d := newStoreAndDB(t)
	ctx := t.Context()
	a := addTarget(t, st, "a", "a")
	if ok, err := st.SaveTargetCheck(ctx, a, store.TargetCheck{Kind: store.CheckSecurity, CheckedAt: checkAt, Found: store.FoundNone}); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if err := st.DeletePublishTarget(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM target_checks`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows %d, %v", n, err)
	}
}

func TestTargetsToCheck(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	never := addTarget(t, st, "never", "n")
	old := addTarget(t, st, "old", "o")
	fresh := addTarget(t, st, "fresh", "f")
	save := func(p store.PublishTarget, k store.CheckKind, at time.Time) {
		t.Helper()
		if ok, err := st.SaveTargetCheck(ctx, p, store.TargetCheck{Kind: k, CheckedAt: at, Found: store.FoundNone}); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	kinds := []store.CheckKind{store.CheckCatalogue, store.CheckTemplates, store.CheckSecurity}
	for _, k := range kinds {
		save(fresh, k, checkAt)
		save(old, k, checkAt)
	}
	save(old, store.CheckTemplates, checkAt.Add(-48*time.Hour))
	// a location with two kinds only is due too
	two := addTarget(t, st, "two", "t")
	save(two, store.CheckCatalogue, checkAt)
	save(two, store.CheckSecurity, checkAt)

	ids, err := st.TargetsToCheck(ctx, checkAt.Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	want := map[int32]bool{never.ID: true, old.ID: true, two.ID: true}
	if len(ids) != 3 {
		t.Fatalf("due: %v", ids)
	}
	for _, id := range ids {
		if !want[id] {
			t.Fatalf("due: %v", ids)
		}
	}
	// a bound after every check lists them all
	if ids, _ := st.TargetsToCheck(ctx, checkAt.Add(time.Hour)); len(ids) != 4 {
		t.Fatalf("all stale: %v", ids)
	}
	// every kind fresh: not listed
	for _, k := range kinds {
		save(never, k, checkAt)
		save(old, k, checkAt)
		save(two, k, checkAt)
	}
	if ids, _ := st.TargetsToCheck(ctx, checkAt.Add(-24*time.Hour)); len(ids) != 0 {
		t.Fatalf("all fresh: %v", ids)
	}
}

// The place lookup of a check takes the row FOR SHARE: while an edit that moves the location is
// not committed, a check waits, and then finds the location moved and records nothing.
func TestSaveTargetCheckWaitsForAnEditThatMovesTheLocation(t *testing.T) {
	st, d := newStoreAndDB(t)
	ctx := t.Context()
	a := addTarget(t, st, "a", "a")
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `UPDATE publish_targets SET bucket = 'moved' WHERE id = $1`, a.ID); err != nil {
		t.Fatal(err)
	}
	type res struct {
		ok  bool
		err error
	}
	done := make(chan res, 1)
	go func() {
		ok, err := st.SaveTargetCheck(ctx, a, store.TargetCheck{Kind: store.CheckCatalogue, CheckedAt: checkAt, Found: store.FoundNone})
		done <- res{ok, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("the check did not wait for the edit: %+v", r)
	case <-time.After(500 * time.Millisecond):
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if r := <-done; r.err != nil || r.ok {
		t.Fatalf("recorded %v (%v) for the old place", r.ok, r.err)
	}
}

func TestDeleteAllTargetChecksClearsEveryCheck(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	for _, name := range []string{"a", "b"} {
		p := addTarget(t, st, name, name)
		if ok, err := st.SaveTargetCheck(ctx, p, store.TargetCheck{Kind: store.CheckSecurity, CheckedAt: checkAt, Found: store.FoundNone}); err != nil || !ok {
			t.Fatal(ok, err)
		}
	}
	if err := st.DeleteAllTargetChecks(ctx); err != nil {
		t.Fatal(err)
	}
	if got, err := st.TargetChecks(ctx, []int32{1, 2, 3, 4}); err != nil || len(got) != 0 {
		t.Fatal(got, err)
	}
}
