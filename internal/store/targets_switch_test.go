package store_test

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// A switch is one UPDATE of one column: the other two stay, the value before is returned, and the
// row says who and when.
func TestATargetSwitchIsOneColumn(t *testing.T) {
	st, d := newStoreAndDB(t)
	ctx := t.Context()
	id, err := st.InsertPublishTarget(ctx, target("r2", "https://r2.example", "catalog", ""))
	if err != nil {
		t.Fatal(err)
	}
	read := func() store.PublishTarget {
		t.Helper()
		g, err := st.PublishTarget(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return g
	}
	if g := read(); g.Enabled || g.Nuclei || g.Security {
		t.Fatalf("a new target has a switch on: %+v", g)
	}
	at := targetAt.Add(time.Hour)
	for i, kind := range []store.TargetKind{store.KindCatalogue, store.KindNuclei, store.KindSecurity} {
		by := []string{"a", "b", "c"}[i]
		was, err := st.SwitchPublishTarget(ctx, id, kind, true, by, at.Add(time.Duration(i)*time.Minute))
		if err != nil || was {
			t.Fatalf("%s on: was %v, %v", kind, was, err)
		}
		g := read()
		got := map[store.TargetKind]bool{store.KindCatalogue: g.Enabled, store.KindNuclei: g.Nuclei, store.KindSecurity: g.Security}
		for k, v := range got {
			if want := k == kind || (i >= 1 && k == store.KindCatalogue) || (i == 2 && k == store.KindNuclei); v != want {
				t.Fatalf("after %s on: %s is %v", kind, k, v)
			}
		}
		if g.UpdatedBy != by || !g.UpdatedAt.Equal(at.Add(time.Duration(i)*time.Minute)) {
			t.Fatalf("after %s on: updated by %q at %v", kind, g.UpdatedBy, g.UpdatedAt)
		}
		if was, err := st.SwitchPublishTarget(ctx, id, kind, true, by, at); err != nil || !was {
			t.Fatalf("%s on again: was %v, %v", kind, was, err)
		}
	}
	// off turns that column only and clears no state: what each kind has pushed stays
	if _, err := d.ExecContext(ctx, `UPDATE publish_targets SET pushed_version = 7, pushed_at = $2, last_error = 'e1',
		nuclei_revision = 5, nuclei_pointer = 'np', nuclei_pushed_at = $2, nuclei_error = 'e2', nuclei_ahead = 2, nuclei_cleanup_failed = 3, nuclei_floor = 4,
		security_pointer = 'sp', security_pushed_at = $2, security_error = 'e3', security_cleanup_failed = 6, security_verified_at = $2
		WHERE id = $1`, id, at); err != nil {
		t.Fatal(err)
	}
	state := func() string {
		t.Helper()
		var s string
		if err := d.QueryRowContext(ctx, `SELECT concat_ws('|', pushed_version, pushed_at, last_error,
			nuclei_revision, nuclei_pointer, nuclei_pushed_at, nuclei_error, nuclei_ahead, nuclei_cleanup_failed, nuclei_floor,
			security_pointer, security_pushed_at, security_error, security_cleanup_failed, security_verified_at)
			FROM publish_targets WHERE id = $1`, id).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	before := state()
	if was, err := st.SwitchPublishTarget(ctx, id, store.KindNuclei, false, "d", at); err != nil || !was {
		t.Fatalf("nuclei off: %v %v", was, err)
	}
	if g := read(); !g.Enabled || g.Nuclei || !g.Security {
		t.Fatalf("after nuclei off: %+v", g)
	}
	for _, kind := range []store.TargetKind{store.KindSecurity, store.KindCatalogue} {
		if was, err := st.SwitchPublishTarget(ctx, id, kind, false, "d", at); err != nil || !was {
			t.Fatalf("%s off: %v %v", kind, was, err)
		}
	}
	if g := read(); g.Enabled || g.Nuclei || g.Security {
		t.Fatalf("after all off: %+v", g)
	}
	if after := state(); after != before {
		t.Fatalf("a switch off changed the state:\n before %s\n after  %s", before, after)
	}
	if _, err := st.SwitchPublishTarget(ctx, id+1000, store.KindNuclei, true, "d", at); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no such target: %v", err)
	}
	if _, err := st.SwitchPublishTarget(ctx, id, store.TargetKind("icons"), true, "d", at); err == nil || errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a kind that is none: %v", err)
	}
}

// Two switches of two kinds of one target, at the same time, do not overwrite each other.
func TestSwitchesOfDifferentKindsDoNotOverwriteEachOther(t *testing.T) {
	st, _ := newStoreAndDB(t)
	ctx := t.Context()
	id, err := st.InsertPublishTarget(ctx, target("r2", "https://r2.example", "catalog", ""))
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, kind := range []store.TargetKind{store.KindNuclei, store.KindSecurity} {
		wg.Go(func() {
			for i := range 60 {
				if _, err := st.SwitchPublishTarget(ctx, id, kind, i%2 == 1, "x", targetAt); err != nil {
					t.Error(err)
					return
				}
			}
			// 60 requests, the last one off: end on
			if _, err := st.SwitchPublishTarget(ctx, id, kind, true, "x", targetAt); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if g, err := st.PublishTarget(ctx, id); err != nil || !g.Nuclei || !g.Security || g.Enabled {
		t.Fatalf("%+v %v", g, err)
	}
}
