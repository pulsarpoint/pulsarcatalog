package store

import (
	"errors"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
)

// replacedCatalogue merges a catalogue of nginx, caddy and apache, then retires "gone" and
// "old" by a merge that does not name them.
func replacedCatalogue(t *testing.T) *Store {
	t.Helper()
	st := newStore(t)
	importAll(t, st, wap("Nginx", "Caddy", "Apache", "Gone", "Old"))
	if _, err := st.Merge(t.Context(), 0, at); err != nil {
		t.Fatal(err)
	}
	importAll(t, st, wap("Nginx", "Caddy", "Apache"))
	if _, err := st.Merge(t.Context(), 0, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return st
}

func replacedBy(t *testing.T, st *Store, key string) string {
	t.Helper()
	return text(t, st, `SELECT coalesce(replaced_by, '') FROM products WHERE key = $1`, key)
}

func TestReplacedByOnlyOnARetiredProduct(t *testing.T) {
	st := replacedCatalogue(t)
	err := st.ChangeReplacedBy(t.Context(), "nginx", "caddy", "owner", at)
	if !errors.Is(err, ErrNotRetired) {
		t.Fatalf("%v, want ErrNotRetired", err)
	}
	if err := st.ChangeReplacedBy(t.Context(), "gone", "caddy", "owner", at); err != nil {
		t.Fatal(err)
	}
	if got := replacedBy(t, st, "gone"); got != "caddy" {
		t.Fatalf("replaced_by %q", got)
	}
	if err := st.ChangeReplacedBy(t.Context(), "nope", "caddy", "owner", at); !errors.Is(err, ErrNotFound) {
		t.Fatalf("%v, want ErrNotFound", err)
	}
}

func TestReplacedByTargetMustLive(t *testing.T) {
	st := replacedCatalogue(t)
	if err := st.ChangeReplacedBy(t.Context(), "gone", "old", "owner", at); !errors.Is(err, ErrTargetNotLiving) {
		t.Fatalf("a retired target: %v", err)
	}
	if err := st.ChangeReplacedBy(t.Context(), "gone", "nope", "owner", at); !errors.Is(err, ErrTargetNotLiving) {
		t.Fatalf("an unknown target: %v", err)
	}
	if err := st.ChangeReplacedBy(t.Context(), "gone", "gone", "owner", at); !errors.Is(err, ErrTargetNotLiving) {
		t.Fatalf("itself: %v", err)
	}
	if got := replacedBy(t, st, "gone"); got != "" {
		t.Fatalf("replaced_by %q after refusals", got)
	}
}

func TestNoChains(t *testing.T) {
	st := replacedCatalogue(t)
	// a living product cannot be a link in a chain: set the link, then make "caddy" the retired
	// one that has a target of its own through a direct write the store itself refuses.
	if err := st.ChangeReplacedBy(t.Context(), "gone", "caddy", "owner", at); err != nil {
		t.Fatal(err)
	}
	// "old" would point at "gone", which is retired and itself replaced: refused as a retired target
	if err := st.ChangeReplacedBy(t.Context(), "old", "gone", "owner", at); !errors.Is(err, ErrTargetNotLiving) {
		t.Fatalf("%v", err)
	}
	// a target that has its own replaced_by (a state the table can hold) is a chain
	if _, err := st.db.ExecContext(t.Context(), `UPDATE products SET replaced_by = 'apache' WHERE key = 'caddy'`); err != nil {
		t.Fatal(err)
	}
	if err := st.ChangeReplacedBy(t.Context(), "old", "caddy", "owner", at); !errors.Is(err, ErrChain) {
		t.Fatalf("%v, want ErrChain", err)
	}
}

func TestReplacedByIsKeptInTheLog(t *testing.T) {
	st := replacedCatalogue(t)
	ctx := t.Context()
	if err := st.ChangeReplacedBy(ctx, "gone", "caddy", "owner", at); err != nil {
		t.Fatal(err)
	}
	if err := st.ChangeReplacedBy(ctx, "gone", "caddy", "owner", at.Add(time.Minute)); err != nil { // no change, no row
		t.Fatal(err)
	}
	if err := st.ChangeReplacedBy(ctx, "gone", "", "owner", at.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if got := replacedBy(t, st, "gone"); got != "" {
		t.Fatalf("not cleared: %q", got)
	}
	if n := count(t, st, `SELECT count(*) FROM replaced_by_log WHERE key = 'gone'`); n != 2 {
		t.Fatalf("%d log rows, want 2", n)
	}
	if n := count(t, st, `SELECT count(*) FROM replaced_by_log WHERE key = 'gone' AND target IS NULL AND "by" = 'owner'`); n != 1 {
		t.Fatalf("the clear is not logged with a null target")
	}
}

func TestAMergeKeepsReplacedBy(t *testing.T) {
	st := replacedCatalogue(t)
	if err := st.ChangeReplacedBy(t.Context(), "gone", "caddy", "owner", at); err != nil {
		t.Fatal(err)
	}
	importAll(t, st, wap("Nginx", "Caddy", "Apache", "New"))
	if _, err := st.Merge(t.Context(), 0, at.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if got := replacedBy(t, st, "gone"); got != "caddy" {
		t.Fatalf("a merge lost replaced_by: %q", got)
	}
}

func TestAProductThatComesBackLosesReplacedBy(t *testing.T) {
	st := replacedCatalogue(t)
	if err := st.ChangeReplacedBy(t.Context(), "gone", "caddy", "owner", at); err != nil {
		t.Fatal(err)
	}
	importAll(t, st, wap("Nginx", "Caddy", "Apache", "Gone"))
	if _, err := st.Merge(t.Context(), 0, at.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if !retired(t, st, "gone").IsZero() {
		t.Fatal("gone did not come back")
	}
	if got := replacedBy(t, st, "gone"); got != "" {
		t.Fatalf("a living product keeps replaced_by %q", got)
	}
	if n := count(t, st, `SELECT count(*) FROM replaced_by_log WHERE key = 'gone' AND target IS NULL AND "by" = 'merge'`); n != 1 {
		t.Fatalf("the merge's clear is not logged")
	}
}

func TestEntryDetailShowsReplacedBy(t *testing.T) {
	st := replacedCatalogue(t)
	if err := st.ChangeReplacedBy(t.Context(), "gone", "caddy", "owner", at); err != nil {
		t.Fatal(err)
	}
	d, err := st.Entry(t.Context(), "gone")
	if err != nil {
		t.Fatal(err)
	}
	if d.ReplacedBy == nil || d.ReplacedBy.Key != "caddy" || d.ReplacedBy.Name != "Caddy" ||
		len(d.ReplacedByLog) != 1 || d.ReplacedByLog[0].Target == nil || d.ReplacedByLog[0].Target.Key != "caddy" || d.ReplacedByLog[0].By != "owner" {
		t.Fatalf("%+v %+v", d.ReplacedBy, d.ReplacedByLog)
	}
	n, err := st.Entry(t.Context(), "nginx")
	if err != nil || n.ReplacedBy != nil || n.ReplacedByLog == nil || len(n.ReplacedByLog) != 0 {
		t.Fatalf("%+v %v", n.ReplacedBy, err)
	}
}

func TestAMergeListsLinksWhoseTargetIsRetired(t *testing.T) {
	st := replacedCatalogue(t)
	if err := st.ChangeReplacedBy(t.Context(), "gone", "caddy", "owner", at); err != nil {
		t.Fatal(err)
	}
	importAll(t, st, wap("Nginx", "Apache"))
	rep, err := st.Merge(t.Context(), 0, at.Add(2*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if got := replacedBy(t, st, "gone"); got != "caddy" {
		t.Fatalf("the link was not kept: %q", got)
	}
	if len(rep.ReplacedByRetiredTargets) != 1 || rep.ReplacedByRetiredTargets[0] != (merge.ReplacedLink{Key: "gone", Target: "caddy"}) {
		t.Fatalf("%+v", rep.ReplacedByRetiredTargets)
	}
	rep, err = st.Merge(t.Context(), 0, at.Add(3*time.Hour)) // still listed while it holds
	if err != nil || len(rep.ReplacedByRetiredTargets) != 1 {
		t.Fatalf("%+v %v", rep.ReplacedByRetiredTargets, err)
	}
	importAll(t, st, wap("Nginx", "Apache", "Caddy"))
	rep, err = st.Merge(t.Context(), 0, at.Add(4*time.Hour))
	if err != nil || rep.ReplacedByRetiredTargets == nil || len(rep.ReplacedByRetiredTargets) != 0 {
		t.Fatalf("%+v %v", rep.ReplacedByRetiredTargets, err)
	}
}
