package store

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
)

// Verifies that two concurrent whole-list replacements for the same client serialize cleanly
// even starting from an empty table (leaving one whole list, never a hybrid of both), while
// another client can still write concurrently without blocking.
func TestConcurrentSameClientReportsReplaceWholeList(t *testing.T) {
	ctx := t.Context()
	d, err := db.Open(ctx, dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	st := New(d)
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	st.beforeInsertUnknownNames = func(client string) {
		if client != "c1" {
			return
		}
		once.Do(func() {
			close(entered)
			<-release
		})
	}

	makeEntry := func(norm string) UnknownName {
		return UnknownName{
			Name:       norm,
			Normalized: norm,
			Places:     []string{"server_header"},
			Domains:    1,
			FirstSeen:  now.Add(-time.Hour),
			LastSeen:   now,
			Sample:     "Server: " + norm,
		}
	}

	err1 := make(chan error, 1)
	go func() {
		err1 <- st.ReplaceUnknownNames(ctx, "c1", []UnknownName{makeEntry("alpha")}, now)
	}()

	// Wait until tx1 has run DELETE and is holding c1's per-client advisory lock.
	<-entered

	// A different client ("c2") must NOT be blocked by c1's lock.
	c2Done := make(chan error, 1)
	go func() {
		c2Done <- st.ReplaceUnknownNames(ctx, "c2", []UnknownName{makeEntry("other-client")}, now)
	}()
	select {
	case err := <-c2Done:
		if err != nil {
			t.Fatalf("different client failed: %v", err)
		}
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("different client blocked on c1's per-client lock")
	}

	// Start a second concurrent replacement for the SAME client ("c1"): it must block on the
	// advisory lock until tx1 commits rather than running DELETE before tx1 inserts.
	err2 := make(chan error, 1)
	go func() {
		err2 <- st.ReplaceUnknownNames(ctx, "c1", []UnknownName{makeEntry("beta")}, now.Add(time.Minute))
	}()

	select {
	case err := <-err2:
		close(release)
		t.Fatalf("second same-client replacement did not wait for the first (err=%v)", err)
	case <-time.After(150 * time.Millisecond):
		// Expected: tx2 is blocked waiting for tx1's per-client advisory lock.
	}

	close(release)
	if err := <-err1; err != nil {
		t.Fatalf("tx1: %v", err)
	}
	if err := <-err2; err != nil {
		t.Fatalf("tx2: %v", err)
	}

	rows, _, err := st.UnknownNames(ctx, UnknownFilter{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, r := range rows {
		got = append(got, r.Normalized)
	}
	slices.Sort(got)
	// c1 must have ONLY "beta" (never both "alpha" and "beta"), and c2 keeps "other-client".
	want := []string{"beta", "other-client"}
	if !slices.Equal(got, want) {
		t.Fatalf("stored unknown names = %v, want %v", got, want)
	}
}
