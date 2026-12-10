package store_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func TestSecFeedIsSavedAndReadBack(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if _, ok, err := st.SecFeed(ctx, "kev"); err != nil || ok {
		t.Fatalf("before a save: ok=%v err=%v", ok, err)
	}
	t0 := time.Date(2026, 12, 10, 8, 30, 15, 123_000_000, time.UTC)
	if err := st.SaveSecFeed(ctx, store.SecFeed{Name: "kev", Version: "2026.12.10", ImportedAt: t0, Counts: json.RawMessage(`{"entries":1824}`)}); err != nil {
		t.Fatal(err)
	}
	f, ok, err := st.SecFeed(ctx, "kev")
	if err != nil || !ok {
		t.Fatalf("after a save: ok=%v err=%v", ok, err)
	}
	if f.Version != "2026.12.10" || !f.ImportedAt.Equal(t0) || f.ImportedAt.Location() != time.UTC {
		t.Fatalf("read back %+v", f)
	}
	var counts map[string]int
	if err := json.Unmarshal(f.Counts, &counts); err != nil || counts["entries"] != 1824 {
		t.Fatalf("counts %s (%v)", f.Counts, err)
	}
	if err := st.SaveSecFeed(ctx, store.SecFeed{Name: "kev", Version: "2026.12.11", ImportedAt: t0}); err != nil {
		t.Fatal(err)
	}
	f, _, err = st.SecFeed(ctx, "kev")
	if err != nil || f.Version != "2026.12.11" || string(f.Counts) != `{}` {
		t.Fatalf("after the second save: %+v %v", f, err)
	}
	if err := st.SaveSecFeed(ctx, store.SecFeed{Name: "other", ImportedAt: t0}); err == nil {
		t.Fatal("a feed name outside the five must be refused")
	}
}
