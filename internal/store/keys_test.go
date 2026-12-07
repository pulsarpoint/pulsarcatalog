package store_test

import (
	"errors"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func TestKeysStoreAndRemove(t *testing.T) {
	st := newStore(t)
	now := time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC)
	if err := st.AddKey(t.Context(), "pp-prod", "client", "h1", now); err != nil {
		t.Fatal(err)
	}
	if err := st.AddKey(t.Context(), "pp-prod", "agent", "h2", now); !errors.Is(err, store.ErrKeyExists) {
		t.Fatalf("same name: %v", err)
	}
	if err := st.AddKey(t.Context(), "bot", "agent", "h1", now); err == nil {
		t.Fatal("the same hash was taken twice")
	}
	if err := st.AddKey(t.Context(), "bot", "admin", "h3", now); err == nil {
		t.Fatal("a role outside client/agent was taken")
	}
	k, err := st.KeyByHash(t.Context(), "h1")
	if err != nil || k.Name != "pp-prod" || k.Role != "client" || !k.CreatedAt.Equal(now) {
		t.Fatalf("by hash: %+v %v", k, err)
	}
	if _, err := st.KeyByHash(t.Context(), "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unknown hash: %v", err)
	}
	if ks, err := st.Keys(t.Context()); err != nil || len(ks) != 1 {
		t.Fatalf("list: %+v %v", ks, err)
	}
	if err := st.RemoveKey(t.Context(), "pp-prod"); err != nil {
		t.Fatal(err)
	}
	if err := st.RemoveKey(t.Context(), "pp-prod"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("second remove: %v", err)
	}
	if _, err := st.KeyByHash(t.Context(), "h1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("removed key still found: %v", err)
	}
}
