package store_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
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

// MakeKey is the one maker of a key, for the CLI and the admin API: it checks the name and
// the role, makes 32 random bytes, stores only their hash and answers the key once.
func TestMakeKeyStoresOnlyTheHash(t *testing.T) {
	st := newStore(t)
	now := time.Date(2026, 12, 8, 9, 0, 0, 123456789, time.UTC)
	row, key, err := st.MakeKey(t.Context(), "pp-prod", "client", now)
	if err != nil || len(key) != 43 || strings.ContainsAny(key, " +/=") {
		t.Fatalf("key %q %v", key, err)
	}
	k, err := st.KeyByHash(t.Context(), httpx.TokenHash(key))
	if err != nil || k.Name != "pp-prod" || k.Role != "client" || !k.CreatedAt.Equal(now.Truncate(time.Millisecond)) {
		t.Fatalf("by hash: %+v %v", k, err)
	}
	if row.Name != k.Name || row.Role != k.Role || !row.CreatedAt.Equal(k.CreatedAt) {
		t.Fatalf("the answered row %+v is not the stored %+v", row, k)
	}
	if _, _, err := st.MakeKey(t.Context(), "pp-prod", "agent", now); !errors.Is(err, store.ErrKeyExists) {
		t.Fatalf("same name: %v", err)
	}
	_, other, err := st.MakeKey(t.Context(), "bot", "agent", now)
	if err != nil || other == key {
		t.Fatalf("second key %q %v", other, err)
	}
	for _, name := range []string{"", "Bad", "bad name", "-x", "a/b", strings.Repeat("a", 41)} {
		if _, _, err := st.MakeKey(t.Context(), name, "client", now); !errors.Is(err, store.ErrBadKeyName) {
			t.Errorf("name %q: %v", name, err)
		}
	}
	for _, role := range []string{"", "admin", "Client"} {
		if _, _, err := st.MakeKey(t.Context(), "x", role, now); !errors.Is(err, store.ErrBadKeyRole) {
			t.Errorf("role %q: %v", role, err)
		}
	}
	if ks, err := st.Keys(t.Context()); err != nil || len(ks) != 2 {
		t.Fatalf("keys: %+v %v", ks, err)
	}
}
