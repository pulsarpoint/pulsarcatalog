package catalog_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func TestANucleiSourcesTokenOpensWithItsKeyAndPurpose(t *testing.T) {
	key := machineKey(t, strings.Repeat("0a", 32))
	other := machineKey(t, strings.Repeat("0b", 32))
	sealed, err := key.Seal("nuclei_sources.github_token", "tok")
	if err != nil {
		t.Fatal(err)
	}
	src := store.NucleiSource{Repository: "o/r", Branch: "main", SealedToken: sealed}
	now := func() time.Time { return time.Time{} }
	r, err := catalog.New(nil, now, catalog.WithKey(key)).ResolveNucleiRemote(src)
	if err != nil || !r.HasToken() {
		t.Fatalf("own key: %v, token %v", err, r.HasToken())
	}
	for name, svc := range map[string]*catalog.Service{"another key": catalog.New(nil, now, catalog.WithKey(other)), "no key": catalog.New(nil, now)} {
		if _, err := svc.ResolveNucleiRemote(src); !errors.Is(err, catalog.ErrTokenUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	wrong, _ := key.Seal("wappalyzer_settings.github_token", "tok") // sealed for Wappalyzer
	src.SealedToken = wrong
	if _, err := catalog.New(nil, now, catalog.WithKey(key)).ResolveNucleiRemote(src); !errors.Is(err, catalog.ErrTokenUnreadable) {
		t.Errorf("another purpose: %v", err)
	}
	src.SealedToken = nil
	if r, err := catalog.New(nil, now).ResolveNucleiRemote(src); err != nil || r.HasToken() {
		t.Errorf("no token: %v", err)
	}
}
