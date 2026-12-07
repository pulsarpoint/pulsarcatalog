package main

import (
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
)

func (c *cli) keyHash(name string) string {
	c.t.Helper()
	var h string
	if err := c.db().QueryRowContext(c.t.Context(), `SELECT key_hash FROM api_keys WHERE name=$1`, name).Scan(&h); err != nil {
		c.t.Fatal(err)
	}
	return h
}

func TestKeyAddPrintsTheKeyOnceAndStoresItsHash(t *testing.T) {
	c := newCLI(t)
	code, out, errs := c.run("key-add", "pp-prod", "-role", "client")
	key := strings.TrimSpace(out)
	if code != 0 || len(key) != 43 || strings.Contains(key, " ") || strings.Count(out, "\n") != 1 {
		t.Fatalf("key-add: %d %q %q", code, out, errs)
	}
	if strings.Contains(errs, key) {
		t.Errorf("the key is on stderr too: %q", errs)
	}
	h := c.keyHash("pp-prod")
	if h != httpx.TokenHash(key) || strings.Contains(h, key) {
		t.Errorf("stored %q is not the hash of the key", h)
	}
	if code, _, errs := c.run("key-add", "pp-prod", "-role", "agent"); code != 1 || !strings.Contains(errs, "exists") {
		t.Errorf("same name: %d %q", code, errs)
	}
	if code, out, _ := c.run("key-add", "bot", "-role", "admin"); code != 2 || out != "" {
		t.Errorf("bad role: %d %q", code, out)
	}
	if code, out, _ := c.run("key-add", "bot"); code != 2 || out != "" {
		t.Errorf("no role: %d %q", code, out)
	}
	if code, _, _ := c.run("key-add", "Bad Name", "-role", "agent"); code != 2 {
		t.Errorf("bad name: %d", code)
	}
}

func TestKeyRemoveEndsIt(t *testing.T) {
	c := newCLI(t)
	if code, _, errs := c.run("key-add", "bot", "-role", "agent"); code != 0 {
		t.Fatal(errs)
	}
	if code, out, errs := c.run("key-remove", "bot"); code != 0 || out != "key bot removed\n" || errs != "" {
		t.Fatalf("remove: %d %q %q", code, out, errs)
	}
	var n int
	if err := c.db().QueryRowContext(t.Context(), `SELECT count(*) FROM api_keys`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("rows left: %d %v", n, err)
	}
	if code, _, errs := c.run("key-remove", "bot"); code != 1 || !strings.Contains(errs, "does not exist") {
		t.Errorf("second remove: %d %q", code, errs)
	}
}

func TestKeyListNeverShowsAHash(t *testing.T) {
	c := newCLI(t)
	_, key1, _ := c.run("key-add", "pp-prod", "-role", "client")
	_, key2, _ := c.run("key-add", "bot", "-role", "agent")
	code, out, errs := c.run("key-list")
	if code != 0 || errs != "" {
		t.Fatalf("list: %d %q", code, errs)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "bot\tagent\t") || !strings.HasPrefix(lines[1], "pp-prod\tclient\t") {
		t.Fatalf("list output: %q", out)
	}
	for _, s := range []string{strings.TrimSpace(key1), strings.TrimSpace(key2), c.keyHash("bot"), c.keyHash("pp-prod")} {
		if strings.Contains(out, s) {
			t.Errorf("the list shows a key or hash: %q", out)
		}
	}
}
