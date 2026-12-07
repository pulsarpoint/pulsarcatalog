package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
)

// runIn is run with the given standard input.
func (c *cli) runIn(stdin string, args ...string) (int, string, string) {
	c.t.Helper()
	var out, errb bytes.Buffer
	code := run(c.t.Context(), args, strings.NewReader(stdin), &out, &errb)
	for _, s := range []string{out.String(), errb.String()} {
		if strings.Contains(s, c.dsn) || strings.Contains(s, "55444") {
			c.t.Fatalf("the output names the database: %q", s)
		}
		for _, pw := range []string{"secret-password-one", "secret-password-two"} {
			if strings.Contains(s, pw) {
				c.t.Fatalf("the output carries a password: %q", s)
			}
		}
	}
	return code, out.String(), errb.String()
}

func (c *cli) hash(name string) string {
	c.t.Helper()
	var h string
	if err := c.db().QueryRowContext(c.t.Context(), `SELECT password_hash FROM users WHERE username=$1`, name).Scan(&h); err != nil {
		c.t.Fatal(err)
	}
	return h
}

func TestUserAdd(t *testing.T) {
	c := newCLI(t) // a fresh database: the command migrates it first
	code, out, errs := c.runIn("secret-password-one\nsecret-password-one\n", "user-add", "owner")
	if code != 0 || out != "user owner created\n" || errs != "" {
		t.Fatalf("user-add: %d %q %q", code, out, errs)
	}
	if ok, err := httpx.CheckPassword(c.hash("owner"), "secret-password-one"); err != nil || !ok {
		t.Errorf("the stored hash does not match the password: %v %v", ok, err)
	}
	if strings.Contains(c.hash("owner"), "secret-password-one") {
		t.Error("the password is stored in clear")
	}

	code, out, errs = c.runIn("secret-password-one\nsecret-password-one\n", "user-add", "owner")
	if code != 1 || out != "" || errs != "pulsarcatalog: user owner exists\n" {
		t.Errorf("existing user: %d %q %q", code, out, errs)
	}
}

func TestUserAddShortPasswordIsAllowed(t *testing.T) {
	c := newCLI(t)
	code, out, errs := c.runIn("secret-one\nsecret-one\n", "user-add", "owner")
	if code != 0 || out != "user owner created\n" || errs != "" {
		t.Fatalf("user-add: %d %q %q", code, out, errs)
	}
}

func TestUserAddRefusals(t *testing.T) {
	c := newCLI(t)
	code, _, errs := c.runIn("secret-password-one\nsecret-password-two\n", "user-add", "owner")
	if code != 1 || errs != "pulsarcatalog: the passwords differ\n" {
		t.Errorf("differing: %d %q", code, errs)
	}
	code, _, errs = c.runIn("\n\n", "user-add", "owner")
	if code != 1 || errs != "pulsarcatalog: the password must not be empty\n" {
		t.Errorf("empty: %d %q", code, errs)
	}
	code, _, errs = c.runIn("secret-password-one\n", "user-add", "owner")
	if code != 1 || !strings.Contains(errs, "twice") {
		t.Errorf("one line: %d %q", code, errs)
	}
	if n := c.count(`SELECT count(*) FROM users`); n != 0 {
		t.Errorf("%d users created by refused commands", n)
	}
	for _, bad := range []string{"Owner", "-x", "a b", strings.Repeat("a", 41), ""} {
		if code, _, _ := c.runIn("", "user-add", bad); code != 2 {
			t.Errorf("name %q: exit %d, want 2", bad, code)
		}
	}
	if code, _, _ := c.runIn("", "user-add"); code != 2 {
		t.Errorf("no name: exit %d, want 2", code)
	}
}

func TestUserPassword(t *testing.T) {
	c := newCLI(t)
	if code, _, errs := c.runIn("secret-password-one\nsecret-password-one\n", "user-password", "owner"); code != 1 || errs != "pulsarcatalog: user owner does not exist\n" {
		t.Errorf("unknown user: %d %q", code, errs)
	}
	c.runIn("secret-password-one\nsecret-password-one\n", "user-add", "owner")
	c.runIn("secret-password-one\nsecret-password-one\n", "user-add", "other")
	old := c.hash("owner")
	for _, n := range []string{"owner", "other"} {
		if _, err := c.db().ExecContext(t.Context(), `INSERT INTO sessions (token_hash, user_id, expires_at) SELECT $1, id, now() + interval '1 hour' FROM users WHERE username=$2`, "h-"+n, n); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errs := c.runIn("secret-password-two\nsecret-password-two\n", "user-password", "owner")
	if code != 0 || out != "password of user owner changed\n" || errs != "" {
		t.Fatalf("user-password: %d %q %q", code, out, errs)
	}
	if h := c.hash("owner"); h == old {
		t.Error("the hash did not change")
	} else if ok, _ := httpx.CheckPassword(h, "secret-password-two"); !ok {
		t.Error("the new password does not match")
	}
	if n := c.count(`SELECT count(*) FROM sessions WHERE token_hash='h-owner'`); n != 0 {
		t.Error("the user's sessions were not deleted")
	}
	if n := c.count(`SELECT count(*) FROM sessions WHERE token_hash='h-other'`); n != 1 {
		t.Error("another user's session was deleted")
	}
}

// lineWriter sends the first line written to it.
type lineWriter struct {
	mu   sync.Mutex
	buf  []byte
	line chan string
	sent bool
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.buf = append(w.buf, p...)
	// the first line that is the listen line; serve may log the applied definitions before it
	for !w.sent {
		i := bytes.IndexByte(w.buf, '\n')
		if i < 0 {
			break
		}
		line := string(w.buf[:i])
		w.buf = w.buf[i+1:]
		if strings.HasPrefix(line, "pulsarcatalog: listening on ") {
			w.sent = true
			w.line <- line
		}
	}
	return len(p), nil
}

func TestServe(t *testing.T) {
	newCLI(t)
	t.Setenv("PC_LISTEN", "127.0.0.1:0")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	errw := &lineWriter{line: make(chan string, 1)}
	exit := make(chan int, 1)
	go func() { exit <- run(ctx, []string{"serve"}, strings.NewReader(""), io.Discard, errw) }()

	var line string
	select {
	case line = <-errw.line:
	case code := <-exit:
		t.Fatalf("serve exited with %d: %s", code, errw.buf)
	}
	m := regexp.MustCompile(`^pulsarcatalog: listening on (127\.0\.0\.1:\d+)$`).FindStringSubmatch(line)
	if m == nil {
		t.Fatalf("listen line %q", line)
	}
	resp, err := http.Get("http://" + m[1] + "/api/me")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 401 {
		t.Errorf("GET /api/me: %d, want 401", resp.StatusCode)
	}
	cancel()
	if code := <-exit; code != 0 {
		t.Errorf("serve exit %d after the signal", code)
	}
}

// An apply whose merge did not happen (the import stays 'imported') is merged by the next
// start: the apply skips the folder applied last, and the merge of the imports not merged
// merges it.
func TestStartMergesAnUnmergedLocalImport(t *testing.T) {
	newCLI(t)
	ctx := t.Context()
	cfg, st, closeDB, err := openStore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	b, err := local.Read(definitions.FS())
	if err != nil {
		t.Fatal(err)
	}
	pulled, _ := local.ReadPulled(definitions.FS())
	if _, err := st.ApplyLocal(ctx, b, pulled, b.Version, time.Now()); err != nil { // applied, never merged
		t.Fatal(err)
	}
	if ids, err := st.UnmergedImports(ctx); err != nil || len(ids) != 1 {
		t.Fatalf("before: %v %v", ids, err)
	}
	svc, closeBucket, err := openCatalog(cfg, st)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBucket()
	var errb bytes.Buffer
	logf := func(f string, a ...any) { fmt.Fprintf(&errb, f+"\n", a...) }
	applyDefinitions(ctx, st, definitions.FS(), &errb) // the same fingerprint: nothing applied
	mergeUnmergedLogged(ctx, svc, logf)
	if ids, err := st.UnmergedImports(ctx); err != nil || len(ids) != 0 {
		t.Fatalf("after: %v %v; log %q", ids, err, errb.String())
	}
	if strings.Contains(errb.String(), "not applied") || strings.Contains(errb.String(), "merging an import") ||
		!strings.Contains(errb.String(), "1 import(s) whose merge had failed or not run were merged") {
		t.Fatalf("log %q", errb.String())
	}
}
