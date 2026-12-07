package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuardCommandExitsOneOnAnUnpulledMark(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pulled.json"), []byte(`{"exim":["m0"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := run(t.Context(), []string{"guard", "-dir", dir}, strings.NewReader(`{"definitions":{},"protocols":[],"marks":{"exim":"m1"}}`), &out, &errb)
	if code != 1 || !strings.Contains(errb.String(), "exim") {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	errb.Reset()
	code = run(t.Context(), []string{"guard", "-dir", dir}, strings.NewReader(`{"definitions":{},"protocols":[],"marks":{"exim":"m0"}}`), &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
}

func TestWriteLocalCommandWritesTheFolder(t *testing.T) {
	dir := t.TempDir()
	var out, errb bytes.Buffer
	code := run(t.Context(), []string{"write-local", "-dir", dir}, strings.NewReader(`{"definitions":{"exim":{"name":"Exim"}},"protocols":["SMTP"],"marks":{"exim":"m1"}}`), &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d, stderr %q", code, errb.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "products", "exim.json")); err != nil {
		t.Fatal(err)
	}
}
