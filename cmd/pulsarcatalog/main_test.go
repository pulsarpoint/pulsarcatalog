package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestUnknownCommand(t *testing.T) {
	var out, errb bytes.Buffer
	code := run(t.Context(), []string{"nope"}, strings.NewReader(""), &out, &errb)
	if code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	if got, want := errb.String(), "pulsarcatalog: unknown command \"nope\"\n"; got != want {
		t.Errorf("stderr %q, want %q", got, want)
	}
	if out.Len() != 0 {
		t.Errorf("stdout %q, want empty", out.String())
	}
}

func TestNoCommandPrintsUsage(t *testing.T) {
	var out, errb bytes.Buffer
	code := run(t.Context(), nil, strings.NewReader(""), &out, &errb)
	if code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	for _, c := range []string{"serve", "import", "merge", "user-add", "user-password", "key-add", "key-remove", "key-list"} {
		if !strings.Contains(errb.String(), c) {
			t.Errorf("usage does not name %q: %q", c, errb.String())
		}
	}
}
