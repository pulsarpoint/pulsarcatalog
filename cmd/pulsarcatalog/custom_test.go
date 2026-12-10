package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/custom"
)

// A start imports the technologies and vendors built into the service (source custom) once; the next start finds
// the same fingerprint and imports nothing. The merge of the imports not merged merges it.
func TestStartImportsTheBuiltInCustomFilesOnce(t *testing.T) {
	c := newCLI(t)
	ctx := t.Context()
	cfg, st, closeDB, err := openStore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	want, err := custom.Fingerprint(definitions.Custom())
	if err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	applyCustom(ctx, st, definitions.Custom(), &errb)
	if c.count(`SELECT count(*) FROM imports WHERE source = 'custom'`) != 1 ||
		c.count(fmt.Sprintf(`SELECT count(*) FROM imports WHERE source = 'custom' AND version = '%s' AND imported_by = 'start'`, want)) != 1 {
		t.Fatalf("the first start did not import the built-in files once; log %q", errb.String())
	}
	if !strings.Contains(errb.String(), "the technologies and vendors built into the service imported") {
		t.Errorf("log %q", errb.String())
	}
	svc := openCatalog(cfg, st)
	logf := func(f string, a ...any) { fmt.Fprintf(&errb, f+"\n", a...) }
	mergeUnmergedLogged(ctx, svc, logf)
	if c.count(`SELECT count(*) FROM imports WHERE source = 'custom' AND status = 'merged'`) != 1 {
		t.Fatalf("not merged; log %q", errb.String())
	}

	errb.Reset()
	applyCustom(ctx, st, definitions.Custom(), &errb)
	if n := c.count(`SELECT count(*) FROM imports WHERE source = 'custom'`); n != 1 {
		t.Fatalf("the second start imported again: %d imports; log %q", n, errb.String())
	}
	if errb.Len() != 0 {
		t.Errorf("the second start logged %q", errb.String())
	}
}
