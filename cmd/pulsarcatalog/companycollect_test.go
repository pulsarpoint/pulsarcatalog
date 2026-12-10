package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/companycollect"
)

// A start imports the companycollect files built into the service once; the next start finds
// the same fingerprint and imports nothing. The merge of the imports not merged merges it.
func TestStartImportsTheBuiltInCompanyCollectFilesOnce(t *testing.T) {
	c := newCLI(t)
	ctx := t.Context()
	cfg, st, closeDB, err := openStore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer closeDB()
	want, err := companycollect.Fingerprint(definitions.CompanyCollect())
	if err != nil {
		t.Fatal(err)
	}
	var errb bytes.Buffer
	applyCompanyCollect(ctx, st, definitions.CompanyCollect(), &errb)
	if c.count(`SELECT count(*) FROM imports WHERE source = 'companycollect'`) != 1 ||
		c.count(fmt.Sprintf(`SELECT count(*) FROM imports WHERE source = 'companycollect' AND version = '%s' AND imported_by = 'start'`, want)) != 1 {
		t.Fatalf("the first start did not import the built-in files once; log %q", errb.String())
	}
	if !strings.Contains(errb.String(), "companycollect's files built into the service imported") {
		t.Errorf("log %q", errb.String())
	}
	svc := openCatalog(cfg, st)
	logf := func(f string, a ...any) { fmt.Fprintf(&errb, f+"\n", a...) }
	mergeUnmergedLogged(ctx, svc, logf)
	if c.count(`SELECT count(*) FROM imports WHERE source = 'companycollect' AND status = 'merged'`) != 1 {
		t.Fatalf("not merged; log %q", errb.String())
	}

	errb.Reset()
	applyCompanyCollect(ctx, st, definitions.CompanyCollect(), &errb)
	if n := c.count(`SELECT count(*) FROM imports WHERE source = 'companycollect'`); n != 1 {
		t.Fatalf("the second start imported again: %d imports; log %q", n, errb.String())
	}
	if errb.Len() != 0 {
		t.Errorf("the second start logged %q", errb.String())
	}
}
