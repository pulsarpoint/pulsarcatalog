package store_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

var at = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

func newStore(t *testing.T) *store.Store {
	t.Helper()
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return store.New(d)
}

func rec(kind, key, doc string) source.Record {
	return source.Record{Kind: kind, Key: key, Document: json.RawMessage(doc)}
}

func TestImportReplacesTheSourcesRecords(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	first, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "c1", Records: []source.Record{
		rec("technology", "Nginx", `{"cats":[22]}`), rec("technology", "Gone", `{}`), rec("category", "22", `{"name":"Web servers"}`)}}, nil, "cli", at)
	if err != nil || first.Added != 3 {
		t.Fatalf("first: %+v %v", first, err)
	}
	other, _ := st.Import(ctx, source.Batch{Source: source.Registry, Version: "r1", Ranges: map[string][]source.Range{}, Records: []source.Record{rec("provider", "acme", `{}`)}}, nil, "cli", at)
	second, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "c2", Records: []source.Record{
		rec("technology", "Nginx", `{"cats":[22,64]}`), rec("technology", "New", `{}`), rec("category", "22", `{ "name": "Web servers" }`)}}, nil, "cli", at)
	if err != nil || second.Added != 1 || second.Changed != 1 || second.Removed != 1 || second.Unchanged != 1 {
		t.Fatalf("second: %+v %v", second, err)
	}
	all, _ := st.Records(ctx)
	if len(all[source.Wappalyzer]) != 3 || len(all[source.Registry]) != 1 || other.ID == second.ID {
		t.Fatalf("records: %+v", all)
	}
	w := all[source.Wappalyzer]
	if w[0].Kind != "category" || w[1].Key != "New" || w[2].Key != "Nginx" {
		t.Fatalf("order: %+v", w)
	}
}

// Several records added, changed, removed and unchanged in one import: the stored records
// are exactly the batch's, and importing the same batch again changes nothing.
func TestImportWritesManyAddedChangedAndRemovedRecordsAtOnce(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	var first, second []source.Record
	for i := range 6 {
		first = append(first, rec("technology", fmt.Sprintf("T%d", i), fmt.Sprintf(`{"n":%d}`, i)))
	}
	first = append(first, rec("category", "1", `{"name":"One"}`), rec("category", "2", `{"name":"Two"}`))
	if r, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "c1", Records: first}, nil, "cli", at); err != nil || r.Added != 8 {
		t.Fatalf("first: %+v %v", r, err)
	}
	// T0-T2 change, T3 and category 1 stay, T4, T5 and category 2 go, N0-N3 are new
	for i := range 3 {
		second = append(second, rec("technology", fmt.Sprintf("T%d", i), fmt.Sprintf(`{"n":%d,"changed":"<&>"}`, i)))
	}
	second = append(second, rec("technology", "T3", `{ "n": 3 }`), rec("category", "1", `{"name":"One"}`))
	for i := range 3 {
		second = append(second, rec("technology", fmt.Sprintf("N%d", i), fmt.Sprintf(`{"new":[%d,"ü"]}`, i)))
	}
	second = append(second, rec("technology", "N3", `null`)) // a JSON null is a document like any other
	r, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "c2", Records: second}, nil, "cli", at)
	if err != nil || r.Added != 4 || r.Changed != 3 || r.Removed != 3 || r.Unchanged != 2 {
		t.Fatalf("second: %+v %v", r, err)
	}
	all, err := st.Records(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]any{}
	for _, g := range all[source.Wappalyzer] {
		var v any
		if err := json.Unmarshal(g.Document, &v); err != nil {
			t.Fatal(err)
		}
		got[g.Kind+"/"+g.Key] = v
	}
	want := map[string]any{}
	for _, w := range second {
		var v any
		if err := json.Unmarshal(w.Document, &v); err != nil {
			t.Fatal(err)
		}
		want[w.Kind+"/"+w.Key] = v
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("stored %v\nwant %v", got, want)
	}
	again, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "c3", Records: second}, nil, "cli", at)
	if err != nil || again.Unchanged != len(second) || again.Added+again.Changed+again.Removed != 0 {
		t.Fatalf("again: %+v %v", again, err)
	}
}

// Review Focus 2: text Postgres cannot store fails the whole import and names the record.
func TestImportRefusesTextTheDatabaseCannotStore(t *testing.T) {
	st := newStore(t)
	good := source.Batch{Source: source.Wappalyzer, Version: "c1", Records: []source.Record{{Kind: "technology", Key: "Nginx", Document: json.RawMessage(`{}`)}}}
	if _, err := st.Import(t.Context(), good, nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	bad := source.Batch{Source: source.Wappalyzer, Version: "c2", Records: []source.Record{
		{Kind: "technology", Key: "Other", Document: json.RawMessage(`{}`)},
		{Kind: "technology", Key: "Broken", Document: json.RawMessage(`{"description":"a\u0000b"}`)}}}
	_, err := st.Import(t.Context(), bad, nil, "cli", at)
	if err == nil || !strings.Contains(err.Error(), `wappalyzer technology "Broken"`) {
		t.Fatalf("err = %v", err)
	}
	all, _ := st.Records(t.Context())
	if len(all[source.Wappalyzer]) != 1 || all[source.Wappalyzer][0].Key != "Nginx" {
		t.Fatalf("the failed import changed the records: %+v", all)
	}
}

func TestImportRefusesBadDocuments(t *testing.T) {
	st := newStore(t)
	for name, doc := range map[string]string{"not json": `{`, "bad utf8": "{\"a\":\"\xff\"}", "nul in key": `{"a\u0000":1}`} {
		b := source.Batch{Source: source.Wappalyzer, Version: "v", Records: []source.Record{rec("technology", "X", doc)}}
		if _, err := st.Import(t.Context(), b, nil, "cli", at); err == nil || !strings.Contains(err.Error(), `wappalyzer technology "X"`) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// an escaped backslash followed by u0000 is plain text and storable
	b := source.Batch{Source: source.Wappalyzer, Version: "v", Records: []source.Record{rec("technology", "X", `{"a":"\\u0000"}`)}}
	if _, err := st.Import(t.Context(), b, nil, "cli", at); err != nil {
		t.Errorf("escaped backslash: %v", err)
	}
}

func TestImportRefusesUnknownSourceAndEmptyBatch(t *testing.T) {
	st := newStore(t)
	if _, err := st.Import(t.Context(), source.Batch{Source: "nope", Version: "v", Records: []source.Record{rec("k", "x", `{}`)}}, nil, "cli", at); err == nil {
		t.Error("unknown source accepted")
	}
	_, err := st.Import(t.Context(), source.Batch{Source: source.Wappalyzer, Version: "v"}, nil, "cli", at)
	if err == nil || !strings.Contains(err.Error(), "the source gave no records") {
		t.Errorf("empty batch: %v", err)
	}
}

func TestImportsListAndByID(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	var last store.ImportResult
	for i, v := range []string{"a", "b", "c"} {
		r, err := st.Import(ctx, source.Batch{Source: source.Registry, Version: v, Ranges: map[string][]source.Range{}, Records: []source.Record{rec("provider", "acme", `{"n":`+string(rune('0'+i))+`}`)}}, nil, "cli", at)
		if err != nil {
			t.Fatal(err)
		}
		last = r
	}
	rows, more, err := st.Imports(ctx, 1)
	if err != nil || more || len(rows) != 3 || rows[0].Version != "c" || rows[0].ID != last.ID {
		t.Fatalf("%+v %v %v", rows, more, err)
	}
	r := rows[0]
	if r.Status != "imported" || r.ImportedBy != "cli" || !r.StartedAt.Equal(at) || !r.FinishedAt.Equal(at) || !strings.Contains(string(r.Counts), `"changed": 1`) {
		t.Fatalf("row: %+v counts=%s", r, r.Counts)
	}
	if rows, more, _ := st.Imports(ctx, 2); len(rows) != 0 || more {
		t.Fatalf("page 2: %+v %v", rows, more)
	}
	got, err := st.ImportByID(ctx, last.ID)
	if err != nil || got.ID != last.ID {
		t.Fatalf("%+v %v", got, err)
	}
	if _, err := st.ImportByID(ctx, 999999); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

func TestAnImportKeepsItsReadersWarningsAndAMergeLeavesThem(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	warnings := []string{`technology "X" in technologies/x.json is not a JSON object; it is dropped`, "second"}
	with, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "c1", Records: []source.Record{rec("technology", "Nginx", `{}`)}}, warnings, "cli", at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(ctx, with.ID, at); err != nil {
		t.Fatal(err)
	}
	without, err := st.Import(ctx, source.Batch{Source: source.Registry, Version: "r1", Ranges: map[string][]source.Range{}, Records: []source.Record{rec("provider", "acme", `{}`)}}, nil, "cli", at)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.ImportByID(ctx, with.ID)
	if err != nil || got.Status != "merged" || !slices.Equal(got.Warnings, warnings) {
		t.Fatalf("with: %+v %v", got, err)
	}
	none, err := st.ImportByID(ctx, without.ID)
	if err != nil || none.Warnings == nil || len(none.Warnings) != 0 {
		t.Fatalf("without: %#v %v", none.Warnings, err)
	}
	rows, _, err := st.Imports(ctx, 1)
	if err != nil || len(rows) != 2 || len(rows[1].Warnings) != 2 || rows[0].Warnings == nil {
		t.Fatalf("list: %+v %v", rows, err)
	}
}

func TestImportsMorePagesFollow(t *testing.T) {
	st := newStore(t)
	for i := 0; i < store.PageSize+1; i++ {
		if _, err := st.Import(t.Context(), source.Batch{Source: source.Registry, Version: "v", Ranges: map[string][]source.Range{}, Records: []source.Record{rec("provider", "a", `{}`)}}, nil, "cli", at); err != nil {
			t.Fatal(err)
		}
	}
	rows, more, _ := st.Imports(t.Context(), 1)
	if len(rows) != store.PageSize || !more {
		t.Fatalf("page 1: %d %v", len(rows), more)
	}
	rows, more, _ = st.Imports(t.Context(), 2)
	if len(rows) != 1 || more {
		t.Fatalf("page 2: %d %v", len(rows), more)
	}
}

func TestPage(t *testing.T) {
	tooLarge := int64(math.MaxInt32/store.PageSize) + 2
	for _, c := range []struct{ in, want int64 }{
		{0, 1}, {-1, 1}, {1, 1}, {7, 7}, {math.MaxInt64, 1}, {tooLarge, 1}, {tooLarge - 1, tooLarge - 1},
	} {
		if got := store.Page(c.in); got != c.want {
			t.Errorf("Page(%d) = %d, want %d", c.in, got, c.want)
		}
	}
	if o := (store.Page(tooLarge-1) - 1) * store.PageSize; o > math.MaxInt32 {
		t.Errorf("largest page's offset %d overflows int32", o)
	}
}

// Only sources whose current committed input head has not been materialized by a successful
// merge are returned by UnmergedImports: a running or failed download does not advance the
// input head, and once a merge succeeds it consumes every source's current head.
func TestUnmergedImportsAreTheNewestOfEachSource(t *testing.T) {
	st, d := localStore(t)
	ctx := t.Context()

	// Wappalyzer: first import (merged), then a failed download (does not advance head).
	w1, err := st.Import(ctx, source.Batch{Source: source.Wappalyzer, Version: "w1", Records: []source.Record{
		rec("technology", "Nginx", `{}`),
	}}, nil, "test", at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Merge(ctx, w1.ID, at); err != nil {
		t.Fatal(err)
	}
	failedW, err := st.StartImport(ctx, source.Wappalyzer, "test", at.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.FailImport(ctx, failedW, "network error", at.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}

	// Registry: stored but unmerged (plus a later failed attempt that does not replace the head).
	reg, err := st.Import(ctx, source.Batch{
		Source:  source.Registry,
		Version: "r1",
		Records: []source.Record{rec("provider", "acme", `{}`)},
		Ranges:  map[string][]source.Range{},
	}, nil, "test", at.Add(3*time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO imports (source, version, started_at, imported_by, status) VALUES ('registry', '', now(), 'test', 'failed')`); err != nil {
		t.Fatal(err)
	}

	// CompanyCollect: stored and unmerged.
	cc, err := st.Import(ctx, source.Batch{
		Source:  source.CompanyCollect,
		Version: "c1",
		Records: []source.Record{rec("technology", "Nginx", `{}`)},
	}, nil, "test", at.Add(4*time.Minute))
	if err != nil {
		t.Fatal(err)
	}

	// A failed standalone merge row is not a source input head.
	if _, err := d.ExecContext(ctx, `INSERT INTO imports (source, version, started_at, imported_by, status) VALUES ('merge', '', now(), 'test', 'merge_failed')`); err != nil {
		t.Fatal(err)
	}

	ids, err := st.UnmergedImports(ctx)
	if err != nil || len(ids) != 2 || ids[0] != reg.ID || ids[1] != cc.ID {
		t.Fatalf("unmerged %v (want [%d %d]): %v", ids, reg.ID, cc.ID, err)
	}
	last, ok, err := st.LastImport(ctx, source.Registry)
	if err != nil || !ok || last.ID != reg.ID || last.Merged {
		t.Fatalf("last registry import %+v %v %v", last, ok, err)
	}
	lastW, ok, err := st.LastImport(ctx, source.Wappalyzer)
	if err != nil || !ok || lastW.ID != w1.ID || !lastW.Merged {
		t.Fatalf("last wappalyzer import %+v %v %v", lastW, ok, err)
	}
}

// "Merge now" has a running row of source merge of its own: a second one is refused while it
// runs, and the merge into it makes it merged, by the person who pressed it, with its end.
// A failed one ends with its end too.
func TestAMergeRunsInARowOfItsOwn(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	id, err := st.StartMerge(ctx, "owner", at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.StartMerge(ctx, "other", at); !errors.Is(err, store.ErrImportRunning) {
		t.Fatalf("a second merge while one runs: %v", err)
	}
	if _, err := st.Merge(ctx, id, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	row, err := st.ImportByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if row.Source != "merge" || row.Status != "merged" || row.ImportedBy != "owner" || !row.FinishedAt.Equal(at.Add(time.Minute)) {
		t.Fatalf("%+v", row)
	}
	id2, err := st.StartMerge(ctx, "owner", at.Add(2*time.Minute))
	if err != nil {
		t.Fatalf("after the first ended: %v", err)
	}
	if err := st.FailImport(ctx, id2, "stopped", at.Add(3*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if row, _ := st.ImportByID(ctx, id2); row.Status != "failed" || row.FinishedAt.IsZero() {
		t.Fatalf("%+v", row)
	}
}
