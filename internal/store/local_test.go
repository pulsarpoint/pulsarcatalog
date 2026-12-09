package store_test

import (
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func localStore(t *testing.T) (*store.Store, *sql.DB) {
	t.Helper()
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return store.New(d), d
}

func folder(recs ...source.Record) source.Batch {
	return source.Batch{Source: source.Local, Version: "x", Records: recs}
}

func countLocalImports(t *testing.T, d *sql.DB) int {
	t.Helper()
	var n int
	if err := d.QueryRowContext(t.Context(), `SELECT count(*) FROM imports WHERE source = 'local'`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func localDoc(t *testing.T, st *store.Store, key string) string {
	t.Helper()
	all, err := st.Records(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range all[source.Local] {
		if r.Key == key {
			return string(r.Document)
		}
	}
	return ""
}

func TestTheFolderIsAppliedOnce(t *testing.T) {
	st, d := localStore(t)
	b := folder(rec("product", "exim", `{"name":"Exim"}`))
	first, err := st.ApplyLocal(t.Context(), b, local.Pulled{}, "f1", at)
	if err != nil || !first.Applied || first.Added != 1 || first.ImportID == 0 {
		t.Fatalf("first: %+v %v", first, err)
	}
	second, err := st.ApplyLocal(t.Context(), b, local.Pulled{}, "f1", at)
	if err != nil || second.Applied {
		t.Fatalf("second: %+v %v", second, err)
	}
	if n := countLocalImports(t, d); n != 1 {
		t.Fatalf("imports rows: %d", n)
	}
}

// A folder applied before is applied again when another one was applied after it (a git
// revert, a rollback deploy): only the last applied folder is skipped.
func TestAnEarlierFolderIsAppliedAgainAfterAnother(t *testing.T) {
	st, d := localStore(t)
	ctx := t.Context()
	f1 := folder(rec("product", "exim", `{"name":"Exim"}`))
	f2 := folder(rec("product", "exim", `{"name":"Exim","website":"https://exim.org"}`))
	if res, err := st.ApplyLocal(ctx, f1, local.Pulled{}, "f1", at); err != nil || !res.Applied {
		t.Fatalf("f1: %+v %v", res, err)
	}
	if res, err := st.ApplyLocal(ctx, f2, local.Pulled{}, "f2", at); err != nil || !res.Applied {
		t.Fatalf("f2: %+v %v", res, err)
	}
	res, err := st.ApplyLocal(ctx, f1, local.Pulled{}, "f1", at)
	if err != nil || !res.Applied || res.Changed != 1 {
		t.Fatalf("f1 again (the rollback): %+v %v", res, err)
	}
	if got := localDoc(t, st, "exim"); got != `{"name": "Exim"}` {
		t.Fatalf("exim after the rollback: %s", got)
	}
	if res, err := st.ApplyLocal(ctx, f1, local.Pulled{}, "f1", at); err != nil || res.Applied {
		t.Fatalf("f1 a fourth time (it is the last one): %+v %v", res, err)
	}
	if n := countLocalImports(t, d); n != 3 {
		t.Fatalf("imports rows: %d", n)
	}
}

func TestARestartKeepsAnUnpulledAccept(t *testing.T) {
	st, d := localStore(t)
	ctx := t.Context()
	b := folder(rec("product", "exim", `{"name":"Exim"}`), rec("product", "nginx", `{"name":"nginx"}`))
	if _, err := st.ApplyLocal(ctx, b, local.Pulled{}, "f1", at); err != nil {
		t.Fatal(err)
	}
	// an accept: the record changes here and leaves a mark
	if _, err := d.ExecContext(ctx, `UPDATE source_records SET document = '{"name":"Exim","website":"https://exim.org"}', content_hash = 'accepted' WHERE source='local' AND key='exim'`); err != nil {
		t.Fatal(err)
	}
	if _, err := d.ExecContext(ctx, `INSERT INTO local_marks (key, edit_mark, edited_by, edited_at) VALUES ('exim','m1','a',now())`); err != nil {
		t.Fatal(err)
	}
	b2 := folder(rec("product", "exim", `{"name":"Exim"}`), rec("product", "nginx", `{"name":"nginx web"}`))
	res, err := st.ApplyLocal(ctx, b2, local.Pulled{}, "f2", at)
	if err != nil || !slices.Equal(res.LeftAlone, []string{"exim"}) || res.Changed != 1 {
		t.Fatalf("res: %+v %v", res, err)
	}
	if got := localDoc(t, st, "exim"); got != `{"name": "Exim", "website": "https://exim.org"}` {
		t.Fatalf("exim: %s", got)
	}
	if got := localDoc(t, st, "nginx"); got != `{"name": "nginx web"}` {
		t.Fatalf("nginx: %s", got)
	}
	res, err = st.ApplyLocal(ctx, b2, local.Pulled{Products: map[string][]string{"exim": {"m1"}}}, "f3", at)
	if err != nil || len(res.LeftAlone) != 0 || res.Changed != 1 {
		t.Fatalf("pulled: %+v %v", res, err)
	}
	if got := localDoc(t, st, "exim"); got != `{"name": "Exim"}` {
		t.Fatalf("exim after pull: %s", got)
	}
}

func TestADefinitionTheFolderDoesNotNameStays(t *testing.T) {
	st, _ := localStore(t)
	ctx := t.Context()
	if _, err := st.ApplyLocal(ctx, folder(rec("product", "a", `{"name":"A"}`), rec("product", "b", `{"name":"B"}`)), local.Pulled{}, "f1", at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApplyLocal(ctx, folder(rec("product", "a", `{"name":"A2"}`)), local.Pulled{}, "f2", at); err != nil {
		t.Fatal(err)
	}
	if localDoc(t, st, "b") == "" || localDoc(t, st, "a") != `{"name": "A2"}` {
		t.Fatal("b was removed or a not changed")
	}
}

func TestTwoAppliesAtOnceApplyOnce(t *testing.T) {
	st, d := localStore(t)
	b := folder(rec("product", "exim", `{"name":"Exim"}`))
	var wg sync.WaitGroup
	applied := make([]bool, 2)
	for i := range applied {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := st.ApplyLocal(t.Context(), b, local.Pulled{}, "same", at)
			if err != nil {
				t.Error(err)
			}
			applied[i] = res.Applied
		}()
	}
	wg.Wait()
	if applied[0] == applied[1] || countLocalImports(t, d) != 1 {
		t.Fatalf("applied %v, imports %d", applied, countLocalImports(t, d))
	}
}

func TestWriteLocalDefinitionGivesANewMark(t *testing.T) {
	st, d := localStore(t)
	ctx := t.Context()
	if _, err := st.ApplyLocal(ctx, folder(rec("product", "exim", `{"name":"Exim"}`), rec("protocol_mark", "SMTP", `{}`)), local.Pulled{}, "f1", at); err != nil {
		t.Fatal(err)
	}
	write := func(doc string) (string, int64) {
		t.Helper()
		tx, err := d.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		mark, id, err := st.WriteLocalDefinition(ctx, dbq.New(tx), "exim", json.RawMessage(doc), "admin", at)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return mark, id
	}
	m1, id1 := write(`{"name":"Exim","website":"https://exim.org"}`)
	m2, id2 := write(`{"name":"Exim","website":"https://exim.org/x"}`)
	if m1 == m2 || len(m1) != 32 || id1 == id2 {
		t.Fatalf("marks %q %q ids %d %d", m1, m2, id1, id2)
	}
	if n := countLocalImports(t, d); n != 3 {
		t.Fatalf("imports rows: %d, want 3", n)
	}
	var importID int64
	var hash string
	if err := d.QueryRowContext(ctx, `SELECT import_id, content_hash FROM source_records WHERE source='local' AND key='exim'`).Scan(&importID, &hash); err != nil {
		t.Fatal(err)
	}
	if importID != id2 || len(hash) != 64 {
		t.Fatalf("import_id %d (want %d), hash %q", importID, id2, hash)
	}
	var version, by, status string
	if err := d.QueryRowContext(ctx, `SELECT version, imported_by, status FROM imports WHERE id=$1`, id2).Scan(&version, &by, &status); err != nil || version != "accept "+m2 || by != "admin" || status != "imported" {
		t.Fatalf("import row: %q %q %q %v", version, by, status, err)
	}
	e, err := st.ExportLocal(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if e.Marks["exim"] != m2 || len(e.Marks) != 1 || !slices.Equal(e.Protocols, []string{"SMTP"}) || len(e.Definitions) != 1 {
		t.Fatalf("export: %+v", e)
	}
	if !strings.Contains(string(e.Definitions["exim"]), "exim.org/x") {
		t.Fatalf("definition: %s", e.Definitions["exim"])
	}
}

func TestWriteLocalDefinitionRefusesABadPattern(t *testing.T) {
	st, d := localStore(t)
	ctx := t.Context()
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	_, _, err = st.WriteLocalDefinition(ctx, dbq.New(tx), "x", json.RawMessage(`{"name":"X","banner_patterns":["("]}`), "admin", at)
	if err == nil {
		t.Fatal("a pattern that does not compile was written")
	}
}
