package store_test

import (
	"database/sql"
	"slices"
	"sync"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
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
	first, err := st.ApplyLocal(t.Context(), b, nil, "f1", at)
	if err != nil || !first.Applied || first.Added != 1 || first.ImportID == 0 {
		t.Fatalf("first: %+v %v", first, err)
	}
	second, err := st.ApplyLocal(t.Context(), b, nil, "f1", at)
	if err != nil || second.Applied {
		t.Fatalf("second: %+v %v", second, err)
	}
	if n := countLocalImports(t, d); n != 1 {
		t.Fatalf("imports rows: %d", n)
	}
}

func TestARestartKeepsAnUnpulledAccept(t *testing.T) {
	st, d := localStore(t)
	ctx := t.Context()
	b := folder(rec("product", "exim", `{"name":"Exim"}`), rec("product", "nginx", `{"name":"nginx"}`))
	if _, err := st.ApplyLocal(ctx, b, nil, "f1", at); err != nil {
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
	res, err := st.ApplyLocal(ctx, b2, map[string][]string{}, "f2", at)
	if err != nil || !slices.Equal(res.LeftAlone, []string{"exim"}) || res.Changed != 1 {
		t.Fatalf("res: %+v %v", res, err)
	}
	if got := localDoc(t, st, "exim"); got != `{"name": "Exim", "website": "https://exim.org"}` {
		t.Fatalf("exim: %s", got)
	}
	if got := localDoc(t, st, "nginx"); got != `{"name": "nginx web"}` {
		t.Fatalf("nginx: %s", got)
	}
	res, err = st.ApplyLocal(ctx, b2, map[string][]string{"exim": {"m1"}}, "f3", at)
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
	if _, err := st.ApplyLocal(ctx, folder(rec("product", "a", `{"name":"A"}`), rec("product", "b", `{"name":"B"}`)), nil, "f1", at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ApplyLocal(ctx, folder(rec("product", "a", `{"name":"A2"}`)), nil, "f2", at); err != nil {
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
			res, err := st.ApplyLocal(t.Context(), b, nil, "same", at)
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
