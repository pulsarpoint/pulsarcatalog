package store_test

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbtest"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func newStoreDB(t *testing.T) (*store.Store, *sql.DB) {
	t.Helper()
	d, err := db.Open(t.Context(), dbtest.New(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	return store.New(d), d
}

func countRows(t *testing.T, d *sql.DB, q string, args ...any) int {
	t.Helper()
	var n int
	if err := d.QueryRowContext(t.Context(), q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func iconBatch(src string, icons ...source.Icon) source.Batch {
	return source.Batch{Source: src, Version: "v", Records: []source.Record{rec("technology", "X", `{}`)}, Icons: icons}
}

func svg(kind, name, body string) source.Icon {
	return source.Icon{Kind: kind, Name: name, Data: []byte("<svg>" + body + "</svg>")}
}

// The same content under two names, and from two sources, is one blob; each name is a ref.
func TestTheSameContentUnderTwoNamesIsOneBlob(t *testing.T) {
	st, d := newStoreDB(t)
	res, err := st.Import(t.Context(), iconBatch(source.Wappalyzer, svg("product", "A.svg", "same"), svg("product", "B.svg", "same"),
		svg("product", "C.svg", "other")), nil, "cli", at)
	if err != nil || res.Icons != 3 || res.IconFilesNew != 2 {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = st.Import(t.Context(), iconBatch(source.CompanyCollect, svg("vendor", "a.svg", "same")), nil, "cli", at)
	if err != nil || res.Icons != 1 || res.IconFilesNew != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if n := countRows(t, d, `SELECT count(*) FROM icon_blobs`); n != 2 {
		t.Fatalf("%d blobs", n)
	}
	if n := countRows(t, d, `SELECT count(*) FROM icon_refs`); n != 4 {
		t.Fatalf("%d refs", n)
	}
	var counts string
	if err := d.QueryRowContext(t.Context(), `SELECT counts::text FROM imports WHERE id = $1`, res.ID).Scan(&counts); err != nil ||
		!strings.Contains(counts, `"icons": 1`) || !strings.Contains(counts, `"icon_files_new": 0`) {
		t.Fatalf("%s %v", counts, err)
	}
}

// An import replaces its source's refs, and a blob nothing names any more (and no version
// lists) is removed; a source that brings no icons leaves them alone.
func TestABlobNothingNamesIsRemoved(t *testing.T) {
	st, d := newStoreDB(t)
	if _, err := st.Import(t.Context(), iconBatch(source.Wappalyzer, svg("product", "A.svg", "a"), svg("product", "B.svg", "b")), nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Import(t.Context(), source.Batch{Source: source.Registry, Version: "r", Records: []source.Record{rec("provider", "p", `{}`)}}, nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, d, `SELECT count(*) FROM icon_refs`); n != 2 {
		t.Fatalf("another source's import changed the refs: %d", n)
	}
	if _, err := st.Import(t.Context(), iconBatch(source.Wappalyzer, svg("product", "A.svg", "a")), nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, d, `SELECT count(*) FROM icon_blobs`); n != 1 {
		t.Fatalf("%d blobs", n)
	}
	if n := countRows(t, d, `SELECT count(*) FROM icon_refs WHERE name = 'A.svg'`); n != 1 {
		t.Fatalf("%d refs of A.svg", n)
	}
}

// A batch's icons are checked before anything is stored: an icon that is not SVG or PNG by its
// name and start, one with a path, one twice, one of another kind, and icons of a source that
// brings none refuse the import.
func TestAnImportRefusesAnIconItCannotPublish(t *testing.T) {
	st, d := newStoreDB(t)
	for _, b := range []source.Batch{
		iconBatch(source.Wappalyzer, source.Icon{Kind: "product", Name: "A.svg", Data: []byte("GIF89a")}),
		iconBatch(source.Wappalyzer, svg("product", "a/b.svg", "x")),
		iconBatch(source.Wappalyzer, svg("product", "A.svg", "x"), svg("product", "A.svg", "y")),
		iconBatch(source.Wappalyzer, svg("technology", "A.svg", "x")),
		iconBatch(source.Registry, svg("product", "A.svg", "x")),
	} {
		if _, err := st.Import(t.Context(), b, nil, "cli", at); err == nil {
			t.Errorf("%+v was imported", b.Icons)
		}
	}
	if n := countRows(t, d, `SELECT count(*) FROM icon_blobs`) + countRows(t, d, `SELECT count(*) FROM imports`); n != 0 {
		t.Fatalf("%d rows stored", n)
	}
}

// An icon of 1,419,324 bytes (the largest measured) and a larger one are stored whole.
func TestALargeIconIsStoredWhole(t *testing.T) {
	st, d := newStoreDB(t)
	for _, size := range []int{1_419_324, 3 << 20} {
		data := []byte("<svg>" + strings.Repeat("x", size-11) + "</svg>")
		if _, err := st.Import(t.Context(), iconBatch(source.Wappalyzer, source.Icon{Kind: "product", Name: "Big.svg", Data: data}), nil, "cli", at); err != nil {
			t.Fatal(err)
		}
		var got []byte
		if err := d.QueryRowContext(t.Context(), `SELECT b.data FROM icon_blobs b JOIN icon_refs r ON r.sha256 = b.sha256 WHERE r.name = 'Big.svg'`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if len(got) != size || string(got) != string(data) {
			t.Fatalf("%d bytes stored of %d", len(got), size)
		}
	}
}
