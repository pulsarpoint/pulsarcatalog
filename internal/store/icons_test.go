package store_test

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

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
	if _, err := st.Import(t.Context(), source.Batch{Source: source.Registry, Version: "r", Records: []source.Record{rec("provider", "p", `{}`)},
		Ranges: map[string][]source.Range{}}, nil, "cli", at); err != nil {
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
		func() source.Batch {
			b := iconBatch(source.Registry, svg("product", "A.svg", "x"))
			b.Ranges = map[string][]source.Range{}
			return b
		}(),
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

// Icons and address ranges live side by side, each source touching only its own: a Wappalyzer
// or companycollect import keeps the registry's ranges, and a registry import keeps every icon
// and ref (it neither replaces nor prunes them).
func TestIconsAndRangesEachStayWithTheirOwnSource(t *testing.T) {
	st, d := newStoreDB(t)
	if _, err := st.Import(t.Context(), registryFixture(t), nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	ranges := countRows(t, d, `SELECT count(*) FROM provider_ranges`)
	if ranges == 0 {
		t.Fatal("no ranges stored")
	}
	if _, err := st.Import(t.Context(), iconBatch(source.Wappalyzer, svg("product", "A.svg", "a")), nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Import(t.Context(), iconBatch(source.CompanyCollect, svg("vendor", "b.svg", "b")), nil, "cli", at); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, d, `SELECT count(*) FROM provider_ranges`); n != ranges {
		t.Fatalf("an icon source's import changed the ranges: %d of %d", n, ranges)
	}
	// an unreferenced blob is left for the registry's import to (not) prune
	if _, err := d.ExecContext(t.Context(), `INSERT INTO icon_blobs (sha256, bytes, content_type, data) VALUES ($1, 6, 'image/svg+xml', '<svg/>')`,
		strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Import(t.Context(), registryFixture(t), nil, "cli", at.Add(1)); err != nil {
		t.Fatal(err)
	}
	if n := countRows(t, d, `SELECT count(*) FROM icon_refs`); n != 2 {
		t.Fatalf("the registry's import changed the icon refs: %d", n)
	}
	if n := countRows(t, d, `SELECT count(*) FROM icon_blobs`); n != 3 {
		t.Fatalf("the registry's import pruned icons: %d blobs", n)
	}
	if n := countRows(t, d, `SELECT count(*) FROM provider_ranges`); n != ranges {
		t.Fatalf("%d ranges of %d", n, ranges)
	}
}
