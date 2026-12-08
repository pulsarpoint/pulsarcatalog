package catalog_test

import (
	"encoding/json"
	"sort"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// withIcons is a Wappalyzer batch of version v with one technology per icon (named after the
// file, without its extension), each naming its icon, and the icons' bytes: name → content.
func withIcons(v string, icons map[string]string) source.Batch {
	b := batch(v)
	names := make([]string, 0, len(icons))
	for n := range icons {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		tech := strings.TrimSuffix(strings.TrimSuffix(n, ".svg"), ".png")
		b.Records = append(b.Records, source.Record{Kind: "technology", Key: tech,
			Document: json.RawMessage(`{"cats":[1],"icon":"` + n + `","headers":{"Server":"` + strings.ToLower(tech) + `"}}`)})
		b.Icons = append(b.Icons, source.Icon{Kind: source.IconProduct, Name: n, Data: []byte(icons[n])})
	}
	return b
}

// svgOf is an SVG file whose content is body.
func svgOf(body string) string { return `<svg xmlns="http://www.w3.org/2000/svg">` + body + `</svg>` }

// An import that changes a name's content while the newest version still lists the old one
// keeps the old blob: a push of that version still finds it. The next version replaces the
// list kept beside the file, and the old blob, which nothing names, is removed.
func TestAChangedIconKeepsTheOldBlobUntilANewerVersionIsMade(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	old, changed := svgOf("old"), svgOf("new")
	if _, _, v, err := svc.Import(t.Context(), withIcons("a", map[string]string{"Foo.svg": old, "Bar.svg": svgOf("bar")}), nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	if n := e.count(`SELECT count(*) FROM published_icons WHERE version = 1`); n != 2 {
		t.Fatalf("version 1 lists %d icons", n)
	}
	e.storeImport(withIcons("b", map[string]string{"Foo.svg": changed, "Bar.svg": svgOf("bar")}))
	if n := e.count(`SELECT count(*) FROM icon_blobs WHERE sha256 = $1`, sum([]byte(old))); n != 1 {
		t.Fatal("the blob the newest version lists was removed by the import")
	}
	if v, err := svc.Make(t.Context()); err != nil || v != 2 {
		t.Fatalf("made %d: %v", v, err)
	}
	if n := e.count(`SELECT count(*) FROM published_icons WHERE version = 2 AND name = 'Foo.svg' AND sha256 = $1`, sum([]byte(changed))); n != 1 {
		t.Fatal("version 2's list is not kept")
	}
	if n := e.count(`SELECT count(*) FROM published_icons WHERE version <> 2`); n != 0 {
		t.Fatalf("%d rows of an older list are kept", n)
	}
	if n := e.count(`SELECT count(*) FROM icon_blobs WHERE sha256 = $1`, sum([]byte(old))); n != 0 {
		t.Fatal("the blob nothing names is kept after the newer version")
	}
	if n := e.count(`SELECT count(*) FROM icon_blobs`); n != 2 {
		t.Fatalf("%d blobs", n)
	}
	// the version's file lists the same icons as the table
	s := decode(t, e.kept().File)
	if len(s.Icons) != 2 || s.Icons[1].Name != "Foo.svg" || s.Icons[1].SHA256 != sum([]byte(changed)) || s.Icons[1].Bytes != int64(len(changed)) {
		t.Fatalf("%+v", s.Icons)
	}
}
