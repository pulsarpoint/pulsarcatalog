package store

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

func vendorKeys(t *testing.T, st *Store, f VendorFilter) []string {
	t.Helper()
	rows, _, err := st.Vendors(t.Context(), f, 1)
	if err != nil {
		t.Fatalf("%+v: %v", f, err)
	}
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Key)
	}
	return out
}

func TestVendorsFilters(t *testing.T) {
	st := catalogue(t)
	for _, c := range []struct {
		name string
		f    VendorFilter
		want []string
	}{
		{"living", VendorFilter{}, []string{"mailhost"}},
		{"search name any case", VendorFilter{Search: "MAILHOST inc"}, []string{"mailhost"}},
		{"search key", VendorFilter{Search: "ailho"}, []string{"mailhost"}},
		{"search literal", VendorFilter{Search: "%"}, []string{}},
		{"source registry", VendorFilter{Source: "registry"}, []string{"mailhost"}},
		{"retired", VendorFilter{Retired: true}, []string{"oldhost"}},
		{"retired and search", VendorFilter{Retired: true, Search: "mailhost"}, []string{}},
		{"sort products", VendorFilter{Sort: "products"}, []string{"mailhost"}},
	} {
		if got := vendorKeys(t, st, c.f); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		n, err := st.CountVendors(t.Context(), c.f)
		if err != nil || int(n) != len(c.want) {
			t.Errorf("%s: count %d (%v), want %d", c.name, n, err, len(c.want))
		}
	}
	for _, f := range []VendorFilter{{Source: "nope"}, {Source: "local"}, {Source: "custom"}, {Source: "nmap"}, {Sort: "nope"}} {
		if _, _, err := st.Vendors(t.Context(), f, 1); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: %v", f, err)
		}
		if _, err := st.CountVendors(t.Context(), f); !errors.Is(err, ErrBadFilter) {
			t.Errorf("count %+v: %v", f, err)
		}
	}
}

func TestVendorsSearchCountry(t *testing.T) {
	st := newStore(t)
	var recs []rec
	for _, d := range []registry.Document{
		{Slug: "shamrock", DisplayName: "Shamrock Hosting", Country: "Ireland"},
		{Slug: "maple", DisplayName: "Maple Hosting", Country: "Canada"},
	} {
		recs = append(recs, mk(source.Registry, "provider", d.Slug, registry.Provider{Document: d, Ranges: map[string]registry.RangeSummary{}})...)
	}
	importAll(t, st, recs)
	if _, err := st.Merge(t.Context(), 0, at); err != nil {
		t.Fatal(err)
	}
	f := VendorFilter{Search: "IREL"}
	if got := vendorKeys(t, st, f); !slices.Equal(got, []string{"shamrock"}) {
		t.Errorf("search country: %v, want [shamrock]", got)
	}
	if n, err := st.CountVendors(t.Context(), f); err != nil || n != 1 {
		t.Errorf("count %d (%v), want 1", n, err)
	}
}

func TestVendorsRowsAndProductCount(t *testing.T) {
	st := catalogue(t)
	rows, _, err := st.Vendors(t.Context(), VendorFilter{}, 1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%v %v", rows, err)
	}
	r := rows[0]
	if r.Name != "MailHost Inc" || r.ProductCount != 1 || r.Retired || r.Sources == nil || !slices.Contains(r.Sources, "registry") {
		t.Errorf("%+v", r)
	}
	old, _, _ := st.Vendors(t.Context(), VendorFilter{Retired: true}, 1)
	if len(old) != 1 || !old[0].Retired || old[0].ProductCount != 0 {
		t.Errorf("%+v", old)
	}
}

func TestVendorsSortProductsAndPaging(t *testing.T) {
	st := newStore(t)
	// 51 registry providers, one product each for the first (zz) so the products sort puts it first.
	var recs []rec
	for i := 0; i < 51; i++ {
		slug := fmt.Sprintf("v%02d", i)
		doc := registry.Document{Slug: slug, DisplayName: "Vendor " + slug}
		if i == 50 {
			doc.Services = []registry.Service{{Key: slug + ".mail", DisplayName: "Mail", Technology: "Vendor " + slug, ServiceTypes: []string{"mail"},
				Traits: []string{}, Guidance: &registry.ServiceGuidance{}}}
		}
		recs = append(recs, mk(source.Registry, "provider", slug, registry.Provider{Document: doc, Ranges: map[string]registry.RangeSummary{}})...)
	}
	importAll(t, st, recs)
	if _, err := st.Merge(t.Context(), 0, at); err != nil {
		t.Fatal(err)
	}
	first, more, err := st.Vendors(t.Context(), VendorFilter{Sort: "products"}, 1)
	if err != nil || len(first) != 50 || !more || first[0].Key != "v50" || first[0].ProductCount != 1 {
		t.Fatalf("page 1: %d %v %v %+v", len(first), more, err, first[0])
	}
	seen := 0
	for p := int64(1); ; p++ {
		rows, more, err := st.Vendors(t.Context(), VendorFilter{}, p)
		if err != nil {
			t.Fatal(err)
		}
		seen += len(rows)
		if !more {
			break
		}
	}
	n, err := st.CountVendors(t.Context(), VendorFilter{})
	if err != nil || int(n) != seen || seen != 51 {
		t.Errorf("count %d (%v), walked %d", n, err, seen)
	}
}

func TestVendorDetail(t *testing.T) {
	st := catalogue(t)
	v, err := st.Vendor(t.Context(), "mailhost")
	if err != nil {
		t.Fatal(err)
	}
	if v.Name != "MailHost Inc" || v.Retired || v.RetiredAt != nil || v.CPEVendors == nil || v.ProviderKeys == nil || v.Aliases == nil {
		t.Errorf("%+v", v)
	}
	if len(v.Fields) == 0 || v.Fields[0].Field != "name" || !v.Fields[0].Wins || v.Fields[0].Source != "registry" {
		t.Errorf("fields: %+v", v.Fields)
	}
	if len(v.Products) != 1 || v.Products[0].Key != "mailhost" || v.Products[0].DetectionCount != 3 ||
		v.Products[0].ServiceCount != 2 || v.Products[0].Retired {
		t.Errorf("products: %+v", v.Products)
	}
	o, err := st.Vendor(t.Context(), "oldhost")
	if err != nil || !o.Retired || o.RetiredAt == nil || o.Products == nil || len(o.Products) != 0 {
		t.Errorf("retired: %+v %v", o, err)
	}
	if _, err := st.Vendor(t.Context(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}

func detKeys(t *testing.T, st *Store, f DetectionFilter) []string {
	t.Helper()
	rows, _, err := st.Detections(t.Context(), f, 1)
	if err != nil {
		t.Fatalf("%+v: %v", f, err)
	}
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Product.Key+"/"+r.Method)
	}
	return out
}

func TestDetectionsSearch(t *testing.T) {
	st := catalogue(t)
	yes, no := true, false
	for _, c := range []struct {
		name string
		f    DetectionFilter
		want []string
	}{
		{"all, in order", DetectionFilter{}, []string{"dnsonly/dns", "mailhost/dns_record", "mailhost/dns_record",
			"solo/headers", "mailhost/headers", "aliased/html"}},
		{"header whatever the case", DetectionFilter{Search: "X-MAILHOST"}, []string{"mailhost/headers"}},
		{"header lower", DetectionFilter{Search: "x-mailhost"}, []string{"mailhost/headers"}},
		{"in the pattern", DetectionFilter{Search: ".MAILHOST.example"}, []string{"mailhost/dns_record", "mailhost/dns_record"}},
		{"literal", DetectionFilter{Search: "%"}, []string{}},
		{"method", DetectionFilter{Method: "headers"}, []string{"solo/headers", "mailhost/headers"}},
		{"source", DetectionFilter{Source: "registry"}, []string{"mailhost/dns_record", "mailhost/dns_record"}},
		{"evaluated only", DetectionFilter{Evaluated: &yes}, []string{"mailhost/dns_record", "mailhost/dns_record",
			"solo/headers", "mailhost/headers", "aliased/html"}},
		{"not evaluated only", DetectionFilter{Evaluated: &no}, []string{"dnsonly/dns"}},
		{"anded", DetectionFilter{Method: "headers", Search: "solo"}, []string{"solo/headers"}},
	} {
		if got := detKeys(t, st, c.f); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		n, err := st.CountDetections(t.Context(), c.f)
		if err != nil || int(n.Total) != len(c.want) {
			t.Errorf("%s: count %d (%v), want %d", c.name, n.Total, err, len(c.want))
		}
		notEvaluated := 0
		for _, k := range c.want {
			if k == "dnsonly/dns" {
				notEvaluated++
			}
		}
		if int(n.NotEvaluated) != notEvaluated {
			t.Errorf("%s: not evaluated %d, want %d", c.name, n.NotEvaluated, notEvaluated)
		}
	}
}

func TestDetectionsRowAndFilters(t *testing.T) {
	st := catalogue(t)
	rows, _, err := st.Detections(t.Context(), DetectionFilter{Method: "dns_record"}, 1)
	if err != nil || len(rows) != 2 {
		t.Fatalf("%v %v", rows, err)
	}
	r := rows[0]
	if r.Fingerprint == "" || r.Product.Key != "mailhost" || r.Product.Name == "" || r.ServiceKey != "mailhost.mail" ||
		r.Source != "registry" || r.Pattern != ".mailhost.example" || r.Confidence == nil || !r.Evaluated ||
		r.Constraints == nil || r.Attributes == nil || rows[1].ServiceKey != "mailhost.relay" {
		t.Errorf("%+v", r)
	}
	m, err := st.DetectionMethods(t.Context())
	if err != nil || !slices.Equal(m, []string{"dns", "dns_record", "headers", "html"}) {
		t.Errorf("methods %v %v", m, err)
	}
	for _, f := range []DetectionFilter{{Source: "nope"}, {Source: "local"}, {Source: "custom"}, {Source: "nmap"}, {Method: "a b"}, {Method: "x'--"}, {Method: "a-b"}} {
		if _, _, err := st.Detections(t.Context(), f, 1); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: %v", f, err)
		}
		if _, err := st.CountDetections(t.Context(), f); !errors.Is(err, ErrBadFilter) {
			t.Errorf("count %+v: %v", f, err)
		}
	}
}

func TestDetectionsPagingTotal(t *testing.T) {
	st := newStore(t)
	var recs []rec
	for i := 0; i < 55; i++ {
		recs = append(recs, mk(source.Wappalyzer, "technology", fmt.Sprintf("Tech%02d", i), map[string]any{"html": fmt.Sprintf("<t%02d", i)})...)
	}
	importAll(t, st, recs)
	if _, err := st.Merge(t.Context(), 0, at); err != nil {
		t.Fatal(err)
	}
	seen, last := 0, ""
	for p := int64(1); ; p++ {
		rows, more, err := st.Detections(t.Context(), DetectionFilter{}, p)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rows {
			if key := r.Subject + r.Pattern + r.Product.Key; key < last {
				t.Errorf("not in order at %s", key)
			} else {
				last = key
			}
		}
		seen += len(rows)
		if !more {
			break
		}
	}
	n, err := st.CountDetections(t.Context(), DetectionFilter{})
	if err != nil || int(n.Total) != seen || seen != 55 || n.NotEvaluated != 0 {
		t.Errorf("count %+v (%v), walked %d", n, err, seen)
	}
}

func TestImportsNewestAndCount(t *testing.T) {
	st := catalogue(t)
	m, err := st.NewestImports(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// the internal definitions (local, custom) are no import: they are left out
	if len(m) != 3 {
		t.Fatalf("%d sources: %v", len(m), m)
	}
	for _, src := range []string{source.Wappalyzer, source.Registry, "merge"} {
		r, ok := m[src]
		if !ok || r.Source != src {
			t.Errorf("%s: %+v", src, r)
			continue
		}
		var newest int64
		if err := st.db.QueryRowContext(t.Context(), `SELECT max(id) FROM imports WHERE source = $1`, src).Scan(&newest); err != nil || newest != r.ID {
			t.Errorf("%s: newest is %d, got %d (%v)", src, newest, r.ID, err)
		}
	}
	n, err := st.CountImports(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for p := int64(1); ; p++ {
		rows, more, err := st.Imports(t.Context(), p)
		if err != nil {
			t.Fatal(err)
		}
		seen += len(rows)
		if !more {
			break
		}
	}
	if int(n) != seen || n != int64(count(t, st, `SELECT count(*) FROM imports WHERE source NOT IN ('local', 'custom')`)) ||
		count(t, st, `SELECT count(*) FROM imports WHERE source IN ('local', 'custom')`) == 0 {
		t.Errorf("count %d, walked %d", n, seen)
	}
}

// The one option for the internal definitions selects what comes from either key (local or
// custom) and nothing else, in the vendors, the entries and the rules, with the counts.
func TestTheInternalDefinitionsFilter(t *testing.T) {
	st := newStore(t)
	importAll(t, st,
		mk(source.Registry, "provider", "mailhost", registry.Provider{Document: registry.Document{Slug: "mailhost", DisplayName: "MailHost"},
			Ranges: map[string]registry.RangeSummary{}}),
		mk(source.Custom, "vendor", "acme", map[string]any{"vendor": "acme", "name": "Acme"}),
		mk(source.Custom, "technology", "Acme Mail", map[string]any{"vendor": "acme", "dns": map[string][]string{"TXT": {"acme-verify="}}}),
		mk(source.Wappalyzer, "technology", "Solo", map[string]any{"headers": map[string]string{"Server": "solo"}}),
		mk(source.Local, "product", "own", map[string]any{"name": "Own", "aliases": []string{"Owned"}}),
	)
	if _, err := st.Merge(t.Context(), 0, at); err != nil {
		t.Fatal(err)
	}
	if got := vendorKeys(t, st, VendorFilter{Source: "internal"}); !slices.Equal(got, []string{"acme"}) {
		t.Errorf("vendors %v", got)
	}
	if n, err := st.CountVendors(t.Context(), VendorFilter{Source: "internal"}); err != nil || n != 1 {
		t.Errorf("vendors count %d %v", n, err)
	}
	if got := vendorKeys(t, st, VendorFilter{Source: "registry"}); !slices.Equal(got, []string{"mailhost"}) {
		t.Errorf("registry vendors %v", got)
	}
	if got := keysOf(t, st, EntryFilter{Source: "internal"}); !slices.Equal(got, []string{"acme-mail", "own"}) {
		t.Errorf("entries %v", got)
	}
	if n, err := st.CountEntries(t.Context(), EntryFilter{Source: "internal"}); err != nil || n != 2 {
		t.Errorf("entries count %d %v", n, err)
	}
	rows, _, err := st.Detections(t.Context(), DetectionFilter{Source: "internal"}, 1)
	if err != nil || len(rows) != 1 || rows[0].Source != source.Custom || rows[0].Product.Key != "acme-mail" {
		t.Errorf("rules %+v %v", rows, err)
	}
	if n, err := st.CountDetections(t.Context(), DetectionFilter{Source: "internal"}); err != nil || n.Total != 1 {
		t.Errorf("rules count %+v %v", n, err)
	}
}

// The icon filter of entries and vendors (has one / has none), in SQL with the counts, and the
// file each row's icon or logo resolves to (its sha256; "" when there is no file): a name with no
// stored file is "none", as is no name at all.
func TestTheIconFilterAndTheIconFile(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	logo := []byte("<svg>same</svg>")
	w := source.Batch{Source: source.Wappalyzer, Version: "w", Records: []source.Record{
		{Kind: "technology", Key: "Alpha", Document: []byte(`{"icon":"Alpha.svg"}`)},
		{Kind: "technology", Key: "Beta", Document: []byte(`{"icon":"Missing.svg"}`)},
		{Kind: "technology", Key: "Gamma", Document: []byte(`{}`)}},
		Icons: []source.Icon{{Kind: source.IconProduct, Name: "Alpha.svg", Data: logo}}}
	c := source.Batch{Source: source.Custom, Version: "c", Records: []source.Record{
		{Kind: "vendor", Key: "acme", Document: []byte(`{"vendor":"acme","name":"Acme","icon":"acme.svg"}`)},
		{Kind: "vendor", Key: "bare", Document: []byte(`{"vendor":"bare","name":"Bare"}`)}},
		Icons: []source.Icon{{Kind: source.IconVendor, Name: "acme.svg", Data: logo}}}
	for _, b := range []source.Batch{w, c} {
		if _, err := st.Import(ctx, b, nil, "cli", at); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Merge(ctx, 0, at); err != nil {
		t.Fatal(err)
	}
	sha := fmt.Sprintf("%x", sha256.Sum256(logo))
	for _, cs := range []struct {
		icon string
		want []string
	}{{"", []string{"alpha", "beta", "gamma"}}, {"yes", []string{"alpha"}}, {"no", []string{"beta", "gamma"}}} {
		f := EntryFilter{Icon: cs.icon}
		if got := keysOf(t, st, f); !slices.Equal(got, cs.want) {
			t.Errorf("entries icon=%q: %v, want %v", cs.icon, got, cs.want)
		}
		if n, err := st.CountEntries(ctx, f); err != nil || int(n) != len(cs.want) {
			t.Errorf("entries icon=%q: count %d %v", cs.icon, n, err)
		}
	}
	rows, _, err := st.Entries(ctx, EntryFilter{}, 1)
	if err != nil || rows[0].Icon != "Alpha.svg" || rows[0].IconSHA256 != sha || rows[1].Icon != "Missing.svg" || rows[1].IconSHA256 != "" ||
		rows[2].Icon != "" || rows[2].IconSHA256 != "" {
		t.Errorf("entry rows %+v %v", rows, err)
	}
	if e, err := st.Entry(ctx, "alpha"); err != nil || e.Icon != "Alpha.svg" || e.IconSHA256 != sha {
		t.Errorf("entry %v %v", e.IconSHA256, err)
	}
	for _, cs := range []struct {
		icon string
		want []string
	}{{"", []string{"acme", "bare"}}, {"yes", []string{"acme"}}, {"no", []string{"bare"}}} {
		f := VendorFilter{Icon: cs.icon}
		if got := vendorKeys(t, st, f); !slices.Equal(got, cs.want) {
			t.Errorf("vendors icon=%q: %v, want %v", cs.icon, got, cs.want)
		}
		if n, err := st.CountVendors(ctx, f); err != nil || int(n) != len(cs.want) {
			t.Errorf("vendors icon=%q: count %d %v", cs.icon, n, err)
		}
	}
	vrows, _, err := st.Vendors(ctx, VendorFilter{}, 1)
	if err != nil || vrows[0].Icon != "acme.svg" || vrows[0].IconSHA256 != sha || vrows[1].IconSHA256 != "" {
		t.Errorf("vendor rows %+v %v", vrows, err)
	}
	if v, err := st.Vendor(ctx, "acme"); err != nil || v.IconSHA256 != sha {
		t.Errorf("vendor %v %v", v.IconSHA256, err)
	}
	for _, bad := range []string{"maybe", "1"} {
		if _, _, err := st.Entries(ctx, EntryFilter{Icon: bad}, 1); !errors.Is(err, ErrBadFilter) {
			t.Errorf("entries icon=%q: %v", bad, err)
		}
		if _, _, err := st.Vendors(ctx, VendorFilter{Icon: bad}, 1); !errors.Is(err, ErrBadFilter) {
			t.Errorf("vendors icon=%q: %v", bad, err)
		}
	}
}
