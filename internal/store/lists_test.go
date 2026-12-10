package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

// mk gives one raw record with a document made from v.
func mk(src, kind, key string, v any) []rec {
	doc, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return []rec{{src, source.Record{Kind: kind, Key: key, Document: doc}}}
}

// catalogueRecords is the small hand-built set every filter has rows for. "Gone" is in it
// only when withGone is true.
//
//	Mailhost  vendor "MailHost Inc" (its provider), two services, a DNS rule, category 1 and 2, saas
//	Solo      a header rule, no vendor, category 1
//	Bare      no rule at all
//	Dnsonly   one rule that is not evaluated (so detection_count 0, as the merge counts evaluated rules)
//	Proto     a protocol mark
//	Quarrel   two sources that disagree about its description
//	Aliased   a PulsarProtect file with the alias "Nickname"
//	Gone      (first import only)
//	OldHost   a registry provider of the first import only: a vendor the second merge retires
func catalogueRecords(withGone bool) [][]rec {
	svc := func(key, display string) registry.Service {
		return registry.Service{Key: key, DisplayName: display, Technology: "Mailhost", ServiceTypes: []string{"mail"},
			Traits: []string{}, Guidance: &registry.ServiceGuidance{HelpURL: "https://mailhost.example/help"},
			Evidence: registry.Evidence{DNSRules: []registry.DNSRule{{RecordType: "MX", MatchField: "target", MatcherType: "suffix",
				Pattern: ".mailhost.example", Confidence: 0.9,
				Lifecycle: registry.Lifecycle{Status: "active"}}}}}
	}
	prov := mk(source.Registry, "provider", "mailhost", registry.Provider{
		Document: registry.Document{Slug: "mailhost", DisplayName: "MailHost Inc", Services: []registry.Service{
			svc("mailhost.mail", "MailHost Mail"), svc("mailhost.relay", "MailHost Relay")}},
		Ranges: map[string]registry.RangeSummary{}})
	groups := [][]rec{
		prov,
		mk(source.Wappalyzer, "category", "1", map[string]any{"groups": []int{1}, "name": "Web servers", "priority": 2}),
		mk(source.Wappalyzer, "category", "2", map[string]any{"groups": []int{1}, "name": "Mail", "priority": 2}),
		mk(source.Wappalyzer, "technology", "Mailhost", map[string]any{"cats": []int{2}, "saas": true, "headers": map[string]string{"X-Mailhost": "yes"}}),
		mk(source.Wappalyzer, "technology", "Solo", map[string]any{"cats": []int{1}, "headers": map[string]string{"Server": "solo"}}),
		mk(source.Wappalyzer, "technology", "Bare", map[string]any{}),
		mk(source.Wappalyzer, "technology", "Dnsonly", map[string]any{"dns": map[string]string{"TXT": "dnsonly"}}),
		mk(source.Wappalyzer, "technology", "Proto", map[string]any{}),
		mk(source.Local, "protocol_mark", "Proto", map[string]any{}),
		mk(source.Wappalyzer, "technology", "Quarrel", map[string]any{"description": "From Wappalyzer"}),
		mk(source.Custom, "technology", "Quarrel", map[string]any{"description": "From custom"}),
		mk(source.Wappalyzer, "technology", "Aliased", map[string]any{"html": "<aliased"}),
		mk(source.Local, "product", "aliased", map[string]any{"name": "Aliased", "aliases": []string{"Nickname"}, "oss": false}),
	}
	if withGone {
		groups = append(groups, mk(source.Wappalyzer, "technology", "Gone", map[string]any{}))
		groups = append(groups, mk(source.Registry, "provider", "oldhost", registry.Provider{
			Document: registry.Document{Slug: "oldhost", DisplayName: "OldHost"}, Ranges: map[string]registry.RangeSummary{}}))
	}
	return groups
}

// catalogue imports the set and merges it; "Gone" is retired by a second import that drops it.
func catalogue(t *testing.T) *Store {
	t.Helper()
	st := newStore(t)
	importAll(t, st, catalogueRecords(true)...)
	if _, err := st.Merge(t.Context(), 0, at); err != nil {
		t.Fatal(err)
	}
	importAll(t, st, catalogueRecords(false)...)
	if _, err := st.Merge(t.Context(), 0, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	return st
}

func keysOf(t *testing.T, st *Store, f EntryFilter) []string {
	t.Helper()
	rows, _, err := st.Entries(t.Context(), f, 1)
	if err != nil {
		t.Fatalf("%+v: %v", f, err)
	}
	out := []string{}
	for _, r := range rows {
		out = append(out, r.Key)
	}
	return out
}

func TestEntriesSearchIsLiteralAndPagesAreSafe(t *testing.T) { // Review Focus 4
	st := catalogue(t)
	ctx := t.Context()
	for _, q := range []string{"%", "_", "100%_real"} {
		rows, _, err := st.Entries(ctx, EntryFilter{Search: q}, 1)
		if err != nil || len(rows) != 0 {
			t.Errorf("search %q: %d rows (%v)", q, len(rows), err)
		}
	}
	for _, page := range []int64{0, -1, math.MaxInt64} {
		if got := Page(page); got != 1 {
			t.Errorf("Page(%d) = %d", page, got)
		}
		if _, _, err := st.Entries(ctx, EntryFilter{}, page); err != nil {
			t.Errorf("page %d: %v", page, err)
		}
	}
}

func TestEntriesFilters(t *testing.T) {
	st := catalogue(t)
	for _, c := range []struct {
		name string
		f    EntryFilter
		want []string
	}{
		{"all living", EntryFilter{}, []string{"aliased", "bare", "dnsonly", "mailhost", "proto", "quarrel", "solo"}},
		{"search part of name", EntryFilter{Search: "OLO"}, []string{"solo"}},
		{"search key", EntryFilter{Search: "dns"}, []string{"dnsonly"}},
		{"search alias", EntryFilter{Search: "nickNAME"}, []string{"aliased"}},
		{"search vendor name", EntryFilter{Search: "mailhost inc"}, []string{"mailhost"}},
		{"source registry", EntryFilter{Source: "registry"}, []string{"mailhost"}},
		{"source internal definitions (local and custom)", EntryFilter{Source: "internal"}, []string{"aliased", "quarrel"}},
		{"source wappalyzer", EntryFilter{Source: "wappalyzer"}, []string{"aliased", "bare", "dnsonly", "mailhost", "proto", "quarrel", "solo"}},
		{"method dns_record", EntryFilter{Method: "dns_record"}, []string{"mailhost"}},
		{"method html", EntryFilter{Method: "html"}, []string{"aliased"}},
		{"method only evaluated", EntryFilter{Method: "dns"}, []string{}},
		{"category 1", EntryFilter{Category: 1}, []string{"solo"}},
		{"category 2", EntryFilter{Category: 2}, []string{"mailhost"}},
		{"vendor", EntryFilter{Vendor: "mailhost"}, []string{"mailhost"}},
		{"has service", EntryFilter{HasService: true}, []string{"mailhost"}},
		{"no vendor", EntryFilter{NoVendor: true}, []string{"aliased", "bare", "dnsonly", "proto", "quarrel", "solo"}},
		{"no detection", EntryFilter{NoDetection: true}, []string{"bare", "dnsonly", "proto", "quarrel"}},
		{"disagree", EntryFilter{Disagree: true}, []string{"quarrel"}},
		{"protocol", EntryFilter{Protocol: true}, []string{"proto"}},
		{"retired", EntryFilter{Retired: true}, []string{"gone"}},
		{"retired and name", EntryFilter{Retired: true, Search: "solo"}, []string{}},
		{"two filters are anded", EntryFilter{NoVendor: true, Category: 1}, []string{"solo"}},
	} {
		if got := keysOf(t, st, c.f); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
		n, err := st.CountEntries(t.Context(), c.f)
		if err != nil || int(n) != len(c.want) {
			t.Errorf("%s: count %d (%v), want %d", c.name, n, err, len(c.want))
		}
	}
}

func TestEntriesSorts(t *testing.T) {
	st := catalogue(t)
	if got := keysOf(t, st, EntryFilter{Sort: "name"}); !slices.Equal(got, keysOf(t, st, EntryFilter{})) {
		t.Errorf("name sort differs from the default: %v", got)
	}
	// the vendor's name first, entries without a vendor last (then by name)
	if got := keysOf(t, st, EntryFilter{Sort: "vendor"}); got[0] != "mailhost" || got[1] != "aliased" || got[len(got)-1] != "solo" {
		t.Errorf("vendor sort: %v", got)
	}
	// most detections first, then name
	got := keysOf(t, st, EntryFilter{Sort: "detections"})
	if got[0] != "mailhost" || !slices.Equal(got[len(got)-4:], []string{"bare", "dnsonly", "proto", "quarrel"}) {
		t.Errorf("detections sort: %v", got)
	}
	rows, _, _ := st.Entries(t.Context(), EntryFilter{Sort: "detections"}, 1)
	for i := 1; i < len(rows); i++ {
		if rows[i-1].DetectionCount < rows[i].DetectionCount {
			t.Errorf("detections not descending at %d", i)
		}
	}
}

func TestEntriesBadFilters(t *testing.T) {
	st := catalogue(t)
	for _, f := range []EntryFilter{{Source: "nope"}, {Source: "local"}, {Source: "custom"}, {Sort: "nope"}, {Method: "a b"}, {Method: "x'--"}, {Method: "a-b"}} {
		if _, _, err := st.Entries(t.Context(), f, 1); !errors.Is(err, ErrBadFilter) {
			t.Errorf("%+v: %v", f, err)
		}
		if _, err := st.CountEntries(t.Context(), f); !errors.Is(err, ErrBadFilter) {
			t.Errorf("count %+v: %v", f, err)
		}
	}
}

func TestEntriesRowShape(t *testing.T) {
	st := catalogue(t)
	rows, _, err := st.Entries(t.Context(), EntryFilter{Search: "mailhost"}, 1)
	if err != nil || len(rows) != 1 {
		t.Fatalf("%v %v", rows, err)
	}
	r := rows[0]
	if r.Vendor == nil || r.Vendor.Key != "mailhost" || r.Vendor.Name != "MailHost Inc" || r.NameFrom != "product" ||
		!slices.Equal(r.Categories, []string{"Mail"}) || r.SaaS == nil || !*r.SaaS || r.OSS != nil ||
		r.ServiceCount != 2 || r.Methods["dns_record"] != 2 || r.Retired || r.RetiredAt != nil || r.FirstSeen.Location() != time.UTC {
		t.Errorf("%+v", r)
	}
	gone, _, _ := st.Entries(t.Context(), EntryFilter{Retired: true}, 1)
	if len(gone) != 1 || !gone[0].Retired || gone[0].RetiredAt == nil || gone[0].Vendor != nil || len(gone[0].Categories) != 0 || gone[0].Sources == nil {
		t.Errorf("%+v", gone)
	}
}

func TestEntriesRetiredRowCarriesReplacedBy(t *testing.T) {
	st := catalogue(t)
	gone, _, err := st.Entries(t.Context(), EntryFilter{Retired: true}, 1)
	if err != nil || len(gone) != 1 {
		t.Fatalf("%v %v", gone, err)
	}
	if gone[0].ReplacedBy != nil {
		t.Fatalf("a retired entry with no replacement: %+v", gone[0].ReplacedBy)
	}
	if _, err := st.db.ExecContext(t.Context(), `UPDATE products SET replaced_by = 'solo' WHERE key = $1`, gone[0].Key); err != nil {
		t.Fatal(err)
	}
	gone, _, err = st.Entries(t.Context(), EntryFilter{Retired: true}, 1)
	if err != nil || len(gone) != 1 {
		t.Fatalf("%v %v", gone, err)
	}
	if r := gone[0].ReplacedBy; r == nil || r.Key != "solo" || r.Name != "Solo" {
		t.Errorf("replaced_by %+v", r)
	}
	living, _, _ := st.Entries(t.Context(), EntryFilter{Search: "mailhost"}, 1)
	if len(living) != 1 || living[0].ReplacedBy != nil {
		t.Errorf("a living entry has no replaced_by: %+v", living)
	}
}

func TestEntryFilters(t *testing.T) {
	st := catalogue(t)
	f, err := st.EntryFilters(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// one option for the internal definitions (both keys), and Nmap's
	if !slices.Equal(f.Sources, []string{"wappalyzer", "registry", "internal", "nmap"}) ||
		!slices.Equal(f.Methods, []string{"dns_record", "headers", "html"}) ||
		len(f.Categories) != 2 || f.Categories[0] != (Category{2, "Mail"}) || f.Categories[1] != (Category{1, "Web servers"}) {
		t.Errorf("%+v", f)
	}
}

func TestEntriesPaging(t *testing.T) {
	st := newStore(t)
	var names []string
	for i := 0; i < 51; i++ {
		names = append(names, fmt.Sprintf("Tech%02d", i))
	}
	importAll(t, st, wap(names...))
	if _, err := st.Merge(t.Context(), 0, at); err != nil {
		t.Fatal(err)
	}
	first, more, err := st.Entries(t.Context(), EntryFilter{}, 1)
	if err != nil || len(first) != 50 || !more {
		t.Fatalf("page 1: %d %v %v", len(first), more, err)
	}
	second, more, err := st.Entries(t.Context(), EntryFilter{}, 2)
	if err != nil || len(second) != 1 || more || second[0].Key != "tech50" {
		t.Fatalf("page 2: %v %v %v", second, more, err)
	}
	if n, err := st.CountEntries(t.Context(), EntryFilter{}); err != nil || n != 51 {
		t.Errorf("count %d %v", n, err)
	}
}

func TestEntryCategoryNamesOfEverySource(t *testing.T) {
	st := newStore(t)
	importAll(t, st,
		mk(source.Wappalyzer, "category", "1", map[string]any{"groups": []int{1}, "name": "Web servers", "priority": 2}),
		mk(source.Wappalyzer, "category", "3", map[string]any{"groups": []int{1}, "name": "Unused", "priority": 2}),
		mk(source.Custom, "category", "900", map[string]any{"name": "Email security", "priority": 1}),
		// the two sources disagree: custom wins, Wappalyzer's id 1 is only in the losing value;
		// 4242 has no category row
		mk(source.Wappalyzer, "technology", "Split", map[string]any{"cats": []int{1}}),
		mk(source.Custom, "technology", "Split", map[string]any{"cats": []int{900, 4242}}),
		mk(source.Wappalyzer, "technology", "Plain", map[string]any{}),
	)
	if _, err := st.Merge(t.Context(), 0, at); err != nil {
		t.Fatal(err)
	}
	d, err := st.Entry(t.Context(), "split")
	if err != nil {
		t.Fatal(err)
	}
	values := map[string]string{}
	for _, f := range d.Fields {
		if f.Field == "categories" {
			values[f.Source] = f.Value
		}
	}
	if values["custom"] != "900,4242" || values["wappalyzer"] != "1" {
		t.Fatalf("the sources do not disagree as the test wants: %v", values)
	}
	if want := map[string]string{"1": "Web servers", "900": "Email security"}; !maps.Equal(d.CategoryNames, want) {
		t.Errorf("category names %v, want %v", d.CategoryNames, want)
	}
	p, err := st.Entry(t.Context(), "plain")
	if err != nil || p.CategoryNames == nil || len(p.CategoryNames) != 0 {
		t.Errorf("no categories: %v %v", p.CategoryNames, err)
	}
}

func TestEntryDetail(t *testing.T) {
	st := catalogue(t)
	d, err := st.Entry(t.Context(), "mailhost")
	if err != nil {
		t.Fatal(err)
	}
	if d.Vendor == nil || d.Vendor.Name != "MailHost Inc" || len(d.Services) != 2 || d.Services[0].Key != "mailhost.mail" ||
		d.Services[1].Key != "mailhost.relay" || d.Services[0].ServiceTypes[0] != "mail" || d.Services[0].LegacyKeys == nil ||
		!strings.Contains(string(d.Services[0].Guidance), "help_url") {
		t.Errorf("vendor and services: %+v", d)
	}
	if len(d.Detections.Evaluated) != 2 || d.Detections.Evaluated[0].Method != "dns_record" || d.Detections.Evaluated[1].Method != "headers" ||
		len(d.Detections.Evaluated[0].Rules) != 2 || d.Detections.NotEvaluated == nil || len(d.Detections.NotEvaluated) != 0 {
		t.Errorf("detections: %+v", d.Detections)
	}
	r := d.Detections.Evaluated[0].Rules[0]
	if r.ServiceKey != "mailhost.mail" || r.Source != "registry" || r.Pattern != ".mailhost.example" || r.Fingerprint == "" ||
		r.Confidence == nil || r.RecordKind != "provider" || r.RecordKey != "mailhost" || r.Constraints == nil || r.Attributes == nil {
		t.Errorf("rule: %+v", r)
	}
	sources := []string{}
	for _, rc := range d.Records {
		sources = append(sources, rc.Source+"/"+rc.Kind+"/"+rc.Key)
		if len(rc.Document) == 0 {
			t.Errorf("record %s has no document", rc.Key)
		}
	}
	if !slices.Equal(sources, []string{"registry/provider/mailhost", "wappalyzer/technology/Mailhost"}) {
		t.Errorf("records %v", sources)
	}
	if len(d.Categories) != 1 || d.Categories[0].Name != "Mail" || len(d.Names) == 0 || d.Aliases == nil || d.Relations == nil || d.Pricing == nil {
		t.Errorf("parts: %+v", d)
	}

	q, err := st.Entry(t.Context(), "quarrel")
	if err != nil || len(q.Fields) != 2 || q.Fields[0].Source != "custom" || !q.Fields[0].Wins ||
		q.Fields[1].Source != "wappalyzer" || q.Fields[1].Wins || q.Fields[0].Field != "description" {
		t.Errorf("fields: %+v %v", q.Fields, err)
	}
	a, _ := st.Entry(t.Context(), "aliased")
	if len(a.Aliases) != 1 || a.Aliases[0].Alias != "Nickname" || a.Aliases[0].Source != "local" || a.OSS == nil || *a.OSS {
		t.Errorf("aliases: %+v", a.Aliases)
	}
	n, _ := st.Entry(t.Context(), "dnsonly")
	if len(n.Detections.Evaluated) != 0 || len(n.Detections.NotEvaluated) != 1 || n.Detections.NotEvaluated[0].Method != "dns" {
		t.Errorf("not evaluated: %+v", n.Detections)
	}
	g, err := st.Entry(t.Context(), "gone")
	if err != nil || !g.Retired || g.RetiredAt == nil || g.Vendor != nil {
		t.Errorf("retired: %+v %v", g, err)
	}
	if _, err := st.Entry(t.Context(), "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing: %v", err)
	}
}
