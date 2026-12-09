package api_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

type rangeCounts struct {
	Active  int `json:"active"`
	Missing int `json:"missing"`
	Removed int `json:"removed"`
	Other   int `json:"other"`
}

type rangeItem struct {
	Provider *struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	} `json:"provider"`
	ServiceKey    string  `json:"service_key"`
	CIDR          string  `json:"cidr"`
	Region        string  `json:"region"`
	FeedTag       string  `json:"feed_tag"`
	Confidence    float64 `json:"confidence"`
	Note          string  `json:"note"`
	Source        string  `json:"source"`
	Collector     string  `json:"collector"`
	SourceURL     string  `json:"source_url"`
	SourceVersion string  `json:"source_version"`
	Status        string  `json:"status"`
	FirstSeen     string  `json:"first_seen"`
	LastSeen      string  `json:"last_seen"`
	MissingSince  string  `json:"missing_since"`
	RemovedAt     string  `json:"removed_at"`
	RemovalAction string  `json:"removal_action"`
	RestoredAt    string  `json:"restored_at"`
}

type rangeList struct {
	Items    []rangeItem `json:"items"`
	Page     int         `json:"page"`
	PageSize int         `json:"page_size"`
	HasMore  bool        `json:"has_more"`
	Total    int         `json:"total"`
	Totals   rangeCounts `json:"totals"`
	Import   struct {
		Skipped         int `json:"skipped"`
		DatesUnreadable int `json:"dates_unreadable"`
		Masked          int `json:"masked"`
	} `json:"import"`
	Query struct {
		Kind string `json:"kind"`
		Net  string `json:"net"`
	} `json:"query"`
	Provider *struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	} `json:"provider"`
	Filters struct {
		Services  []string `json:"services"`
		Sources   []string `json:"sources"`
		Providers []struct {
			Slug string `json:"slug"`
			Name string `json:"name"`
		} `json:"providers"`
	} `json:"filters"`
	Source *providerSource `json:"source"`
}

func cidrsOf(items []rangeItem) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.CIDR
		if it.Provider != nil {
			out[i] = it.Provider.Slug + " " + it.CIDR
		}
	}
	return out
}

// allRanges reads every page of a ranges list (path has its query, without page) in order.
func allRanges(t *testing.T, e *env, c *http.Cookie, path string) []rangeItem {
	t.Helper()
	var out []rangeItem
	for page := 1; ; page++ {
		var l rangeList
		get(t, e, c, fmt.Sprintf("%s&page=%d", path, page), &l)
		if l.Page != page || l.PageSize != 50 || len(l.Items) > 50 {
			t.Fatalf("page %d: %+v", page, l)
		}
		out = append(out, l.Items...)
		if !l.HasMore {
			if len(out) != l.Total {
				t.Fatalf("%s: %d items over the pages, total %d", path, len(out), l.Total)
			}
			return out
		}
	}
}

// Only a signed-in admin session reaches the ranges: no session, a client key and an agent key
// are refused.
func TestRangeRoutesNeedASession(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	e.providersSignedIn()
	for _, p := range []string{"/api/providers/acme/ranges", "/api/providers/nope/ranges", "/api/provider-ranges", "/api/provider-ranges?q=10.0.0.1"} {
		errCode(t, e.do("GET", p, "", "", nil), 401, "unauthorized")
		for _, k := range []string{"c1", "a1"} {
			if w := e.do("GET", p, "", "", nil, bearer(k)...); w.Code != 401 && w.Code != 403 {
				t.Errorf("%s with key %s: %d %s", p, k, w.Code, w.Body)
			}
		}
	}
}

// A provider's ranges: every field as the document has it, the totals by status, the filters'
// values, and the searches by address, by block and by text.
func TestProviderRanges(t *testing.T) {
	e := newEnv(t)
	c, _, version := e.providersSignedIn()

	var l rangeList
	get(t, e, c, "/api/providers/acme/ranges", &l)
	if got := cidrsOf(l.Items); !slices.Equal(got, []string{"10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"}) {
		t.Fatalf("ranges %v", got)
	}
	if l.Total != 4 || l.HasMore || l.Totals != (rangeCounts{Active: 2, Missing: 1, Removed: 1}) || l.Import.Skipped != 0 || l.Import.DatesUnreadable != 0 {
		t.Errorf("total %d, totals %+v, import %+v", l.Total, l.Totals, l.Import)
	}
	if l.Provider == nil || l.Provider.Slug != "acme" || l.Provider.Name != "Acme" || l.Source == nil || l.Source.Version != version {
		t.Errorf("provider %+v, source %+v", l.Provider, l.Source)
	}
	if !slices.Equal(l.Filters.Services, []string{"acme.cloud"}) || !slices.Equal(l.Filters.Sources, []string{"bgp", "official_feed"}) {
		t.Errorf("filters %+v", l.Filters)
	}
	want := rangeItem{ServiceKey: "acme.cloud", CIDR: "10.0.3.0/24", Confidence: 0.5, Source: "official_feed", Collector: "ripe",
		Status: "missing", FirstSeen: "2026-01-01", LastSeen: "2026-11-20", MissingSince: "2026-11-21"}
	if l.Items[3] != want {
		t.Errorf("the missing range %+v\nwant %+v", l.Items[3], want)
	}
	if l.Items[1].Status != "removed" || l.Items[1].RemovedAt != "2026-07-01" || l.Items[0].Provider != nil {
		t.Errorf("the removed range %+v", l.Items[1])
	}

	for q, want := range map[string][]string{
		"status=removed":             {"10.0.1.0/24"},
		"status=missing":             {"10.0.3.0/24"},
		"source=bgp":                 {"10.0.2.0/24"},
		"service=acme.cloud":         {"10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"},
		"service=acme.dns":           {},
		"q=10.0.2.77":                {"10.0.2.0/24"},
		"q=10.0.0.0/16":              {"10.0.0.0/24", "10.0.1.0/24", "10.0.2.0/24", "10.0.3.0/24"},
		"q=10.0.2.0/25":              {"10.0.2.0/24"},
		"q=10.0.2.0/24":              {"10.0.2.0/24"},
		"q=11.0.0.1":                 {},
		"q=2001:db8::1":              {},
		"q=10.0.2.77&status=removed": {},
		"sort=removed_at":            {"10.0.1.0/24", "10.0.0.0/24", "10.0.2.0/24", "10.0.3.0/24"},
		"sort=last_seen":             {"10.0.0.0/24", "10.0.2.0/24", "10.0.3.0/24", "10.0.1.0/24"},
	} {
		var l rangeList
		get(t, e, c, "/api/providers/acme/ranges?"+q, &l)
		if got := cidrsOf(l.Items); !slices.Equal(got, want) || l.Total != len(want) {
			t.Errorf("%s: %v (total %d), want %v", q, got, l.Total, want)
		}
		if l.Totals != (rangeCounts{Active: 2, Missing: 1, Removed: 1}) {
			t.Errorf("%s: the totals follow the filter: %+v", q, l.Totals)
		}
	}
	for q, want := range map[string][2]string{
		"q=10.0.2.77":    {"address", "10.0.2.77/32"},
		"q=+10.0.2.0/23": {"block", "10.0.2.0/23"},
		"q=10.0.2.9/23":  {"block", "10.0.2.0/23"},
		"q=2001:DB8::1":  {"address", "2001:db8::1/128"},
		"q=eu-west":      {"text", ""},
		"":               {"", ""},
	} {
		var l rangeList
		get(t, e, c, "/api/providers/acme/ranges?"+q, &l)
		if l.Query.Kind != want[0] || l.Query.Net != want[1] {
			t.Errorf("%q reads as %+v, want %v", q, l.Query, want)
		}
	}
	for _, q := range []string{"status=a%20b", "source=x%2Fy", "sort=nope", "service=a%20b"} {
		errCode(t, e.do("GET", "/api/providers/acme/ranges?"+q, "", "", c), 400, "bad_request")
	}
	errCode(t, e.do("GET", "/api/providers/nope/ranges", "", "", c), 404, "not_found")

	// beta has no ranges: an empty list, no error
	var b rangeList
	get(t, e, c, "/api/providers/beta/ranges", &b)
	if len(b.Items) != 0 || b.Total != 0 || b.Totals != (rangeCounts{}) {
		t.Errorf("beta %+v", b)
	}
}

type rangesDetail struct {
	ActiveRanges int         `json:"active_ranges"`
	Ranges       rangeCounts `json:"ranges"`
	Services     []struct {
		ServiceKey   string       `json:"service_key"`
		ActiveRanges int          `json:"active_ranges"`
		Ranges       *rangeCounts `json:"ranges"`
	} `json:"services"`
}

// A provider's page counts each service's stored ranges by status (null for a service without
// any), and its "active" is the table's status active. The record's summary, which no page
// shows any more, counts every range that is not removed: for every service of every provider
// of the fixture it equals the table's active + missing, so the two cannot drift apart unseen.
func TestTheSummaryAgreesWithTheStoredRanges(t *testing.T) {
	e := newEnv(t)
	c, provs, _ := e.providersSignedIn()
	var acme rangesDetail
	get(t, e, c, "/api/providers/acme", &acme)
	if acme.ActiveRanges != 2 || acme.Ranges != (rangeCounts{Active: 2, Missing: 1, Removed: 1}) || len(acme.Services) != 2 ||
		acme.Services[0].ActiveRanges != 2 || acme.Services[0].Ranges == nil ||
		*acme.Services[0].Ranges != (rangeCounts{Active: 2, Missing: 1, Removed: 1}) || acme.Services[1].Ranges != nil {
		t.Fatalf("acme %+v", acme)
	}
	checked, services := 0, 0
	for slug, p := range provs {
		services += len(p.Document.Services)
		var d rangesDetail
		get(t, e, c, "/api/providers/"+url.PathEscape(slug), &d)
		for _, s := range d.Services {
			stored := 0
			if s.Ranges != nil {
				stored = s.Ranges.Active + s.Ranges.Missing
			}
			if sum := p.Ranges[s.ServiceKey].Active; sum != stored {
				t.Errorf("%s %s: the summary says %d, the table %d active + missing", slug, s.ServiceKey, sum, stored)
			}
			checked++
		}
	}
	if checked != services || checked < 270 {
		t.Errorf("%d services checked of %d", checked, services)
	}
}

// nested is a registry batch of three providers whose ranges nest: a /8, a /16 inside it and a
// /24 inside that, and two IPv6 blocks; "bulk" adds 120 /24s for paging.
func nested(t *testing.T) source.Batch {
	t.Helper()
	b := source.Batch{Source: source.Registry, Version: "n1", Ranges: map[string][]source.Range{}}
	add := func(slug, name string, rs ...source.Range) {
		services := []registry.Service{}
		seen := map[string]bool{}
		for _, r := range rs {
			if !seen[r.Service] {
				seen[r.Service] = true
				services = append(services, registry.Service{Key: r.Service, DisplayName: r.Service, ServiceTypes: []string{"iaas"}, Traits: []string{}})
			}
		}
		doc, err := json.Marshal(registry.Provider{Document: registry.Document{Version: registry.ContractVersion, Slug: slug, DisplayName: name,
			Category: "cloud", Aliases: []string{}, ProviderKeys: []string{}, Services: services}, Ranges: map[string]registry.RangeSummary{}})
		if err != nil {
			t.Fatal(err)
		}
		b.Records = append(b.Records, source.Record{Kind: "provider", Key: slug, Document: doc})
		b.Ranges[slug] = rs
	}
	r := func(svc, cidr, status, region, tag string) source.Range {
		return source.Range{Service: svc, CIDR: cidr, Status: status, Region: region, FeedTag: tag, Confidence: 1, Source: "official_feed",
			Collector: "c", FirstSeen: "2026-01-01", LastSeen: "2026-12-01"}
	}
	add("big", "Big Cloud", r("big.net", "20.0.0.0/8", "active", "", ""), r("big.net", "2001:db8::/32", "active", "", ""))
	add("mid", "Mid Hosting", r("mid.vps", "20.50.0.0/16", "active", "eu-west-1", "VPS"), r("mid.cdn", "2001:db8:1::/48", "removed", "", "CDN"))
	add("tiny", "Tiny CDN", r("tiny.cdn", "20.50.2.0/24", "missing", "us-east", "Edge"))
	var bulk []source.Range
	for i := 0; i < 120; i++ {
		bulk = append(bulk, r("bulk.s", fmt.Sprintf("30.%d.%d.0/24", i/100, i%100), "active", "", ""))
	}
	add("bulk", "Bulk", bulk...)
	slices.SortFunc(b.Records, func(x, y source.Record) int { return strings.Compare(x.Key, y.Key) })
	return b
}

// The search across every provider: an address finds every range that contains it, the most
// specific first, each with its provider and service; a block finds the ranges that contain it
// and the ones inside it; text finds a region or a feed tag. Paging is stable and complete.
func TestRangeSearchAcrossProviders(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	if _, err := e.st.Import(ctx, nested(t), nil, "cli", e.clk.now()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Merge(ctx, 0, e.clk.now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	c := e.owner()
	var l rangeList
	get(t, e, c, "/api/provider-ranges?q=20.50.2.1", &l)
	if got := cidrsOf(l.Items); !slices.Equal(got, []string{"tiny 20.50.2.0/24", "mid 20.50.0.0/16", "big 20.0.0.0/8"}) {
		t.Fatalf("20.50.2.1: %v", got)
	}
	first := l.Items[0]
	if first.Provider == nil || first.Provider.Name != "Tiny CDN" || first.ServiceKey != "tiny.cdn" || first.Status != "missing" || l.Query.Kind != "address" {
		t.Errorf("first %+v, query %+v", first, l.Query)
	}
	if l.Totals != (rangeCounts{Active: 123, Missing: 1, Removed: 1}) {
		t.Errorf("totals %+v", l.Totals)
	}
	names := []string{}
	for _, p := range l.Filters.Providers {
		names = append(names, p.Slug)
	}
	if !slices.Equal(names, []string{"big", "bulk", "mid", "tiny"}) {
		t.Errorf("providers filter %v", names)
	}
	for q, want := range map[string][]string{
		"q=2001:db8:1::5":                {"mid 2001:db8:1::/48", "big 2001:db8::/32"},
		"q=2001:db8:2::5":                {"big 2001:db8::/32"},
		"q=20.50.0.0/16":                 {"tiny 20.50.2.0/24", "mid 20.50.0.0/16", "big 20.0.0.0/8"},
		"q=20.50.2.0/23":                 {"tiny 20.50.2.0/24", "mid 20.50.0.0/16", "big 20.0.0.0/8"},
		"q=20.0.0.0/12":                  {"big 20.0.0.0/8"},
		"q=20.50.2.1&provider=mid":       {"mid 20.50.0.0/16"},
		"q=20.50.2.1&status=active":      {"mid 20.50.0.0/16", "big 20.0.0.0/8"},
		"q=2001:db8:1::5&status=removed": {"mid 2001:db8:1::/48"},
		"q=EU-west":                      {"mid 20.50.0.0/16"},
		"q=edge":                         {"tiny 20.50.2.0/24"},
		"q=21.0.0.1":                     {},
		"q=30.0.0.0/8&provider=big":      {},
		"q=20.50.2.1&service=mid.vps":    {"mid 20.50.0.0/16"},
		"q=2001:db8::/32&source=bgp":     {},
		"q=2001:db8::/32&sort=service":   {"big 2001:db8::/32", "mid 2001:db8:1::/48"},
		"q=&service=tiny.cdn":            {"tiny 20.50.2.0/24"},
		"q=edge&status=missing":          {"tiny 20.50.2.0/24"},
	} {
		var l rangeList
		get(t, e, c, "/api/provider-ranges?"+q, &l)
		if got := cidrsOf(l.Items); !slices.Equal(got, want) || l.Total != len(want) {
			t.Errorf("%s: %v (total %d), want %v", q, got, l.Total, want)
		}
	}
	for _, q := range []string{"status=a%20b", "provider=a%20b", "service=a%20b", "source=a%2Fb", "sort=nope"} {
		errCode(t, e.do("GET", "/api/provider-ranges?"+q, "", "", c), 400, "bad_request")
	}

	// paging: 125 ranges over three pages, each once, in the same order every time
	all := allRanges(t, e, c, "/api/provider-ranges?q=")
	again := allRanges(t, e, c, "/api/provider-ranges?q=")
	if len(all) != 125 || !reflect.DeepEqual(all, again) {
		t.Fatalf("%d ranges over the pages; stable %v", len(all), reflect.DeepEqual(all, again))
	}
	seen := map[string]bool{}
	for _, it := range all {
		k := it.Provider.Slug + " " + it.CIDR
		if seen[k] {
			t.Fatalf("%s twice", k)
		}
		seen[k] = true
	}
	bulk := allRanges(t, e, c, "/api/providers/bulk/ranges?sort=last_seen")
	if len(bulk) != 120 || bulk[0].CIDR != "30.0.0.0/24" || bulk[119].CIDR != "30.1.19.0/24" {
		t.Errorf("bulk: %d, %v ... %v", len(bulk), bulk[0].CIDR, bulk[len(bulk)-1].CIDR)
	}
}

func TestRangesBeforeAnyImport(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	body := e.do("GET", "/api/provider-ranges?q=10.0.0.1", "", "", c).Body.String()
	for _, s := range []string{`"items":[]`, `"total":0`, `"source":null`} {
		if !strings.Contains(body, s) {
			t.Errorf("%s has no %s", body, s)
		}
	}
}
