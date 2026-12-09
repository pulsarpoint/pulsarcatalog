package api_test

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// ruleKinds are a service's evidence lists the Providers pages call rules: every list but
// the address ranges.
var ruleKinds = []string{"asns", "dns_rules", "http_rules", "ptr_rules", "certificate_identities", "envfrom_rules",
	"banner_rules", "probe_rules"}

// liveOf counts the rules of one kind that are not removed.
func liveOf[T any](rs []T, status func(T) string) int {
	n := 0
	for _, r := range rs {
		if status(r) != registry.Removed {
			n++
		}
	}
	return n
}

// liveRules counts a service's rules that are not removed, by kind.
func liveRules(ev registry.Evidence) map[string]int {
	return map[string]int{
		"asns":                   liveOf(ev.ASNs, func(r registry.ASN) string { return r.Status }),
		"dns_rules":              liveOf(ev.DNSRules, func(r registry.DNSRule) string { return r.Status }),
		"http_rules":             liveOf(ev.HTTPRules, func(r registry.HTTPRule) string { return r.Status }),
		"ptr_rules":              liveOf(ev.PTRRules, func(r registry.PTRRule) string { return r.Status }),
		"certificate_identities": liveOf(ev.CertificateIdentities, func(r registry.CertificateIdentity) string { return r.Status }),
		"envfrom_rules":          liveOf(ev.EnvFromRules, func(r registry.EnvFromRule) string { return r.Status }),
		"banner_rules":           liveOf(ev.BannerRules, func(r registry.BannerRule) string { return r.Status }),
		"probe_rules":            liveOf(ev.ProbeRules, func(r registry.ProbeRule) string { return r.Status }),
	}
}

func sumRules(ev registry.Evidence) int {
	t := 0
	for _, v := range liveRules(ev) {
		t += v
	}
	return t
}

// removedRules counts a service's rules that are removed.
func removedRules(ev registry.Evidence) int {
	all := len(ev.ASNs) + len(ev.DNSRules) + len(ev.HTTPRules) + len(ev.PTRRules) + len(ev.CertificateIdentities) +
		len(ev.EnvFromRules) + len(ev.BannerRules) + len(ev.ProbeRules)
	return all - sumRules(ev)
}

// providersSignedIn imports the registry's real snapshot (185 providers) together with the
// small fixture (acme, the one provider with address ranges, four, and beta, which has no
// service), with their address ranges, merges, and signs in. It returns the decoded
// providers by slug and the batch's version.
func (e *env) providersSignedIn() (*http.Cookie, map[string]registry.Provider, string) {
	e.t.Helper()
	for k, v := range s3Markers {
		e.t.Setenv(k, v)
	}
	snap, err := registry.ReadFile(testdata.Path("registry", "snapshot.json.gz"))
	if err != nil {
		e.t.Fatal(err)
	}
	small, err := registry.ReadFile(testdata.Path("registry", "small.json"))
	if err != nil {
		e.t.Fatal(err)
	}
	b := source.Batch{Source: source.Registry, Version: snap.Version, Records: append(snap.Records, small.Records...), Ranges: snap.Ranges}
	maps.Copy(b.Ranges, small.Ranges)
	slices.SortFunc(b.Records, func(x, y source.Record) int { return strings.Compare(x.Key, y.Key) })
	provs := map[string]registry.Provider{}
	for _, r := range b.Records {
		p, err := registry.Decode(r.Document)
		if err != nil {
			e.t.Fatal(err)
		}
		provs[r.Key] = p
	}
	ctx := e.t.Context()
	if _, err := e.st.Import(ctx, b, nil, "cli", e.clk.now()); err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.st.Merge(ctx, 0, e.clk.now().Add(time.Second)); err != nil {
		e.t.Fatal(err)
	}
	return sessionCookie(e.t, e.login("owner", goodPassword, "")), provs, b.Version
}

// tableRanges is what the pages count of a provider's (or a service's) ranges: those whose
// status is active, those missing, and the collectors of the active ones.
type tableRanges struct {
	active, missing int
	feeds           []string
}

// fixtureRanges counts the fixture's ranges (only small.json's acme has any) by provider and
// by provider + "/" + service key, as the pages do.
func fixtureRanges(t *testing.T) map[string]tableRanges {
	t.Helper()
	small, err := registry.ReadFile(testdata.Path("registry", "small.json"))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]tableRanges{}
	add := func(k string, r source.Range) {
		c := out[k]
		switch r.Status {
		case "active":
			c.active++
			if !slices.Contains(c.feeds, r.Collector) {
				c.feeds = append(c.feeds, r.Collector)
				slices.Sort(c.feeds)
			}
		case "missing":
			c.missing++
		}
		out[k] = c
	}
	for slug, rs := range small.Ranges {
		for _, r := range rs {
			add(slug, r)
			add(slug+"/"+r.Service, r)
		}
	}
	return out
}

func orNone(f []string) []string {
	if f == nil {
		return []string{}
	}
	return f
}

type providerItem struct {
	Slug         string   `json:"slug"`
	DisplayName  string   `json:"display_name"`
	Category     string   `json:"category"`
	Country      string   `json:"country"`
	ServiceCount int      `json:"service_count"`
	RuleCount    int      `json:"rule_count"`
	Removed      int      `json:"removed_rule_count"`
	ActiveRanges int      `json:"active_ranges"`
	Missing      int      `json:"missing_ranges"`
	Feeds        []string `json:"feeds"`
	VendorKey    *string  `json:"vendor_key"`
}

type providerTotals struct {
	Providers    int `json:"providers"`
	Services     int `json:"services"`
	ActiveRanges int `json:"active_ranges"`
}

type providerSource struct {
	Version    string `json:"version"`
	ImportedAt string `json:"imported_at"`
}

type providerList struct {
	Items    []providerItem `json:"items"`
	Page     int            `json:"page"`
	PageSize int            `json:"page_size"`
	HasMore  bool           `json:"has_more"`
	Total    int            `json:"total"`
	Filters  struct {
		Categories []string `json:"categories"`
	} `json:"filters"`
	Totals providerTotals  `json:"totals"`
	Source *providerSource `json:"source"`
}

type serviceItem struct {
	ServiceKey  string `json:"service_key"`
	DisplayName string `json:"display_name"`
	Provider    struct {
		Slug string `json:"slug"`
		Name string `json:"name"`
	} `json:"provider"`
	ServiceTypes []string `json:"service_types"`
	RuleCount    int      `json:"rule_count"`
	RemovedRules int      `json:"removed_rule_count"`
	ActiveRanges int      `json:"active_ranges"`
	Removed      bool     `json:"removed"`
	Entry        *struct {
		Key  string `json:"key"`
		Name string `json:"name"`
	} `json:"entry"`
}

type serviceList struct {
	Items    []serviceItem `json:"items"`
	Page     int           `json:"page"`
	PageSize int           `json:"page_size"`
	HasMore  bool          `json:"has_more"`
	Total    int           `json:"total"`
	Filters  struct {
		ServiceTypes []string `json:"service_types"`
		Providers    []struct {
			Slug string `json:"slug"`
			Name string `json:"name"`
		} `json:"providers"`
	} `json:"filters"`
	Totals providerTotals  `json:"totals"`
	Source *providerSource `json:"source"`
}

// allPages reads every page of a list and returns its items in order.
func allProviders(t *testing.T, e *env, c *http.Cookie, query string) []providerItem {
	t.Helper()
	var out []providerItem
	for page := 1; ; page++ {
		var l providerList
		get(t, e, c, fmt.Sprintf("/api/providers?%s&page=%d", query, page), &l)
		if l.Page != page || l.PageSize != 50 || len(l.Items) > 50 {
			t.Fatalf("page %d: %+v", page, l)
		}
		out = append(out, l.Items...)
		if !l.HasMore {
			if len(out) != l.Total {
				t.Fatalf("%s: %d items over the pages, total %d", query, len(out), l.Total)
			}
			return out
		}
	}
}

func allServices(t *testing.T, e *env, c *http.Cookie, query string) []serviceItem {
	t.Helper()
	var out []serviceItem
	for page := 1; ; page++ {
		var l serviceList
		get(t, e, c, fmt.Sprintf("/api/provider-services?%s&page=%d", query, page), &l)
		if l.Page != page || l.PageSize != 50 || len(l.Items) > 50 {
			t.Fatalf("page %d: %+v", page, l)
		}
		out = append(out, l.Items...)
		if !l.HasMore {
			if len(out) != l.Total {
				t.Fatalf("%s: %d items over the pages, total %d", query, len(out), l.Total)
			}
			return out
		}
	}
}

func slugsOf(items []providerItem) []string {
	out := make([]string, len(items))
	for i, it := range items {
		out[i] = it.Slug
	}
	return out
}

// Only a signed-in admin session reaches the provider pages: no session, a client key and an
// agent key are refused.
func TestProviderRoutesNeedASession(t *testing.T) {
	e := newEnv(t)
	e.unknownKeys()
	e.providersSignedIn()
	for _, p := range []string{"/api/providers", "/api/providers/microsoft", "/api/providers/nope", "/api/provider-services"} {
		errCode(t, e.do("GET", p, "", "", nil), 401, "unauthorized")
		for _, k := range []string{"c1", "a1"} {
			if w := e.do("GET", p, "", "", nil, bearer(k)...); w.Code != 401 && w.Code != 403 {
				t.Errorf("%s with key %s: %d %s", p, k, w.Code, w.Body)
			}
		}
	}
}

func TestProvidersList(t *testing.T) {
	e := newEnv(t)
	c, provs, version := e.providersSignedIn()

	var first providerList
	get(t, e, c, "/api/providers", &first)
	if first.Page != 1 || first.PageSize != 50 || !first.HasMore || len(first.Items) != 50 || first.Total != len(provs) {
		t.Fatalf("first page: page %d size %d more %v items %d total %d", first.Page, first.PageSize, first.HasMore, len(first.Items), first.Total)
	}
	// the totals and the filter values cover every provider, whatever the filter
	tr := fixtureRanges(t)
	services, ranges := 0, tr["acme"].active
	cats := map[string]bool{}
	for _, p := range provs {
		services += len(p.Document.Services)
		if p.Document.Category != "" {
			cats[p.Document.Category] = true
		}
	}
	want := providerTotals{Providers: len(provs), Services: services, ActiveRanges: ranges}
	if first.Totals != want || ranges != 2 || services != 276 {
		t.Errorf("totals %+v, want %+v", first.Totals, want)
	}
	if wantCats := slices.Sorted(func(yield func(string) bool) {
		for c := range cats {
			if !yield(c) {
				return
			}
		}
	}); !slices.Equal(first.Filters.Categories, wantCats) {
		t.Errorf("categories %v, want %v", first.Filters.Categories, wantCats)
	}
	if first.Source == nil || first.Source.Version != version || !strings.HasSuffix(first.Source.ImportedAt, "Z") {
		t.Errorf("source %+v, want version %q", first.Source, version)
	}

	// every page together: each provider once, in name order, every number right
	all := allProviders(t, e, c, "")
	if len(all) != len(provs) {
		t.Fatalf("%d providers over the pages, want %d", len(all), len(provs))
	}
	if !slices.IsSortedFunc(all, func(a, b providerItem) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName)), strings.Compare(a.Slug, b.Slug))
	}) {
		t.Errorf("not in name order: %v", slugsOf(all))
	}
	for _, it := range all {
		p, ok := provs[it.Slug]
		if !ok {
			t.Fatalf("unknown provider %q", it.Slug)
		}
		rules, removed := 0, 0
		for _, s := range p.Document.Services {
			rules += sumRules(s.Evidence)
			removed += removedRules(s.Evidence)
		}
		active, feeds := tr[it.Slug].active, orNone(tr[it.Slug].feeds)
		if it.DisplayName != p.Document.DisplayName || it.Category != p.Document.Category || it.Country != p.Document.Country ||
			it.ServiceCount != len(p.Document.Services) || it.RuleCount != rules || it.Removed != removed || it.ActiveRanges != active ||
			it.Missing != tr[it.Slug].missing || !slices.Equal(it.Feeds, feeds) || it.Feeds == nil {
			t.Errorf("%s: %+v; want services %d rules %d ranges %d feeds %v", it.Slug, it, len(p.Document.Services), rules, active, feeds)
		}
		// every registry provider is a vendor under its slug
		if it.VendorKey == nil || *it.VendorKey != it.Slug {
			t.Errorf("%s: vendor key %v", it.Slug, it.VendorKey)
		}
	}
	acme := all[slices.IndexFunc(all, func(i providerItem) bool { return i.Slug == "acme" })]
	if acme.ActiveRanges != 2 || acme.Missing != 1 || !slices.Equal(acme.Feeds, []string{"azure", "bgp"}) {
		t.Errorf("acme %+v", acme)
	}

	// the search: name, slug, alias and provider key, any case
	for q, slug := range map[string]string{"MICROSOFT": "microsoft", "azurewebsites": "microsoft", "Microsoft 365": "microsoft",
		"amazon web": "aws"} {
		got := slugsOf(allProviders(t, e, c, "q="+url.QueryEscape(q)))
		if !slices.Contains(got, slug) {
			t.Errorf("q=%s: %v has no %s", q, got, slug)
		}
		for _, s := range got {
			d := provs[s].Document
			hay := strings.ToLower(strings.Join(append(append([]string{d.DisplayName, d.Slug}, d.Aliases...), d.ProviderKeys...), "\x00"))
			if !strings.Contains(hay, strings.ToLower(q)) {
				t.Errorf("q=%s matched %s", q, s)
			}
		}
	}
	if w := e.do("GET", "/api/providers?q=zzzz-none", "", "", c); !strings.Contains(w.Body.String(), `"items":[]`) ||
		!strings.Contains(w.Body.String(), `"total":0`) {
		t.Errorf("no match: %s", w.Body)
	}

	// the category filter, alone and with the search
	email := allProviders(t, e, c, "category=email")
	wantEmail := 0
	for _, p := range provs {
		if p.Document.Category == "email" {
			wantEmail++
		}
	}
	if len(email) != wantEmail || wantEmail == 0 {
		t.Errorf("category=email: %d, want %d", len(email), wantEmail)
	}
	for _, it := range email {
		if it.Category != "email" {
			t.Errorf("category=email gave %+v", it)
		}
	}
	if got := slugsOf(allProviders(t, e, c, "category=email&q=sendgrid")); !slices.Equal(got, []string{"sendgrid"}) {
		t.Errorf("category=email&q=sendgrid: %v", got)
	}
	if got := allProviders(t, e, c, "category=cloud&q=sendgrid"); len(got) != 0 {
		t.Errorf("category=cloud&q=sendgrid: %v", slugsOf(got))
	}
	if got := allProviders(t, e, c, "category=nothing-like-it"); len(got) != 0 {
		t.Errorf("unknown category: %v", slugsOf(got))
	}

	// the ranges filter
	if got := slugsOf(allProviders(t, e, c, "has_ranges=1")); !slices.Equal(got, []string{"acme"}) {
		t.Errorf("has_ranges=1: %v", got)
	}
	if got := allProviders(t, e, c, "has_ranges=0"); len(got) != len(provs)-1 || slices.Contains(slugsOf(got), "acme") {
		t.Errorf("has_ranges=0: %d", len(got))
	}

	// the sorts, each over every page
	bySvc := allProviders(t, e, c, "sort=services")
	if bySvc[0].Slug != "microsoft" || !slices.IsSortedFunc(bySvc, func(a, b providerItem) int { return b.ServiceCount - a.ServiceCount }) {
		t.Errorf("sort=services: %v", slugsOf(bySvc)[:5])
	}
	byRules := allProviders(t, e, c, "sort=rules")
	if !slices.IsSortedFunc(byRules, func(a, b providerItem) int { return b.RuleCount - a.RuleCount }) || byRules[0].RuleCount == 0 {
		t.Errorf("sort=rules: not by rules")
	}
	byRanges := allProviders(t, e, c, "sort=ranges")
	if byRanges[0].Slug != "acme" || len(byRanges) != len(provs) {
		t.Errorf("sort=ranges: %v", slugsOf(byRanges)[:3])
	}
	if got := slugsOf(allProviders(t, e, c, "sort=name")); !slices.Equal(got, slugsOf(all)) {
		t.Errorf("sort=name is not the default order")
	}

	for _, q := range []string{"sort=nope", "has_ranges=2", "has_ranges=true", "category=a%20b", "category=x%27"} {
		errCode(t, e.do("GET", "/api/providers?"+q, "", "", c), 400, "bad_request")
	}
}

type providerDetail struct {
	Slug         string          `json:"slug"`
	DisplayName  string          `json:"display_name"`
	Category     string          `json:"category"`
	Website      string          `json:"website"`
	Country      string          `json:"country"`
	Aliases      []string        `json:"aliases"`
	ProviderKeys []string        `json:"provider_keys"`
	VendorKey    *string         `json:"vendor_key"`
	ServiceCount int             `json:"service_count"`
	RuleCount    int             `json:"rule_count"`
	RemovedRules int             `json:"removed_rule_count"`
	ActiveRanges int             `json:"active_ranges"`
	Source       *providerSource `json:"source"`
	Services     []struct {
		ServiceKey   string                      `json:"service_key"`
		DisplayName  string                      `json:"display_name"`
		ServiceTypes []string                    `json:"service_types"`
		Traits       []string                    `json:"traits"`
		Technology   string                      `json:"technology"`
		LegacyKeys   []string                    `json:"legacy_keys"`
		Guidance     *registry.ServiceGuidance   `json:"guidance"`
		RemovedAt    string                      `json:"removed_at"`
		ActiveRanges int                         `json:"active_ranges"`
		Feeds        []string                    `json:"feeds"`
		RuleCount    int                         `json:"rule_count"`
		RemovedRules int                         `json:"removed_rule_count"`
		Rules        map[string][]map[string]any `json:"rules"`
		Entry        *struct {
			Key  string `json:"key"`
			Name string `json:"name"`
		} `json:"entry"`
	} `json:"services"`
}

func TestProviderDetail(t *testing.T) {
	e := newEnv(t)
	c, provs, version := e.providersSignedIn()
	list := allProviders(t, e, c, "")
	ruleCount, removedCount := map[string]int{}, map[string]int{}
	for _, it := range list {
		ruleCount[it.Slug] = it.RuleCount
		removedCount[it.Slug] = it.Removed
	}
	removedSeen, entries := 0, 0
	for slug, p := range provs {
		var d providerDetail
		get(t, e, c, "/api/providers/"+url.PathEscape(slug), &d)
		doc := p.Document
		if d.Slug != slug || d.DisplayName != doc.DisplayName || d.Category != doc.Category || d.Website != doc.Website ||
			d.Country != doc.Country || !slices.Equal(d.Aliases, doc.Aliases) || !slices.Equal(d.ProviderKeys, doc.ProviderKeys) ||
			d.Aliases == nil || d.ProviderKeys == nil {
			t.Errorf("%s header: %+v", slug, d)
		}
		if d.VendorKey == nil || *d.VendorKey != slug {
			t.Errorf("%s vendor %v", slug, d.VendorKey)
		}
		if d.Source == nil || d.Source.Version != version {
			t.Errorf("%s source %+v", slug, d.Source)
		}
		if d.ServiceCount != len(doc.Services) || len(d.Services) != len(doc.Services) || d.Services == nil || d.RuleCount != ruleCount[slug] {
			t.Errorf("%s: %d services, rules %d, want %d and %d", slug, len(d.Services), d.RuleCount, len(doc.Services), ruleCount[slug])
			continue
		}
		total, totalRemoved := 0, 0
		for i, s := range d.Services {
			ws := doc.Services[i] // the document's order
			if s.ServiceKey != ws.Key || s.DisplayName != ws.DisplayName || !slices.Equal(s.ServiceTypes, ws.ServiceTypes) ||
				!slices.Equal(s.Traits, ws.Traits) || s.Technology != ws.Technology || !slices.Equal(s.LegacyKeys, ws.LegacyKeys) ||
				s.RemovedAt != ws.RemovedAt || s.ServiceTypes == nil || s.Traits == nil || s.LegacyKeys == nil {
				t.Errorf("%s/%s: %+v", slug, ws.Key, s)
			}
			if (s.Guidance == nil) != (ws.Guidance == nil) || (s.Guidance != nil && *s.Guidance != *ws.Guidance) {
				t.Errorf("%s/%s guidance %+v, want %+v", slug, ws.Key, s.Guidance, ws.Guidance)
			}
			r := fixtureRanges(t)[slug+"/"+ws.Key]
			if s.ActiveRanges != r.active || !slices.Equal(s.Feeds, orNone(r.feeds)) || s.Feeds == nil {
				t.Errorf("%s/%s ranges %d %v, want %d %v", slug, ws.Key, s.ActiveRanges, s.Feeds, r.active, r.feeds)
			}
			// the rules, grouped by kind: every kind present, each with the document's rules
			// in the document's order, removed ones included and marked
			if len(s.Rules) != len(ruleKinds) {
				t.Errorf("%s/%s rule kinds %v", slug, ws.Key, s.Rules)
			}
			live := liveRules(ws.Evidence)
			wantLen := map[string]int{"asns": len(ws.Evidence.ASNs), "dns_rules": len(ws.Evidence.DNSRules),
				"http_rules": len(ws.Evidence.HTTPRules), "ptr_rules": len(ws.Evidence.PTRRules),
				"certificate_identities": len(ws.Evidence.CertificateIdentities), "envfrom_rules": len(ws.Evidence.EnvFromRules),
				"banner_rules": len(ws.Evidence.BannerRules), "probe_rules": len(ws.Evidence.ProbeRules)}
			for _, k := range ruleKinds {
				rs, ok := s.Rules[k]
				if !ok || rs == nil || len(rs) != wantLen[k] {
					t.Errorf("%s/%s %s: %v, want %d", slug, ws.Key, k, rs, wantLen[k])
				}
				for _, x := range rs {
					if x["status"] == registry.Removed {
						removedSeen++
					}
				}
			}
			for i, x := range s.Rules["dns_rules"] {
				w := ws.Evidence.DNSRules[i]
				if x["record_type"] != w.RecordType || x["match_field"] != w.MatchField || x["matcher_type"] != w.MatcherType ||
					x["pattern"] != w.Pattern || x["confidence"] != w.Confidence || x["priority"] != float64(w.Priority) ||
					x["status"] != w.Status {
					t.Errorf("%s/%s dns rule %d: %v, want %+v", slug, ws.Key, i, x, w)
				}
			}
			for i, x := range s.Rules["banner_rules"] {
				if w := ws.Evidence.BannerRules[i]; x["protocol"] != w.Protocol || x["pattern"] != w.Pattern {
					t.Errorf("%s/%s banner rule %d: %v", slug, ws.Key, i, x)
				}
			}
			n := 0
			for _, v := range live {
				n += v
			}
			if s.RuleCount != n || s.RemovedRules != removedRules(ws.Evidence) {
				t.Errorf("%s/%s rule count %d removed %d, want %d and %d", slug, ws.Key, s.RuleCount, s.RemovedRules, n, removedRules(ws.Evidence))
			}
			total += n
			totalRemoved += s.RemovedRules
			if s.Entry != nil {
				entries++
				// the entry holds the service in the catalogue (the entry's page lists it from there)
				var holder, name string
				if err := e.d.QueryRowContext(t.Context(), `SELECT p.key, p.name FROM product_services ps
					JOIN products p ON p.key = ps.product_key WHERE ps.key = $1`, ws.Key).Scan(&holder, &name); err != nil ||
					holder != s.Entry.Key || name != s.Entry.Name {
					t.Errorf("%s/%s: entry %+v, the catalogue has %s %q (%v)", slug, ws.Key, s.Entry, holder, name, err)
				}
			} else if ws.RemovedAt == "" {
				t.Errorf("%s/%s: a living service has no entry", slug, ws.Key)
			}
		}
		if total != d.RuleCount || totalRemoved != d.RemovedRules || d.RemovedRules != removedCount[slug] {
			t.Errorf("%s: the services' rules add up to %d (%d removed), the provider says %d (%d removed), the list %d removed",
				slug, total, totalRemoved, d.RuleCount, d.RemovedRules, removedCount[slug])
		}
	}
	if removedSeen != 9 || entries == 0 {
		t.Errorf("removed rules shown %d (want the fixture's 9), entries %d", removedSeen, entries)
	}

	// a provider with no service
	if w := e.do("GET", "/api/providers/beta", "", "", c); !strings.Contains(w.Body.String(), `"services":[]`) {
		t.Errorf("beta: %s", w.Body)
	}
	errCode(t, e.do("GET", "/api/providers/nope", "", "", c), 404, "not_found")
}

func TestProviderServicesList(t *testing.T) {
	e := newEnv(t)
	c, provs, _ := e.providersSignedIn()

	type want struct {
		name, provider, providerName string
		types                        []string
		rules, removed, ranges       int
	}
	wants := map[string]want{} // by provider slug + "/" + service key
	types := map[string]int{}
	tr := fixtureRanges(t)
	for slug, p := range provs {
		for _, s := range p.Document.Services {
			wants[slug+"/"+s.Key] = want{s.DisplayName, slug, p.Document.DisplayName, s.ServiceTypes, sumRules(s.Evidence),
				removedRules(s.Evidence), tr[slug+"/"+s.Key].active}
			for _, ty := range s.ServiceTypes {
				types[ty]++
			}
		}
	}

	var first serviceList
	get(t, e, c, "/api/provider-services", &first)
	if first.Total != len(wants) || !first.HasMore || len(first.Items) != 50 || first.Totals.Services != len(wants) ||
		first.Totals.Providers != len(provs) || first.Source == nil {
		t.Fatalf("first page: total %d more %v items %d totals %+v", first.Total, first.HasMore, len(first.Items), first.Totals)
	}
	if want := slices.Sorted(func(yield func(string) bool) {
		for ty := range types {
			if !yield(ty) {
				return
			}
		}
	}); !slices.Equal(first.Filters.ServiceTypes, want) {
		t.Errorf("types %v, want %v", first.Filters.ServiceTypes, want)
	}
	if len(first.Filters.Providers) != len(provs) {
		t.Errorf("%d providers to filter by", len(first.Filters.Providers))
	}

	all := allServices(t, e, c, "")
	seen := map[string]bool{}
	for _, it := range all {
		id := it.Provider.Slug + "/" + it.ServiceKey
		w, ok := wants[id]
		if !ok || seen[id] {
			t.Errorf("unexpected or repeated %s", id)
			continue
		}
		seen[id] = true
		if it.DisplayName != w.name || it.Provider.Name != w.providerName || !slices.Equal(it.ServiceTypes, w.types) ||
			it.ServiceTypes == nil || it.RuleCount != w.rules || it.RemovedRules != w.removed || it.ActiveRanges != w.ranges || it.Removed {
			t.Errorf("%s: %+v, want %+v", id, it, w)
		}
		if it.Entry == nil || it.Entry.Key == "" {
			t.Errorf("%s has no entry", id)
		}
	}
	if !slices.IsSortedFunc(all, func(a, b serviceItem) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.DisplayName), strings.ToLower(b.DisplayName)), strings.Compare(a.ServiceKey, b.ServiceKey),
			strings.Compare(a.Provider.Slug, b.Provider.Slug))
	}) {
		t.Error("not in name order")
	}

	// the filters
	dns := allServices(t, e, c, "type=dns")
	if len(dns) != types["dns"] || len(dns) == 0 {
		t.Errorf("type=dns: %d, want %d", len(dns), types["dns"])
	}
	for _, it := range dns {
		if !slices.Contains(it.ServiceTypes, "dns") {
			t.Errorf("type=dns gave %+v", it)
		}
	}
	ms := allServices(t, e, c, "provider=microsoft")
	if len(ms) != len(provs["microsoft"].Document.Services) {
		t.Errorf("provider=microsoft: %d", len(ms))
	}
	if got := allServices(t, e, c, "provider=microsoft&type=dns&q=365"); len(got) == 0 {
		t.Error("provider=microsoft&type=dns&q=365: nothing")
	} else {
		for _, it := range got {
			if it.Provider.Slug != "microsoft" || !slices.Contains(it.ServiceTypes, "dns") ||
				!strings.Contains(strings.ToLower(it.DisplayName+" "+it.ServiceKey), "365") {
				t.Errorf("combined filter gave %+v", it)
			}
		}
	}
	// the search takes the provider's name too
	if got := allServices(t, e, c, "q="+url.QueryEscape("AMAZON WEB")); len(got) != len(provs["aws"].Document.Services) {
		t.Errorf("q=AMAZON WEB: %d", len(got))
	}
	if w := e.do("GET", "/api/provider-services?q=zzzz-none", "", "", c); !strings.Contains(w.Body.String(), `"items":[]`) {
		t.Errorf("%s", w.Body)
	}

	// the sorts
	byRanges := allServices(t, e, c, "sort=ranges")
	if byRanges[0].ServiceKey != "acme.cloud" {
		t.Errorf("sort=ranges: %+v", byRanges[0])
	}
	byRules := allServices(t, e, c, "sort=rules")
	if !slices.IsSortedFunc(byRules, func(a, b serviceItem) int { return b.RuleCount - a.RuleCount }) {
		t.Error("sort=rules is not by rules")
	}
	byProv := allServices(t, e, c, "sort=provider")
	if !slices.IsSortedFunc(byProv, func(a, b serviceItem) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Provider.Name), strings.ToLower(b.Provider.Name)), strings.Compare(a.Provider.Slug, b.Provider.Slug))
	}) {
		t.Error("sort=provider is not by provider")
	}

	for _, q := range []string{"sort=nope", "type=a%20b", "type=x%27"} {
		errCode(t, e.do("GET", "/api/provider-services?"+q, "", "", c), 400, "bad_request")
	}
}

// Before any registry import the pages answer empty lists and no source.
func TestProvidersBeforeAnyImport(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	for _, p := range []string{"/api/providers", "/api/provider-services"} {
		body := e.do("GET", p, "", "", c).Body.String()
		for _, s := range []string{`"items":[]`, `"total":0`, `"source":null`, `"providers":0`} {
			if !strings.Contains(body, s) {
				t.Errorf("%s: %s has no %s", p, body, s)
			}
		}
	}
}

func TestNoProviderAnswerHasABucketOrAKey(t *testing.T) {
	e := newEnv(t)
	c, _, _ := e.providersSignedIn()
	for _, p := range []string{"/api/providers", "/api/providers/microsoft", "/api/providers/acme", "/api/provider-services",
		"/api/provider-services?provider=acme"} {
		body := e.do("GET", p, "", "", c).Body.String()
		for k, v := range s3Markers {
			if strings.Contains(body, v) {
				t.Errorf("%s has the value of %s", p, k)
			}
		}
		for _, f := range []string{"password_hash", "token_hash", "import_id", "content_hash"} {
			if strings.Contains(body, f) {
				t.Errorf("%s has %q", p, f)
			}
		}
	}
}

// gammaRecord is a provider that lists one service key twice: the service in use, then a removed
// one. The merge keeps the first; the removed one became no entry.
func gammaRecord(t *testing.T) source.Record {
	t.Helper()
	svc := func(name, removedAt string) registry.Service {
		return registry.Service{Key: "gamma.mail", DisplayName: name, ServiceTypes: []string{"email"}, Traits: []string{}, RemovedAt: removedAt,
			Evidence: registry.Evidence{DNSRules: []registry.DNSRule{{RecordType: "MX", MatchField: "target", MatcherType: "suffix",
				Pattern: "gamma.example", Confidence: 1, Priority: 100, Lifecycle: registry.Lifecycle{Status: "active"}}}}}
	}
	doc, err := json.Marshal(registry.Provider{Document: registry.Document{Version: registry.ContractVersion, Slug: "gamma",
		DisplayName: "Gamma", Category: "email", Services: []registry.Service{svc("Gamma Mail", ""), svc("Gamma Mail (old)", "2026-11-01")}},
		Ranges: map[string]registry.RangeSummary{}})
	if err != nil {
		t.Fatal(err)
	}
	return source.Record{Kind: "provider", Key: "gamma", Document: doc}
}

// A removed service has no entry in either list, and a key listed twice is two services.
func TestARemovedServiceHasNoEntry(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	if _, err := e.st.Import(ctx, source.Batch{Source: source.Registry, Version: "v", Ranges: map[string][]source.Range{}, Records: []source.Record{gammaRecord(t)}}, nil, "cli", e.clk.now()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Merge(ctx, 0, e.clk.now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	c := e.owner()
	got := allServices(t, e, c, "provider=gamma")
	if len(got) != 2 {
		t.Fatalf("%d services", len(got))
	}
	for _, it := range got {
		if it.Removed != (it.DisplayName == "Gamma Mail (old)") || (it.Entry == nil) != it.Removed {
			t.Errorf("%+v (entry %+v)", it, it.Entry)
		}
	}
	var d providerDetail
	get(t, e, c, "/api/providers/gamma", &d)
	if len(d.Services) != 2 || d.Services[0].Entry == nil || d.Services[1].Entry != nil || d.Services[1].RemovedAt == "" {
		t.Errorf("detail %+v", d.Services)
	}
}

// One "active" on every page: the stored ranges whose status is active, never the record's
// summary (which counts every range not removed: here 7, a number the document's own summary
// could say). Missing ranges are counted beside. A service key the document lists twice is one
// set of ranges: they are counted on its first service only, so the services add up to the
// provider.
func TestActiveIsTheStoredRangesStatusActive(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	doc := `{"document":{"version":"provider-recon/v1","slug":"delta","display_name":"Delta","category":"cloud","aliases":[],"provider_keys":[],
		"services":[{"service_key":"delta.a","display_name":"A","service_types":["iaas"],"traits":[],"evidence":{}},
		            {"service_key":"delta.b","display_name":"B","service_types":["iaas"],"traits":[],"evidence":{}},
		            {"service_key":"delta.a","display_name":"A again","service_types":["iaas"],"traits":[],"evidence":{}}],
		"collection":{"collected_at":"2026-12-01T00:00:00Z","collectors":{},"content_hash":"x"},"candidates":[]},
		"ranges":{"delta.a":{"active":7,"feeds":["z"]}}}`
	r := func(svc, cidr, status, collector string) source.Range {
		return source.Range{Service: svc, CIDR: cidr, Status: status, Collector: collector, Confidence: 1, Source: "official_feed"}
	}
	b := source.Batch{Source: source.Registry, Version: "v", Records: []source.Record{{Kind: "provider", Key: "delta", Document: json.RawMessage(doc)}},
		Ranges: map[string][]source.Range{"delta": {r("delta.a", "10.0.0.0/24", "active", "x"), r("delta.a", "10.0.1.0/24", "missing", "y"),
			r("delta.a", "10.0.2.0/24", "removed", "w"), r("delta.b", "10.1.0.0/24", "active", "y"), r("delta.b", "10.1.1.0/24", "quarantined", "q")}}}
	if _, err := e.st.Import(ctx, b, nil, "cli", e.clk.now()); err != nil {
		t.Fatal(err)
	}
	c := e.owner()
	var l providerList
	get(t, e, c, "/api/providers", &l)
	if len(l.Items) != 1 || l.Items[0].ActiveRanges != 2 || l.Items[0].Missing != 1 || !slices.Equal(l.Items[0].Feeds, []string{"x", "y"}) ||
		l.Totals.ActiveRanges != 2 {
		t.Errorf("list %+v, totals %+v", l.Items, l.Totals)
	}
	ranges := map[string][]int{}
	for _, it := range allServices(t, e, c, "") {
		ranges[it.ServiceKey] = append(ranges[it.ServiceKey], it.ActiveRanges)
	}
	if !slices.Equal(ranges["delta.a"], []int{1, 0}) && !slices.Equal(ranges["delta.a"], []int{0, 1}) || !slices.Equal(ranges["delta.b"], []int{1}) {
		t.Errorf("services %v", ranges)
	}
	var first serviceList
	get(t, e, c, "/api/provider-services?sort=provider", &first)
	if len(first.Items) != 3 || first.Items[0].DisplayName != "A" || first.Items[0].ActiveRanges != 1 || first.Items[2].ActiveRanges != 0 {
		t.Errorf("in the document's order %+v", first.Items)
	}
	var d struct {
		ActiveRanges int         `json:"active_ranges"`
		Ranges       rangeCounts `json:"ranges"`
		Services     []struct {
			ActiveRanges int          `json:"active_ranges"`
			Feeds        []string     `json:"feeds"`
			Ranges       *rangeCounts `json:"ranges"`
		} `json:"services"`
	}
	get(t, e, c, "/api/providers/delta", &d)
	if d.ActiveRanges != 2 || d.Ranges != (rangeCounts{Active: 2, Missing: 1, Removed: 1, Other: 1}) || len(d.Services) != 3 ||
		d.Services[0].ActiveRanges != 1 || !slices.Equal(d.Services[0].Feeds, []string{"x"}) ||
		d.Services[0].Ranges == nil || *d.Services[0].Ranges != (rangeCounts{Active: 1, Missing: 1, Removed: 1}) ||
		d.Services[1].ActiveRanges != 1 || *d.Services[1].Ranges != (rangeCounts{Active: 1, Other: 1}) ||
		d.Services[2].ActiveRanges != 0 || d.Services[2].Ranges != nil {
		t.Errorf("detail %+v", d)
	}
	if got := allProviders(t, e, c, "has_ranges=1"); len(got) != 1 {
		t.Errorf("has_ranges=1: %v", slugsOf(got))
	}
}
