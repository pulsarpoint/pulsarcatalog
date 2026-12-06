package merge_test

import (
	"encoding/json"
	"slices"
	"strconv"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

// rec is one raw record with the source it comes from.
type rec struct {
	src string
	r   source.Record
}

// wap gives one Wappalyzer technology record per name.
func wap(names ...string) []rec {
	var out []rec
	for _, n := range names {
		out = append(out, rec{source.Wappalyzer, source.Record{Kind: "technology", Key: n, Document: json.RawMessage(`{}`)}})
	}
	return out
}

// cc gives one companycollect technology record per name.
func cc(names ...string) []rec {
	var out []rec
	for _, n := range names {
		out = append(out, rec{source.CompanyCollect, source.Record{Kind: "technology", Key: n, Document: json.RawMessage(`{}`)}})
	}
	return out
}

// ccSignal gives a companycollect DNS signal record for a technology.
func ccSignal(technology string) []rec {
	doc, _ := json.Marshal(map[string]any{"technology": technology, "record_types": []string{"TXT"}, "labels": []string{},
		"targets": []string{}, "target_hosts": []string{}, "service_type": "", "confidence": 0.9})
	return []rec{{source.CompanyCollect, source.Record{Kind: "dns_signal", Key: technology + "#0123456789ab", Document: doc}}}
}

// reg gives a registry provider record with one service; technology "" = the service names no product.
func reg(provider, service, technology, display string) []rec {
	return regServices(provider, registry.Service{Key: service, DisplayName: display, Technology: technology})
}

// regServices gives a registry provider record with the services given.
func regServices(provider string, services ...registry.Service) []rec {
	doc, err := json.Marshal(registry.Provider{
		Document: registry.Document{Slug: provider, DisplayName: provider, Services: services},
		Ranges:   map[string]registry.RangeSummary{},
	})
	if err != nil {
		panic(err)
	}
	return []rec{{source.Registry, source.Record{Kind: "provider", Key: provider, Document: doc}}}
}

// pp gives a PulsarProtect product file record.
func pp(key, name string) []rec {
	doc, _ := json.Marshal(map[string]any{"name": name})
	return []rec{{source.PulsarProtect, source.Record{Kind: "product", Key: key, Document: doc}}}
}

// ppPattern gives a PulsarProtect HTML pattern record filed under a technology name.
func ppPattern(name string) []rec {
	return []rec{{source.PulsarProtect, source.Record{Kind: "html_pattern", Key: name, Document: json.RawMessage(`{"patterns":["<x-widget"]}`)}}}
}

// recs puts records by source, as Merge takes them.
func recs(groups ...[]rec) map[string][]source.Record {
	out := map[string][]source.Record{}
	for _, g := range groups {
		for _, r := range g {
			out[r.src] = append(out[r.src], r.r)
		}
	}
	return out
}

func merge1(t *testing.T, records map[string][]source.Record, known merge.Known) merge.Result {
	t.Helper()
	r, err := merge.Merge(records, known)
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	noRepeats(t, r)
	return r
}

// noRepeats fails when a result repeats what the store keeps once: a (field, source) pair
// of a vendor or product, an alias, a relation (kind, target), a category id.
func noRepeats(t *testing.T, r merge.Result) {
	t.Helper()
	type pair struct{ a, b string }
	check := func(owner string, fields []merge.FieldValue) {
		seen := map[pair]bool{}
		for _, f := range fields {
			if k := (pair{f.Field, f.Source}); seen[k] {
				t.Errorf("%s: field %v is listed twice", owner, k)
			} else {
				seen[k] = true
			}
		}
	}
	for _, v := range r.Vendors {
		check("vendor "+v.Key, v.Fields)
		if c := slices.Clone(v.Aliases); len(slices.Compact(slices.Sorted(slices.Values(c)))) != len(c) {
			t.Errorf("vendor %s: repeated alias in %v", v.Key, c)
		}
	}
	for _, p := range r.Products {
		check("product "+p.Key, p.Fields)
		seenA, seenR, seenC := map[pair]bool{}, map[pair]bool{}, map[int]bool{}
		for _, a := range p.Aliases {
			if k := (pair{a.Name, a.Source}); seenA[k] {
				t.Errorf("product %s: alias %v twice", p.Key, k)
			} else {
				seenA[k] = true
			}
		}
		for _, rel := range p.Relations {
			if k := (pair{rel.Kind, rel.Target}); seenR[k] {
				t.Errorf("product %s: relation %v twice", p.Key, k)
			} else {
				seenR[k] = true
			}
		}
		for _, c := range p.Categories {
			if seenC[c] {
				t.Errorf("product %s: category %d twice", p.Key, c)
			}
			seenC[c] = true
		}
	}
}

// keys gives name → key of the products named by a product name (not by a service).
func keys(r merge.Result) map[string]string {
	out := map[string]string{}
	for _, p := range r.Products {
		if p.NameFrom == "product" {
			out[p.Name] = p.Key
		}
	}
	return out
}

// identity gives the identity key of the product named name by a product name.
func identity(r merge.Result, name string) string {
	for _, p := range r.Products {
		if p.NameFrom == "product" && p.Name == name {
			return p.IdentityKey
		}
	}
	return ""
}

// keyOfService gives the key of the product that has the service.
func keyOfService(r merge.Result, serviceKey string) string {
	for _, p := range r.Products {
		for _, s := range p.Services {
			if s.Key == serviceKey {
				return p.Key
			}
		}
	}
	return ""
}

// known turns a result into the Known the next merge gets: every product living.
func known(r merge.Result) merge.Known {
	var k merge.Known
	for _, p := range r.Products {
		var ns []string
		for _, n := range p.Names {
			if !slices.Contains(ns, n.Name) {
				ns = append(ns, n.Name)
			}
		}
		k.Products = append(k.Products, merge.KnownProduct{Key: p.Key, IdentityKey: p.IdentityKey, Name: p.Name, Names: ns})
	}
	return k
}

func only(t *testing.T, ps []merge.Product) merge.Product {
	t.Helper()
	if len(ps) != 1 {
		t.Fatalf("want one product, got %d: %+v", len(ps), ps)
	}
	return ps[0]
}

func noteKeys(ns []merge.KeyNote) []string {
	out := []string{}
	for _, n := range ns {
		out = append(out, n.Key)
	}
	return out
}

// carry is the Known the store holds after a merge: the result's products living, every
// earlier row that is not among them retired with the names it carried before.
func carry(prev merge.Known, r merge.Result) merge.Known {
	next := known(r)
	for _, row := range prev.Products {
		if !slices.ContainsFunc(r.Products, func(p merge.Product) bool { return p.Key == row.Key }) {
			row.Retired = true
			next.Products = append(next.Products, row)
		}
	}
	return next
}

// raw gives one record of a source with a document built from v.
func raw(src, kind, key string, v any) []rec {
	doc, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return []rec{{src, source.Record{Kind: kind, Key: key, Document: doc}}}
}

// ccTech gives a companycollect technology record with the document fields given.
func ccTech(name string, doc map[string]any) []rec {
	return raw(source.CompanyCollect, "technology", name, doc)
}

// ccVendor gives a companycollect vendor record.
func ccVendor(key string, doc map[string]any) []rec {
	doc["vendor"] = key
	return raw(source.CompanyCollect, "vendor", key, doc)
}

// ccLine gives a companycollect technology_vendor line.
func ccLine(technology, vendor string) []rec {
	return raw(source.CompanyCollect, "technology_vendor", technology, map[string]string{"vendor": vendor})
}

// ccCategory gives a companycollect category record.
func ccCategory(id int, name string) []rec {
	return raw(source.CompanyCollect, "category", strconv.Itoa(id), map[string]any{"name": name, "priority": 1})
}

// wapDoc gives a Wappalyzer technology record with the document given as JSON.
func wapDoc(name, doc string) []rec {
	return []rec{{source.Wappalyzer, source.Record{Kind: "technology", Key: name, Document: json.RawMessage(doc)}}}
}

// wapCategory and wapGroup give Wappalyzer category and group records.
func wapCategory(id int, name string, groups ...int) []rec {
	return raw(source.Wappalyzer, "category", strconv.Itoa(id), map[string]any{"groups": groups, "name": name, "priority": 2})
}

func wapGroup(id int, name string) []rec {
	return raw(source.Wappalyzer, "group", strconv.Itoa(id), map[string]any{"name": name})
}

// ppFile gives a PulsarProtect product file record with the document fields given (name included).
func ppFile(key string, doc map[string]any) []rec {
	return raw(source.PulsarProtect, "product", key, doc)
}

// ppMark gives a PulsarProtect protocol mark.
func ppMark(technology string) []rec {
	return raw(source.PulsarProtect, "protocol_mark", technology, map[string]any{})
}

// provider gives a registry provider record with a display name, aliases and services.
func provider(slug, display string, aliases []string, services ...registry.Service) []rec {
	return raw(source.Registry, "provider", slug, registry.Provider{
		Document: registry.Document{Slug: slug, DisplayName: display, Website: "https://" + slug + ".example", Country: "US",
			Aliases: aliases, ProviderKeys: []string{slug + "-key"}, Services: services},
		Ranges: map[string]registry.RangeSummary{},
	})
}

// vendorOf gives the vendor with the key, failing when there is none.
func vendorOf(t *testing.T, r merge.Result, key string) merge.Vendor {
	t.Helper()
	for _, v := range r.Vendors {
		if v.Key == key {
			return v
		}
	}
	t.Fatalf("no vendor %q in %+v", key, r.Vendors)
	return merge.Vendor{}
}

// productNamed gives the product with the name (by a product name or a service), failing when there is none.
func productNamed(t *testing.T, r merge.Result, name string) merge.Product {
	t.Helper()
	for _, p := range r.Products {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("no product %q", name)
	return merge.Product{}
}

// fieldValues gives the product's values of one field as "source=value" (a "*" after the winner).
func fieldValues(p merge.Product, field string) []string {
	var out []string
	for _, f := range p.Fields {
		if f.Field == field {
			s := f.Source + "=" + f.Value
			if f.Wins {
				s += "*"
			}
			out = append(out, s)
		}
	}
	return out
}

// regDoc gives a registry provider record (slug = key) with the services given.
func regDoc(slug string, services ...registry.Service) []rec {
	return raw(source.Registry, "provider", slug, registry.Provider{
		Document: registry.Document{Slug: slug, DisplayName: slug, Services: services},
		Ranges:   map[string]registry.RangeSummary{},
	})
}

// svc gives a registry service named by its display name, with rules built by dnsRule, httpRule and so on.
func svc(key, display string, rules ...any) registry.Service {
	s := registry.Service{Key: key, DisplayName: display}
	for _, r := range rules {
		switch r := r.(type) {
		case registry.DNSRule:
			s.Evidence.DNSRules = append(s.Evidence.DNSRules, r)
		case registry.HTTPRule:
			s.Evidence.HTTPRules = append(s.Evidence.HTTPRules, r)
		case registry.PTRRule:
			s.Evidence.PTRRules = append(s.Evidence.PTRRules, r)
		case registry.EnvFromRule:
			s.Evidence.EnvFromRules = append(s.Evidence.EnvFromRules, r)
		case registry.ASN:
			s.Evidence.ASNs = append(s.Evidence.ASNs, r)
		case registry.CertificateIdentity:
			s.Evidence.CertificateIdentities = append(s.Evidence.CertificateIdentities, r)
		case registry.BannerRule:
			s.Evidence.BannerRules = append(s.Evidence.BannerRules, r)
		case registry.ProbeRule:
			s.Evidence.ProbeRules = append(s.Evidence.ProbeRules, r)
		default:
			panic("svc: not a rule")
		}
	}
	return s
}

func dnsRule(recordType, field, matcher, pattern string) registry.DNSRule {
	return registry.DNSRule{RecordType: recordType, MatchField: field, MatcherType: matcher, Pattern: pattern, Confidence: 0.9}
}

func httpRule(part, header, matcher, pattern string) registry.HTTPRule {
	return registry.HTTPRule{HTTPPart: part, HeaderName: header, MatcherType: matcher, Pattern: pattern, Confidence: 0.8}
}

func probeRule(kind, label, recordType string) registry.ProbeRule {
	return registry.ProbeRule{Kind: kind, Label: label, RecordType: recordType, Purpose: "find it", Confidence: 0.7}
}

// removed marks a rule of any registry kind removed.
func removed[T any](rule T) T {
	switch r := any(&rule).(type) {
	case *registry.DNSRule:
		r.Status = registry.Removed
	case *registry.HTTPRule:
		r.Status = registry.Removed
	case *registry.ProbeRule:
		r.Status = registry.Removed
	case *registry.PTRRule:
		r.Status = registry.Removed
	case *registry.ASN:
		r.Status = registry.Removed
	default:
		panic("removed: unknown rule")
	}
	return rule
}

// ccDoc gives a companycollect technology record with the document given as JSON.
func ccDoc(name, doc string) []rec {
	return []rec{{source.CompanyCollect, source.Record{Kind: "technology", Key: name, Document: json.RawMessage(doc)}}}
}

// ccSignalDoc gives a companycollect dns_signal record with the document given as JSON.
func ccSignalDoc(key, doc string) []rec {
	return []rec{{source.CompanyCollect, source.Record{Kind: "dns_signal", Key: key, Document: json.RawMessage(doc)}}}
}

// ppPatterns gives a PulsarProtect html_pattern record with the patterns given.
func ppPatterns(name string, patterns ...string) []rec {
	return raw(source.PulsarProtect, "html_pattern", name, map[string]any{"patterns": patterns})
}

// detectionsOf gives the rows of one method.
func detectionsOf(r merge.Result, method string) []merge.Detection {
	var out []merge.Detection
	for _, d := range r.Detections {
		if d.Method == method {
			out = append(out, d)
		}
	}
	return out
}
