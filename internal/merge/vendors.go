package merge

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/names"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/companycollect"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

// vendorSet is the vendors of one merge and what a product's vendor rules need of them.
type vendorSet struct {
	list         []Vendor
	resolve      map[string]string   // a provider slug or a companycollect vendor key → the key of its vendor
	byCPE        map[string][]string // a CPE vendor id → the vendors listing it, sorted
	slugOfRecord map[string]string   // a registry provider record's key → the provider's slug
}

// vendorParts is what the sources say about one vendor before the fields are chosen.
type vendorParts struct {
	key      string
	provider *registry.Document
	ccs      []companycollect.Vendor // the one with the vendor's key first, then in key order
	ccKeys   []string
}

// buildVendors applies "Vendors": every registry provider is a vendor under its slug; a
// companycollect vendor joins the provider with the same key, else the provider whose
// display name or alias has its normalised name, else it is a vendor of its own.
func buildVendors(records map[string][]source.Record, dec *decoded, rep *Report) (*vendorSet, error) {
	type provider struct {
		slug, recordKey string
		doc             registry.Document
	}
	var provs []provider
	for _, r := range records[source.Registry] {
		if r.Kind != kindRegistryProvider {
			continue
		}
		p, err := dec.provider(r)
		if err != nil {
			return nil, fmt.Errorf("merge: %s %s %q: %w", source.Registry, r.Kind, r.Key, err)
		}
		provs = append(provs, provider{slug: cmp.Or(p.Document.Slug, r.Key), recordKey: r.Key, doc: p.Document})
	}
	slices.SortFunc(provs, func(a, b provider) int {
		return cmp.Or(strings.Compare(a.slug, b.slug), strings.Compare(a.recordKey, b.recordKey))
	})

	vs := &vendorSet{resolve: map[string]string{}, byCPE: map[string][]string{}, slugOfRecord: map[string]string{}}
	parts := map[string]*vendorParts{}
	nameOf := map[string]string{} // the normalised display name or alias of a provider → its slug
	for _, p := range provs {
		vs.slugOfRecord[p.recordKey] = p.slug
		if parts[p.slug] != nil {
			continue
		}
		doc := p.doc
		parts[p.slug] = &vendorParts{key: p.slug, provider: &doc}
		vs.resolve[p.slug] = p.slug
		for _, n := range append([]string{p.doc.DisplayName}, p.doc.Aliases...) {
			if n = names.Normalize(n); n != "" {
				if _, taken := nameOf[n]; !taken {
					nameOf[n] = p.slug
				}
			}
		}
	}

	type ccVendor struct {
		key string
		v   companycollect.Vendor
	}
	var ccs []ccVendor
	for _, r := range records[source.CompanyCollect] {
		if r.Kind != companycollect.KindVendor {
			continue
		}
		v, err := companycollect.DecodeVendor(r.Document)
		if err != nil {
			return nil, fmt.Errorf("merge: %s %s %q: %w", source.CompanyCollect, r.Kind, r.Key, err)
		}
		ccs = append(ccs, ccVendor{key: cmp.Or(v.Vendor, r.Key), v: v})
	}
	type nameJoin struct{ slug, provider, vendor string }
	var joins []nameJoin
	slices.SortFunc(ccs, func(a, b ccVendor) int { return strings.Compare(a.key, b.key) })
	for _, c := range ccs {
		target := c.key
		if _, byKey := parts[c.key]; !byKey {
			if slug, byName := nameOf[names.Normalize(c.v.Name)]; byName && names.Normalize(c.v.Name) != "" {
				target = slug
				joins = append(joins, nameJoin{slug: slug, provider: parts[slug].provider.DisplayName, vendor: c.v.Name})
			}
		}
		if parts[target] == nil {
			parts[target] = &vendorParts{key: target}
		}
		parts[target].ccs = append(parts[target].ccs, c.v)
		parts[target].ccKeys = append(parts[target].ccKeys, c.key)
		vs.resolve[c.key] = target
	}

	for _, key := range sortedKeys(parts) {
		parts[key].exactKeyFirst()
		for _, extra := range parts[key].ccKeys[min(1, len(parts[key].ccKeys)):] {
			rep.VendorsJoinedTwice = append(rep.VendorsJoinedTwice, KeyNote{Key: key, Name: extra})
		}
		v := parts[key].vendor()
		for _, id := range v.CPEVendors {
			vs.byCPE[id] = append(vs.byCPE[id], key)
		}
		vs.list = append(vs.list, v)
	}
	for _, j := range joins { // a joined vendor is reported under the name it ends up with
		name := vs.list[slices.IndexFunc(vs.list, func(v Vendor) bool { return v.Key == j.slug })].Name
		rep.VendorsJoinedByName = append(rep.VendorsJoinedByName, Join{Name: name, Names: []DeclaredName{
			{Name: j.provider, Source: source.Registry}, {Name: j.vendor, Source: source.CompanyCollect},
		}})
	}
	return vs, nil
}

// exactKeyFirst moves the companycollect vendor whose key is the vendor's key to the front,
// so it gives the fields; the others stay in key order.
func (p *vendorParts) exactKeyFirst() {
	i := slices.Index(p.ccKeys, p.key)
	if i <= 0 {
		return
	}
	cc, k := p.ccs[i], p.ccKeys[i]
	copy(p.ccs[1:i+1], p.ccs[:i])
	copy(p.ccKeys[1:i+1], p.ccKeys[:i])
	p.ccs[0], p.ccKeys[0] = cc, k
}

// vendor chooses the fields of a vendor: companycollect's first, then the registry's.
func (p *vendorParts) vendor() Vendor {
	v := Vendor{Key: p.key}
	type value struct{ source, text string }
	for _, f := range []struct {
		field string
		dst   *string
		cc    func(companycollect.Vendor) string
		reg   func(registry.Document) string
	}{
		{"name", &v.Name, func(c companycollect.Vendor) string { return c.Name }, func(d registry.Document) string { return d.DisplayName }},
		{"description", &v.Description, func(c companycollect.Vendor) string { return c.Description }, nil},
		{"website", &v.Website, func(c companycollect.Vendor) string { return c.Website }, func(d registry.Document) string { return d.Website }},
		{"country", &v.Country, func(c companycollect.Vendor) string { return c.Country }, func(d registry.Document) string { return d.Country }},
		{"icon", &v.Icon, func(c companycollect.Vendor) string { return c.Icon }, nil},
	} {
		var vals []value
		if len(p.ccs) > 0 { // the first companycollect vendor (exactKeyFirst) gives the values
			vals = append(vals, value{source.CompanyCollect, f.cc(p.ccs[0])})
		}
		if p.provider != nil && f.reg != nil {
			vals = append(vals, value{source.Registry, f.reg(*p.provider)})
		}
		won := false
		for _, val := range vals {
			if strings.TrimSpace(val.text) == "" {
				continue
			}
			v.Fields = append(v.Fields, FieldValue{Field: f.field, Source: val.source, Value: val.text, Wins: !won})
			if !won {
				*f.dst = val.text
				won = true
			}
		}
	}
	for _, c := range p.ccs {
		v.CPEVendors = append(v.CPEVendors, c.CPEVendors...)
		v.Aliases = append(v.Aliases, c.Aliases...)
	}
	if len(p.ccs) > 0 {
		v.Sources = append(v.Sources, source.CompanyCollect)
	}
	if p.provider != nil {
		v.Sources = append(v.Sources, source.Registry)
		v.ProviderKeys = slices.Clone(p.provider.ProviderKeys)
		v.Aliases = append(v.Aliases, p.provider.Aliases...)
	}
	v.Aliases = append(v.Aliases, slices.DeleteFunc(slices.Clone(p.ccKeys), func(k string) bool { return k == p.key })...)
	v.Aliases = slices.DeleteFunc(v.Aliases, func(a string) bool { return a == p.key })
	v.CPEVendors = cleanSet(v.CPEVendors)
	v.ProviderKeys = cleanSet(v.ProviderKeys)
	v.Aliases = cleanSet(v.Aliases)
	return v
}

// cleanSet sorts, drops empty texts and repeats; it gives nil for nothing.
func cleanSet(s []string) []string {
	s = slices.DeleteFunc(s, func(x string) bool { return strings.TrimSpace(x) == "" })
	slices.Sort(s)
	return slices.Compact(s)
}

// vote is one rule's answer to "which vendor is this product's".
type vote struct{ rule, vendor string }

// vendorOfProduct applies the rules of "A product's vendor" in their order. providers are
// the slugs of the providers whose services name the product; line and inline are the
// vendor keys the technology_vendor line and companycollect's technology write ("" =
// none); cpeVendor is the winning CPE vendor ("" = none), cpeSource the source it is from.
func (vs *vendorSet) vendorOfProduct(key, name string, providers []string, line, inline, cpeVendor string, rep *Report) string {
	var votes []vote
	switch {
	case len(providers) > 1:
		rep.TechnologyOnTwoProviders = append(rep.TechnologyOnTwoProviders, name)
	case len(providers) == 1:
		votes = append(votes, vote{"registry", providers[0]})
	}
	for _, w := range []struct{ rule, key string }{{"technology_vendors", line}, {"technology", inline}} {
		if w.key == "" {
			continue
		}
		if v, ok := vs.resolve[w.key]; ok {
			votes = append(votes, vote{w.rule, v})
		} else {
			rep.UnknownVendorKeys = append(rep.UnknownVendorKeys, KeyNote{Key: w.key, Name: name})
		}
	}
	if cpeVendor != "" {
		if vendors := vs.byCPE[cpeVendor]; len(vendors) == 1 {
			votes = append(votes, vote{"cpe", vendors[0]})
		}
	}
	if len(votes) == 0 {
		return ""
	}
	var values []FieldValue
	distinct := map[string]bool{}
	for i, v := range votes {
		values = append(values, FieldValue{Field: "vendor", Source: v.rule, Value: v.vendor, Wins: i == 0})
		distinct[v.vendor] = true
	}
	if len(distinct) > 1 {
		rep.VendorDisagreements = append(rep.VendorDisagreements, Disagreement{Key: key, Field: "vendor", Values: values})
	}
	return votes[0].vendor
}
