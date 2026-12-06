package merge

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/companycollect"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/pulsarprotect"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
)

// The product fields, in the order Product.Fields lists them.
var productFields = []string{"description", "website", "saas", "oss", "pricing", "cpe", "icon", "categories"}

// facts is what the records say about each candidate, found by the candidate's index.
type facts struct {
	wap   map[int]wappalyzer.Technology
	cc    map[int]companycollect.Technology
	pp    map[int]pulsarprotect.Product
	lines map[int][]vendorLine // technology_vendor lines, in key order
	marks map[int][]SourceRef  // protocol marks
}

type vendorLine struct {
	vendor string
	ref    SourceRef
}

// sortedRecords gives the records of kinds of one source, in (kind, key) order.
func sortedRecords(rs []source.Record) []source.Record {
	rs = slices.Clone(rs)
	slices.SortFunc(rs, func(a, b source.Record) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.Key, b.Key))
	})
	return rs
}

// readFacts decodes the records that carry a product's fields, vendor line or protocol
// mark and finds the candidate each belongs to by its exact name. Lines and marks that
// name no product are reported. When a source has two records for one candidate, the first
// by (kind, key) is the one read.
func readFacts(records map[string][]source.Record, candOfName map[string]int, rep *Report) (*facts, error) {
	f := &facts{wap: map[int]wappalyzer.Technology{}, cc: map[int]companycollect.Technology{}, pp: map[int]pulsarprotect.Product{},
		lines: map[int][]vendorLine{}, marks: map[int][]SourceRef{}}
	fail := func(src string, r source.Record, err error) error {
		return fmt.Errorf("merge: %s %s %q: %w", src, r.Kind, r.Key, err)
	}
	for _, r := range sortedRecords(records[source.Wappalyzer]) {
		if r.Kind != kindWappalyzerTechnology {
			continue
		}
		t, _, err := wappalyzer.Parse(r.Key, r.Document)
		if err != nil {
			return nil, fail(source.Wappalyzer, r, err)
		}
		if ci, ok := candOfName[r.Key]; ok {
			if _, done := f.wap[ci]; !done {
				f.wap[ci] = t
			}
		}
	}
	for _, r := range sortedRecords(records[source.CompanyCollect]) {
		ref := SourceRef{Source: source.CompanyCollect, Kind: r.Kind, Key: r.Key}
		switch r.Kind {
		case companycollect.KindTechnology:
			t, err := companycollect.DecodeTechnology(r.Document)
			if err != nil {
				return nil, fail(source.CompanyCollect, r, err)
			}
			if ci, ok := candOfName[r.Key]; ok {
				if _, done := f.cc[ci]; !done {
					f.cc[ci] = t
				}
			}
		case companycollect.KindTechnologyVendor:
			v, err := companycollect.DecodeTechnologyVendor(r.Document)
			if err != nil {
				return nil, fail(source.CompanyCollect, r, err)
			}
			if ci, ok := candOfName[r.Key]; ok {
				f.lines[ci] = append(f.lines[ci], vendorLine{vendor: strings.TrimSpace(v), ref: ref})
			} else {
				rep.VendorLinesWithoutProduct = append(rep.VendorLinesWithoutProduct, r.Key)
			}
		}
	}
	for _, r := range sortedRecords(records[source.PulsarProtect]) {
		switch r.Kind {
		case pulsarprotect.KindProduct:
			p, err := pulsarprotect.DecodeProduct(r.Document)
			if err != nil {
				return nil, fail(source.PulsarProtect, r, err)
			}
			if ci, ok := candOfName[p.Name]; ok {
				if _, done := f.pp[ci]; !done {
					f.pp[ci] = p
				}
			}
		case pulsarprotect.KindProtocolMark:
			if ci, ok := candOfName[r.Key]; ok {
				f.marks[ci] = append(f.marks[ci], SourceRef{Source: source.PulsarProtect, Kind: r.Kind, Key: r.Key})
			} else {
				rep.ProtocolMarksWithoutProduct = append(rep.ProtocolMarksWithoutProduct, r.Key)
			}
		}
	}
	return f, nil
}

// srcFields is what one source says about a product's fields.
type srcFields struct {
	source     string
	text       map[string]string // field → its value as text; a field that is not set is not there
	saas, oss  *bool
	pricing    []string
	cpeVendor  string
	cpeProduct string
	cats       []int
}

func newSrcFields(src string) *srcFields { return &srcFields{source: src, text: map[string]string{}} }

// str sets a text field unless it is empty after trimming spaces.
func (s *srcFields) str(field, v string) {
	if strings.TrimSpace(v) != "" {
		s.text[field] = v
	}
}

func (s *srcFields) bools(saas, oss *bool) {
	s.saas, s.oss = saas, oss
	if saas != nil {
		s.text["saas"] = strconv.FormatBool(*saas)
	}
	if oss != nil {
		s.text["oss"] = strconv.FormatBool(*oss)
	}
}

func (s *srcFields) priced(pricing []string) {
	if len(pricing) > 0 {
		s.pricing = slices.Clone(pricing)
		s.text["pricing"] = strings.Join(pricing, ",")
	}
}

func (s *srcFields) cpe(vendor, product string) {
	if strings.TrimSpace(vendor) != "" && strings.TrimSpace(product) != "" {
		s.cpeVendor, s.cpeProduct = vendor, product
		s.text["cpe"] = vendor + ":" + product
	}
}

func (s *srcFields) categories(ids []int) {
	if len(ids) == 0 {
		return
	}
	s.cats = slices.Clone(ids)
	slices.Sort(s.cats)
	s.cats = slices.Compact(s.cats)
	parts := make([]string, len(s.cats))
	for i, id := range s.cats {
		parts[i] = strconv.Itoa(id)
	}
	s.text["categories"] = strings.Join(parts, ",")
}

// sources gives what the sources say of candidate ci, in source.FieldOrder.
func (f *facts) sources(ci int) []*srcFields {
	var out []*srcFields
	for _, src := range source.FieldOrder {
		s := newSrcFields(src)
		switch src {
		case source.PulsarProtect:
			p, ok := f.pp[ci]
			if !ok {
				continue
			}
			s.str("description", deref(p.Description))
			s.str("website", deref(p.Website))
			s.str("icon", deref(p.Icon))
			s.bools(p.SaaS, p.OSS)
			s.cpe(deref(p.CPEVendor), deref(p.CPEProduct))
			s.categories(p.Categories)
		case source.CompanyCollect:
			t, ok := f.cc[ci]
			if !ok {
				continue
			}
			s.str("description", t.Description)
			s.str("website", t.Website)
			s.bools(t.SaaS, nil)
			s.categories(t.Cats)
		case source.Wappalyzer:
			t, ok := f.wap[ci]
			if !ok {
				continue
			}
			s.str("description", t.Description)
			s.str("website", t.Website)
			s.str("icon", t.Icon)
			s.bools(t.SaaS, t.OSS)
			s.priced(t.Pricing)
			s.cpe(t.CPEVendor, t.CPEProduct)
			s.categories(t.Cats)
		}
		out = append(out, s)
	}
	return out
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// applyFields gives the product the value of the first source that sets each field, lists
// every source's value in p.Fields and reports a field whose sources give different texts.
func applyFields(p *Product, srcs []*srcFields, rep *Report) {
	for _, field := range productFields {
		var values []FieldValue
		var win *srcFields
		distinct := map[string]bool{}
		for _, s := range srcs {
			text, ok := s.text[field]
			if !ok {
				continue
			}
			values = append(values, FieldValue{Field: field, Source: s.source, Value: text, Wins: win == nil})
			if win == nil {
				win = s
			}
			distinct[text] = true
		}
		if win == nil {
			continue
		}
		p.Fields = append(p.Fields, values...)
		if len(distinct) > 1 {
			rep.FieldDisagreements = append(rep.FieldDisagreements, Disagreement{Key: p.Key, Field: field, Values: values})
		}
		switch field {
		case "description":
			p.Description = win.text[field]
		case "website":
			p.Website = win.text[field]
		case "icon":
			p.Icon = win.text[field]
		case "saas":
			p.SaaS = boolPtr(*win.saas)
		case "oss":
			p.OSS = boolPtr(*win.oss)
		case "pricing":
			p.Pricing = win.pricing
		case "cpe":
			p.CPEVendor, p.CPEProduct = win.cpeVendor, win.cpeProduct
		case "categories":
			p.Categories = win.cats
		}
	}
}

func boolPtr(b bool) *bool { return &b }

// aliasesOf gives a product's aliases: a PulsarProtect file's, and the other spellings of
// the product's name that were joined to it. Never the name itself.
func aliasesOf(c *candidate, pp *pulsarprotect.Product, hasPP bool) []Alias {
	var out []Alias
	add := func(a Alias) {
		if a.Name != c.name && strings.TrimSpace(a.Name) != "" {
			out = addSorted(out, a, func(x, y Alias) int {
				return cmp.Or(strings.Compare(x.Name, y.Name), strings.Compare(x.Source, y.Source))
			})
		}
	}
	if hasPP {
		for _, a := range pp.Aliases {
			add(Alias{Name: a, Source: source.PulsarProtect})
		}
	}
	for _, d := range c.declared {
		add(Alias(d))
	}
	return out
}

// relationCategory is the relation kind whose target is a category id, not a product.
const relationCategory = "requiresCategory"

// relationsOf gives Wappalyzer's relations of a product without repeats of (kind, target),
// the first kept, sorted by kind then target, each with its target resolved by target.
func relationsOf(t wappalyzer.Technology, has bool, target func(Relation) Relation) []Relation {
	var out []Relation
	if !has {
		return out
	}
	type key struct{ kind, target string }
	seen := map[key]bool{}
	for _, r := range t.Relations {
		k := key{r.Kind, r.Target}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, target(Relation{Kind: r.Kind, Target: r.Target, Confidence: r.Confidence, Version: r.Version}))
	}
	slices.SortStableFunc(out, func(a, b Relation) int {
		return cmp.Or(strings.Compare(a.Kind, b.Kind), strings.Compare(a.Target, b.Target))
	})
	return out
}

// buildCategories reads the category records of Wappalyzer (with the names of their
// groups) and of companycollect. On the same id companycollect's wins and the difference
// is reported. The list is sorted by id.
func buildCategories(records map[string][]source.Record, rep *Report) ([]Category, error) {
	groups := map[string]string{} // group id → its name
	for _, r := range records[source.Wappalyzer] {
		if r.Kind != kindWappalyzerGroup {
			continue
		}
		var d struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(r.Document, &d); err != nil {
			return nil, fmt.Errorf("merge: %s %s %q: %w", source.Wappalyzer, r.Kind, r.Key, err)
		}
		groups[r.Key] = d.Name
	}
	byID := map[int]Category{}
	for _, r := range records[source.Wappalyzer] {
		if r.Kind != kindWappalyzerCategory {
			continue
		}
		id, err := strconv.Atoi(r.Key)
		if err != nil {
			return nil, fmt.Errorf("merge: %s %s %q: the key is not a number", source.Wappalyzer, r.Kind, r.Key)
		}
		var d struct {
			Groups   []int  `json:"groups"`
			Name     string `json:"name"`
			Priority int    `json:"priority"`
		}
		if err := json.Unmarshal(r.Document, &d); err != nil {
			return nil, fmt.Errorf("merge: %s %s %q: %w", source.Wappalyzer, r.Kind, r.Key, err)
		}
		c := Category{ID: id, Name: d.Name, Priority: d.Priority, Source: source.Wappalyzer, Groups: []string{}}
		for _, g := range d.Groups {
			gid := strconv.Itoa(g)
			if name, ok := groups[gid]; ok {
				c.Groups = append(c.Groups, name)
			} else {
				c.Groups = append(c.Groups, gid)
			}
		}
		byID[id] = c
	}
	for _, r := range records[source.CompanyCollect] {
		if r.Kind != companycollect.KindCategory {
			continue
		}
		id, err := strconv.Atoi(r.Key)
		if err != nil {
			return nil, fmt.Errorf("merge: %s %s %q: the key is not a number", source.CompanyCollect, r.Kind, r.Key)
		}
		name, priority, err := companycollect.DecodeCategory(r.Document)
		if err != nil {
			return nil, fmt.Errorf("merge: %s %s %q: %w", source.CompanyCollect, r.Kind, r.Key, err)
		}
		if w, clash := byID[id]; clash {
			for _, d := range []struct {
				field, cc, wap string
				differs        bool
			}{
				{"name", name, w.Name, name != w.Name},
				{"priority", strconv.Itoa(priority), strconv.Itoa(w.Priority), priority != w.Priority},
			} {
				if d.differs {
					rep.FieldDisagreements = append(rep.FieldDisagreements, Disagreement{Key: "category:" + r.Key, Field: d.field, Values: []FieldValue{
						{Field: d.field, Source: source.CompanyCollect, Value: d.cc, Wins: true},
						{Field: d.field, Source: source.Wappalyzer, Value: d.wap},
					}})
				}
			}
		}
		byID[id] = Category{ID: id, Name: name, Priority: priority, Source: source.CompanyCollect}
	}
	var out []Category
	for _, id := range slices.Sorted(maps.Keys(byID)) {
		out = append(out, byID[id])
	}
	return out, nil
}
