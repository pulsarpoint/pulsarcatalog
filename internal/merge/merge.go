package merge

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
	namerules "github.com/pulsarpoint/pulsarcatalog/internal/names"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/custom"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/nmap"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
)

// The record kinds the merge reads whose kind names no constant in their source package.
const (
	kindWappalyzerTechnology = "technology"
	kindRegistryProvider     = "provider"
	kindWappalyzerCategory   = "category"
	kindWappalyzerGroup      = "group"
)

// Merge decides from the raw records (by source) and the rows of earlier merges which
// records are one product, and gives every product its key. The same input, in any order,
// gives the same result. A record it cannot read is skipped and listed in the report's
// records_not_read; an error is a programming error, never the data's.
func Merge(records map[string][]source.Record, known Known) (Result, error) {
	records, notRead, dec := readable(records)
	decls, services, dups, err := readNames(records, dec)
	if err != nil {
		return Result{}, err
	}
	rep := Report{
		Counts:                 map[string]int{},
		JoinedByNormalisedName: []Join{},
		CollisionNames:         [][]string{},
		NumberedKeys:           []KeyNote{},
		ServiceNamed:           []ServiceNote{},
		IdentityChanged:        []KeyNote{},
		Retired:                []KeyNote{},
		New:                    []KeyNote{},
		Returned:               []KeyNote{},
		DuplicateServiceKeys:   dups,
		ServicesWithoutVendor:  []KeyNote{},

		ReplacedByRetiredTargets: []ReplacedLink{},

		VendorsJoinedByName:           []Join{},
		VendorDisagreements:           []Disagreement{},
		FieldDisagreements:            []Disagreement{},
		TechnologyOnTwoProviders:      []string{},
		VendorLinesWithoutProduct:     []string{},
		RegistryOnlyTechnologies:      []string{},
		ProtocolMarksWithoutProduct:   []string{},
		UnknownVendorKeys:             []KeyNote{},
		UnknownCategories:             []KeyNote{},
		VendorsJoinedTwice:            []KeyNote{},
		RulesNotUnderstood:            []string{},
		RulesWithoutProduct:           []string{},
		RelationsWithoutTarget:        []RelationNote{},
		NetworkServiceUnknownProducts: []KeyNote{},
		DuplicateProductCPEs:          []CPECollision{},
		DuplicateNmapAliases:          []NmapAliasCollision{},
		NmapIgnoredButMapped:          []KeyNote{},
		RecordsNotRead:                notRead,
	}
	cands := buildCandidates(decls, services, &rep)
	keys := assignKeys(cands, known.Products, &rep)

	keyOfName := map[string]string{} // an exact declared name → the key of its product
	candOfName := map[string]int{}   // an exact declared name → its candidate
	candOfService := map[string]int{}
	for ci, c := range cands {
		for _, n := range c.spellings {
			keyOfName[n] = keys[ci]
			candOfName[n] = ci
		}
		if c.namedByService() {
			candOfService[c.serviceKey] = ci
		}
	}
	vs, err := buildVendors(records, dec, &rep)
	if err != nil {
		return Result{}, err
	}
	f, err := readFacts(records, dec, candOfName, &rep)
	if err != nil {
		return Result{}, err
	}
	cats, err := buildCategories(records, &rep)
	if err != nil {
		return Result{}, err
	}
	knownCats := map[int]bool{}
	catNames := map[string]string{} // a category id as text → its name
	for _, c := range cats {
		knownCats[c.ID] = true
		catNames[strconv.Itoa(c.ID)] = c.Name
	}
	// target resolves a relation's target: a product target to the key and name of the
	// product that declares that exact name, a category to its name.
	target := func(r Relation) Relation {
		if r.Kind == relationCategory {
			r.TargetName = cmp.Or(catNames[r.Target], r.Target)
			return r
		}
		r.TargetName = r.Target
		if ci, ok := candOfName[r.Target]; ok {
			r.TargetKey, r.TargetName = keys[ci], cands[ci].name
		}
		return r
	}
	providersOf := map[int][]string{} // candidate → the slugs of the providers whose services name it
	for _, s := range services {
		if s.ref.Source != source.Registry {
			continue
		}
		ci, ok := candOfName[s.technology]
		if s.technology == "" {
			ci, ok = candOfService[s.service.Key]
		}
		if ok {
			if slug := vs.slugOfRecord[s.ref.Key]; !slices.Contains(providersOf[ci], slug) {
				providersOf[ci] = append(providersOf[ci], slug)
			}
		}
	}

	var res Result
	res.Vendors = vs.list
	res.Categories = cats
	for ci, c := range cands {
		p := Product{
			Key: keys[ci], IdentityKey: c.identity, Name: c.name, NameFrom: "product",
			Names: c.declared, Services: c.services, Sources: c.sources, Records: c.refs,
		}
		if c.namedByService() {
			p.NameFrom = "service"
			rep.ServiceNamed = append(rep.ServiceNamed, ServiceNote{ServiceKey: c.serviceKey, Name: c.name, SameNameAs: keyOfName[c.name]})
		} else if len(c.sources) == 1 && c.sources[0] == source.Registry {
			rep.RegistryOnlyTechnologies = append(rep.RegistryOnlyTechnologies, c.name)
		}
		rep.Counts["services"] += len(c.services)

		applyFields(&p, f.sources(ci), &rep)
		for _, id := range p.Categories {
			if !knownCats[id] {
				rep.UnknownCategories = append(rep.UnknownCategories, KeyNote{Key: strconv.Itoa(id), Name: c.name})
			}
		}
		pp, hasPP := f.pp[ci]
		p.Aliases = aliasesOf(c, &pp, hasPP)
		p.CPEs = candidateCPEs(&p, &pp, hasPP)
		p.NmapAliases = candidateNmapAliases(&pp, hasPP)
		wt, hasWap := f.wap[ci]
		p.Relations = relationsOf(wt, hasWap, target)
		for _, r := range p.Relations {
			if r.Kind != relationCategory && r.TargetKey == "" {
				rep.RelationsWithoutTarget = append(rep.RelationsWithoutTarget, RelationNote{ProductKey: p.Key, Kind: r.Kind, Target: r.Target})
			}
		}
		for _, l := range f.lines[ci] {
			p.Records = addSorted(p.Records, l.ref, compareRefs)
		}
		for _, m := range f.marks[ci] {
			p.Records = addSorted(p.Records, m, compareRefs)
			p.Protocol = true
		}
		var line string
		if i := slices.IndexFunc(f.lines[ci], func(l vendorLine) bool { return l.vendor != "" }); i >= 0 {
			line = f.lines[ci][i].vendor
		}
		cpeVendor := p.CPEVendor
		p.VendorKey = vs.vendorOfProduct(p.Key, c.name, providersOf[ci], line, strings.TrimSpace(f.cc[ci].Vendor), cpeVendor, &rep)
		if len(p.Services) > 0 && p.VendorKey == "" {
			rep.ServicesWithoutVendor = append(rep.ServicesWithoutVendor, KeyNote{Key: p.Key, Name: p.Name})
		}
		var deliveryOverride string
		if hasPP && pp.Delivery != nil {
			deliveryOverride = strings.TrimSpace(*pp.Delivery)
		}
		p.Delivery = computeDelivery(p, deliveryOverride)
		res.Products = append(res.Products, p)
	}
	slices.SortFunc(res.Products, func(a, b Product) int { return strings.Compare(a.Key, b.Key) })
	suppressDuplicateProductCPEs(res.Products, &rep)
	suppressDuplicateNmapAliases(res.Products, &rep)
	keyOfService := map[string]string{}
	for _, p := range res.Products {
		for _, s := range p.Services {
			keyOfService[s.Key] = p.Key
		}
	}
	dets, odd, without, detRefs, err := buildDetections(detectionInput{records: records, decoded: dec, keyOfName: keyOfName, keyOfService: keyOfService, liveServices: services})
	if err != nil {
		return Result{}, err
	}
	res.Detections = dets
	rep.RulesNotUnderstood = append(rep.RulesNotUnderstood, odd...)
	rep.RulesWithoutProduct = append(rep.RulesWithoutProduct, without...)
	for i := range res.Products {
		for _, ref := range detRefs[res.Products[i].Key] {
			res.Products[i].Records = addSorted(res.Products[i].Records, ref, compareRefs)
		}
	}
	for _, d := range dets {
		if d.Evaluated {
			rep.Counts["detections"]++
		} else {
			rep.Counts["not_evaluated"]++
		}
	}
	livingProduct := make(map[string]bool, len(res.Products))
	for _, p := range res.Products {
		livingProduct[p.Key] = true
	}
	res.NetworkServices, err = buildNetworkServices(records[source.Local], livingProduct, &rep)
	if err != nil {
		return Result{}, err
	}
	res.NmapEntries, rep.NmapIgnoredButMapped = evaluateNmapEntries(records, res.Products, rep.DuplicateProductCPEs, rep.DuplicateNmapAliases)
	rep.Counts["products"] = len(res.Products)
	rep.Counts["vendors"] = len(res.Vendors)
	rep.Counts["network_services"] = len(res.NetworkServices)
	rep.Counts["nmap_entries"] = len(res.NmapEntries)

	slices.SortFunc(rep.JoinedByNormalisedName, func(a, b Join) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(rep.CollisionNames, slices.Compare[[]string])
	slices.SortFunc(rep.RelationsWithoutTarget, func(a, b RelationNote) int {
		return cmp.Or(strings.Compare(a.ProductKey, b.ProductKey), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Target, b.Target))
	})
	slices.SortFunc(rep.ServiceNamed, func(a, b ServiceNote) int {
		return cmp.Or(strings.Compare(a.ServiceKey, b.ServiceKey), strings.Compare(a.Name, b.Name))
	})
	slices.SortFunc(rep.VendorsJoinedByName, func(a, b Join) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Names[1].Name, b.Names[1].Name))
	})
	for _, l := range [][]Disagreement{rep.VendorDisagreements, rep.FieldDisagreements} {
		slices.SortFunc(l, func(a, b Disagreement) int {
			return cmp.Or(strings.Compare(a.Key, b.Key), strings.Compare(a.Field, b.Field))
		})
	}
	for _, l := range []*[]string{&rep.TechnologyOnTwoProviders, &rep.VendorLinesWithoutProduct, &rep.RegistryOnlyTechnologies, &rep.ProtocolMarksWithoutProduct} {
		slices.Sort(*l)
		*l = slices.Compact(*l)
	}
	for _, l := range [][]KeyNote{rep.NumberedKeys, rep.IdentityChanged, rep.Retired, rep.New, rep.Returned, rep.ServicesWithoutVendor, rep.UnknownVendorKeys, rep.UnknownCategories, rep.VendorsJoinedTwice, rep.NetworkServiceUnknownProducts, rep.NmapIgnoredButMapped} {
		slices.SortFunc(l, compareNotes)
	}
	slices.SortFunc(rep.DuplicateProductCPEs, func(a, b CPECollision) int { return strings.Compare(a.CPE, b.CPE) })
	slices.SortFunc(rep.DuplicateNmapAliases, func(a, b NmapAliasCollision) int { return strings.Compare(a.Alias, b.Alias) })
	res.Report = rep
	return res, nil
}

// candidateCPEs collects all valid, deduplicated CPE keys for one living product: its
// winning pair (with the part the winning source gives) plus any curated local cpe_aliases.
func candidateCPEs(p *Product, pp *local.Product, hasPP bool) []ProductCPE {
	byKey := map[cpe.ProductKey]string{}
	add := func(k cpe.ProductKey, src string) {
		if _, ok := byKey[k]; !ok {
			byKey[k] = src
		}
	}
	if p.CPEVendor != "" && p.CPEProduct != "" {
		if k, err := cpe.NewProductKey(cmp.Or(p.CPEPart, "a"), p.CPEVendor, p.CPEProduct); err == nil {
			src := source.Wappalyzer
			for _, fv := range p.Fields {
				if fv.Field == "cpe" && fv.Wins {
					src = fv.Source
					break
				}
			}
			add(k, src)
		}
	}
	if hasPP {
		for _, raw := range pp.CPEAliases {
			if k, err := cpe.ParseProductKey(raw); err == nil {
				add(k, source.Local)
			}
		}
	}
	if len(byKey) == 0 {
		return nil
	}
	out := make([]ProductCPE, 0, len(byKey))
	for k, src := range byKey {
		out = append(out, ProductCPE{Part: k.Part(), Vendor: k.Vendor(), Product: k.Product(), Source: src})
	}
	slices.SortFunc(out, func(a, b ProductCPE) int {
		return cmp.Or(strings.Compare(a.Vendor, b.Vendor), strings.Compare(a.Product, b.Product), strings.Compare(a.Part, b.Part))
	})
	return out
}

// candidateNmapAliases collects deduplicated port-scanner aliases from a local product file.
func candidateNmapAliases(pp *local.Product, hasPP bool) []NmapAlias {
	if !hasPP || len(pp.NmapAliases) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []NmapAlias
	for _, raw := range pp.NmapAliases {
		t := strings.TrimSpace(raw)
		norm := namerules.Normalize(t)
		if t == "" || norm == "" || seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, NmapAlias{Normalized: norm, Alias: t})
	}
	slices.SortFunc(out, func(a, b NmapAlias) int {
		return cmp.Or(strings.Compare(a.Alias, b.Alias), strings.Compare(a.Normalized, b.Normalized))
	})
	return out
}

// suppressDuplicateProductCPEs finds CPE names (by part, vendor and product) claimed by more than one living
// product, reports them in rep.DuplicateProductCPEs, and omits them from every product's
// approved CPEs so contested CPEs never resolve arbitrarily.
func suppressDuplicateProductCPEs(products []Product, rep *Report) {
	type key struct{ part, vendor, product string }
	owners := map[key][]string{}
	for _, p := range products {
		for _, c := range p.CPEs {
			k := key{c.Part, c.Vendor, c.Product}
			owners[k] = append(owners[k], p.Key)
		}
	}
	contested := map[key]bool{}
	for k, prods := range owners {
		if len(prods) > 1 {
			contested[k] = true
			slices.Sort(prods)
			pk, _ := cpe.NewProductKey(k.part, k.vendor, k.product)
			rep.DuplicateProductCPEs = append(rep.DuplicateProductCPEs, CPECollision{
				CPE:      pk.FormattedString(),
				Products: prods,
			})
		}
	}
	if len(contested) == 0 {
		return
	}
	for i := range products {
		if len(products[i].CPEs) == 0 {
			continue
		}
		kept := products[i].CPEs[:0]
		for _, c := range products[i].CPEs {
			if !contested[key{c.Part, c.Vendor, c.Product}] {
				kept = append(kept, c)
			}
		}
		products[i].CPEs = kept
	}
}

// suppressDuplicateNmapAliases finds normalized Nmap aliases claimed by more than one living
// product, reports them in rep.DuplicateNmapAliases, and omits them from every product.
func suppressDuplicateNmapAliases(products []Product, rep *Report) {
	owners := map[string][]string{}
	for _, p := range products {
		for _, a := range p.NmapAliases {
			owners[a.Normalized] = append(owners[a.Normalized], p.Key)
		}
	}
	contested := map[string]bool{}
	for norm, prods := range owners {
		if len(prods) > 1 {
			contested[norm] = true
			slices.Sort(prods)
			rep.DuplicateNmapAliases = append(rep.DuplicateNmapAliases, NmapAliasCollision{
				Alias:    norm,
				Products: prods,
			})
		}
	}
	if len(contested) == 0 {
		return
	}
	for i := range products {
		if len(products[i].NmapAliases) == 0 {
			continue
		}
		kept := products[i].NmapAliases[:0]
		for _, a := range products[i].NmapAliases {
			if !contested[a.Normalized] {
				kept = append(kept, a)
			}
		}
		products[i].NmapAliases = kept
	}
}

// The short fixed reasons of records_not_read: never the record's content.
const (
	reasonNotDecoded    = "the document does not have the shape of its kind"
	reasonKeyNotANumber = "the key is not a number"
)

// parsedTechnology is a Wappalyzer technology record as wappalyzer.Parse gives it.
type parsedTechnology struct {
	tech          wappalyzer.Technology
	notUnderstood []string // the kinds of rules and relations in a shape Parse does not know
}

// decoded holds the readable records of the kinds Merge decodes once, in readable, and
// hands to the steps that need them, by record key: Wappalyzer technologies and registry
// providers (the store keeps one record per source, kind and key).
type decoded struct {
	technologies map[string]parsedTechnology
	providers    map[string]registry.Provider
}

// errNotDecoded is a programming error: a step asked for a record readable did not decode.
var errNotDecoded = errors.New("the record was not decoded by readable")

// technology gives a Wappalyzer technology record parsed.
func (d *decoded) technology(r source.Record) (parsedTechnology, error) {
	t, ok := d.technologies[r.Key]
	if !ok {
		return parsedTechnology{}, errNotDecoded
	}
	return t, nil
}

// provider gives a registry provider record decoded.
func (d *decoded) provider(r source.Record) (registry.Provider, error) {
	p, ok := d.providers[r.Key]
	if !ok {
		return registry.Provider{}, errNotDecoded
	}
	return p, nil
}

// readable returns the records the merge can read and a note for every other one, sorted
// by source, kind and key. It decodes each record of a kind the merge reads exactly as the
// merge's steps do, so a record that passes here never fails them, and keeps the decoded
// Wappalyzer technologies and registry providers.
func readable(records map[string][]source.Record) (map[string][]source.Record, []RecordNote, *decoded) {
	notRead := []RecordNote{}
	out := make(map[string][]source.Record, len(records))
	dec := &decoded{technologies: map[string]parsedTechnology{}, providers: map[string]registry.Provider{}}
	for src, rs := range records {
		for _, r := range rs {
			if reason := unreadable(src, r, dec); reason != "" {
				notRead = append(notRead, RecordNote{Source: src, Kind: r.Kind, Key: r.Key, Reason: reason})
				continue
			}
			out[src] = append(out[src], r)
		}
	}
	slices.SortFunc(notRead, func(a, b RecordNote) int {
		return cmp.Or(strings.Compare(a.Source, b.Source), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Key, b.Key))
	})
	return out, notRead, dec
}

// unreadable gives the reason the merge cannot read a record, or "" when it can (or does
// not read records of its kind). A readable Wappalyzer technology or registry provider is
// kept in dec.
func unreadable(src string, r source.Record, dec *decoded) string {
	numeric := func() bool { _, err := strconv.Atoi(r.Key); return err == nil }
	var err error
	switch src + "/" + r.Kind {
	case source.Wappalyzer + "/" + kindWappalyzerTechnology:
		var t parsedTechnology
		if t.tech, t.notUnderstood, err = wappalyzer.Parse(r.Key, r.Document); err == nil {
			dec.technologies[r.Key] = t
		}
	case source.Wappalyzer + "/" + kindWappalyzerGroup:
		var d struct {
			Name string `json:"name"`
		}
		err = json.Unmarshal(r.Document, &d)
	case source.Wappalyzer + "/" + kindWappalyzerCategory:
		if !numeric() {
			return reasonKeyNotANumber
		}
		var d struct {
			Groups   []int  `json:"groups"`
			Name     string `json:"name"`
			Priority int    `json:"priority"`
		}
		err = json.Unmarshal(r.Document, &d)
	case source.Custom + "/" + custom.KindTechnology:
		_, err = custom.DecodeTechnology(r.Document)
	case source.Custom + "/" + custom.KindDNSSignal:
		_, err = custom.DecodeSignal(r.Document)
	case source.Custom + "/" + custom.KindTechnologyVendor:
		_, err = custom.DecodeTechnologyVendor(r.Document)
	case source.Custom + "/" + custom.KindVendor:
		_, err = custom.DecodeVendor(r.Document)
	case source.Custom + "/" + custom.KindCategory:
		if !numeric() {
			return reasonKeyNotANumber
		}
		_, _, err = custom.DecodeCategory(r.Document)
	case source.Local + "/" + local.KindProduct:
		_, err = local.DecodeProduct(r.Document)
	case source.Local + "/" + local.KindNetworkService:
		var ns local.NetworkService
		if ns, err = local.DecodeNetworkService(r.Document); err == nil {
			err = local.CheckNetworkService(r.Key, ns)
		}
	case source.Local + "/" + local.KindNmapIgnore:
		var items []local.NmapIgnore
		if items, err = local.DecodeNmapIgnores(r.Document); err == nil {
			err = local.CheckNmapIgnores(items)
		}
	case source.Nmap + "/" + nmap.KindCPE:
		_, err = nmap.DecodeCPE(r.Document)
	case source.Nmap + "/" + nmap.KindProductName:
		_, err = nmap.DecodeProductName(r.Document)
	case source.Registry + "/" + kindRegistryProvider:
		var p registry.Provider
		if p, err = registry.Decode(r.Document); err == nil {
			dec.providers[r.Key] = p
		}
	}
	if err != nil {
		return reasonNotDecoded
	}
	return ""
}

func compareNotes(a, b KeyNote) int {
	return cmp.Or(strings.Compare(a.Key, b.Key), strings.Compare(a.Name, b.Name))
}

// readNames applies step 1: it decodes the records that declare a product name or give a
// service, and returns every declaration, every live registry service (one per service
// key, sorted by service key) and the service keys listed more than once.
func readNames(records map[string][]source.Record, dec *decoded) ([]declared, []liveService, []ServiceDuplicate, error) {
	var decls []declared
	declare := func(src string, r source.Record, name string) {
		if name != "" {
			decls = append(decls, declared{name: name, source: src, ref: SourceRef{Source: src, Kind: r.Kind, Key: r.Key}})
		}
	}
	fail := func(src string, r source.Record, err error) error {
		return fmt.Errorf("merge: %s %s %q: %w", src, r.Kind, r.Key, err)
	}

	for _, r := range records[source.Wappalyzer] {
		if r.Kind == kindWappalyzerTechnology {
			if _, err := dec.technology(r); err != nil {
				return nil, nil, nil, fail(source.Wappalyzer, r, err)
			}
			declare(source.Wappalyzer, r, r.Key)
		}
	}

	for _, r := range records[source.Custom] {
		switch r.Kind {
		case custom.KindTechnology:
			if _, err := custom.DecodeTechnology(r.Document); err != nil {
				return nil, nil, nil, fail(source.Custom, r, err)
			}
			declare(source.Custom, r, r.Key)
		case custom.KindDNSSignal:
			s, err := custom.DecodeSignal(r.Document)
			if err != nil {
				return nil, nil, nil, fail(source.Custom, r, err)
			}
			declare(source.Custom, r, s.Technology)
		}
	}

	var services []liveService
	for _, r := range records[source.Local] {
		switch r.Kind {
		case local.KindProduct:
			p, err := local.DecodeProduct(r.Document)
			if err != nil {
				return nil, nil, nil, fail(source.Local, r, err)
			}
			declare(source.Local, r, p.Name)
			for i, s := range p.Services {
				sk := strings.TrimSpace(s.Key)
				if sk == "" {
					continue
				}
				displayName := strings.TrimSpace(s.DisplayName)
				if displayName == "" {
					displayName = p.Name
				}
				services = append(services, liveService{
					technology: p.Name,
					order:      i,
					ref:        SourceRef{Source: source.Local, Kind: r.Kind, Key: r.Key},
					service: Service{
						Key:         sk,
						DisplayName: displayName,
						Types:       slices.Clone(s.Types),
					},
				})
			}
		}
	}

	for _, r := range records[source.Registry] {
		if r.Kind != kindRegistryProvider {
			continue
		}
		p, err := dec.provider(r)
		if err != nil {
			return nil, nil, nil, fail(source.Registry, r, err)
		}
		for i, s := range p.Document.Services {
			if s.RemovedAt != "" {
				continue
			}
			var guidance json.RawMessage
			if s.Guidance != nil {
				if guidance, err = json.Marshal(s.Guidance); err != nil {
					return nil, nil, nil, fail(source.Registry, r, err)
				}
			}
			ranges := p.Ranges[s.Key]
			services = append(services, liveService{
				technology: s.Technology,
				order:      i,
				ref:        SourceRef{Source: source.Registry, Kind: r.Kind, Key: r.Key},
				service: Service{
					Key: s.Key, DisplayName: s.DisplayName, Types: s.ServiceTypes, Traits: s.Traits, LegacyKeys: s.LegacyKeys,
					Guidance: guidance, RangeCount: ranges.Active, RangeFeeds: ranges.Feeds,
				},
			})
		}
	}
	// One service per service key: registry wins over local; within the same source, the
	// record first by key (provider slug or product file key) keeps it, and within one
	// record the first in document order. Every dropped duplicate is reported.
	serviceSourceRank := func(src string) int {
		if src == source.Registry {
			return 0
		}
		return 1
	}
	slices.SortFunc(services, func(a, b liveService) int {
		return cmp.Or(
			strings.Compare(a.service.Key, b.service.Key),
			cmp.Compare(serviceSourceRank(a.ref.Source), serviceSourceRank(b.ref.Source)),
			strings.Compare(a.ref.Key, b.ref.Key),
			cmp.Compare(a.order, b.order),
		)
	})
	dups := []ServiceDuplicate{}
	kept := services[:0]
	for _, s := range services {
		if n := len(kept); n > 0 && kept[n-1].service.Key == s.service.Key {
			if d := len(dups) - 1; d >= 0 && dups[d].ServiceKey == s.service.Key {
				dups[d].Dropped = append(dups[d].Dropped, s.ref.Key) // in slug order already
			} else {
				dups = append(dups, ServiceDuplicate{ServiceKey: s.service.Key, Kept: kept[n-1].ref.Key, Dropped: []string{s.ref.Key}})
			}
			continue
		}
		kept = append(kept, s)
	}
	services = kept
	for _, s := range services {
		if s.ref.Source == source.Registry && s.technology != "" {
			decls = append(decls, declared{name: s.technology, source: source.Registry, ref: s.ref})
		}
	}
	return decls, services, dups, nil
}

// buildNetworkServices decodes the local network_service records (already validated by
// readable), enforces global nmap_names alias uniqueness across all effective definitions,
// warns in rep when a linked product key is missing or retired, and returns the sorted list.
func buildNetworkServices(localRecs []source.Record, livingProduct map[string]bool, rep *Report) ([]NetworkService, error) {
	nsRecs := make([]source.Record, 0, len(localRecs))
	for _, r := range localRecs {
		if r.Kind == local.KindNetworkService {
			nsRecs = append(nsRecs, r)
		}
	}
	slices.SortFunc(nsRecs, func(a, b source.Record) int { return strings.Compare(a.Key, b.Key) })

	aliasOwner := make(map[string]string)
	out := make([]NetworkService, 0, len(nsRecs))
	for _, r := range nsRecs {
		ns, err := local.DecodeNetworkService(r.Document)
		if err != nil {
			continue
		}
		ns = local.NormalizeNetworkService(ns)
		for _, alias := range ns.NmapNames {
			if prev, ok := aliasOwner[alias]; ok {
				return nil, fmt.Errorf("merge: network service %q: nmap_names %q is already claimed by network service %q", r.Key, alias, prev)
			}
			aliasOwner[alias] = r.Key
		}
		for _, pk := range ns.Products {
			if !livingProduct[pk] {
				rep.NetworkServiceUnknownProducts = append(rep.NetworkServiceUnknownProducts, KeyNote{Key: r.Key, Name: pk})
			}
		}
		out = append(out, NetworkService{
			Key:              r.Key,
			Name:             ns.Name,
			Category:         ns.Category,
			Exposure:         ns.Exposure,
			Summary:          ns.Summary,
			NmapNames:        ns.NmapNames,
			ImplicitTLSNames: ns.ImplicitTLSNames,
			DefaultPorts:     ns.DefaultPorts,
			Products:         ns.Products,
			SecurityNotes:    ns.SecurityNotes,
			Notices:          ns.Notices,
		})
	}
	return out, nil
}
