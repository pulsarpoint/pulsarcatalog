package merge

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/companycollect"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/pulsarprotect"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
)

// The record kinds the merge reads whose kind names no constant in their source package.
const (
	kindWappalyzerTechnology = "technology"
	kindRegistryProvider     = "provider"
)

// Merge decides from the raw records (by source) and the rows of earlier merges which
// records are one product, and gives every product its key. The same input, in any order,
// gives the same result. It fails only for a record it cannot decode.
func Merge(records map[string][]source.Record, known Known) (Result, error) {
	decls, services, dups, err := readNames(records)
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
	}
	cands := buildCandidates(decls, services, &rep)
	keys := assignKeys(cands, known.Products, &rep)

	keyOfName := map[string]string{} // an exact declared name → the key of its product
	for ci, c := range cands {
		for _, n := range c.spellings {
			keyOfName[n] = keys[ci]
		}
	}
	var res Result
	for ci, c := range cands {
		p := Product{
			Key: keys[ci], IdentityKey: c.identity, Name: c.name, NameFrom: "product",
			Names: c.declared, Services: c.services, Sources: c.sources, Records: c.refs,
		}
		if c.namedByService() {
			p.NameFrom = "service"
			rep.ServiceNamed = append(rep.ServiceNamed, ServiceNote{ServiceKey: c.serviceKey, Name: c.name, SameNameAs: keyOfName[c.name]})
		}
		rep.Counts["services"] += len(c.services)
		res.Products = append(res.Products, p)
	}
	slices.SortFunc(res.Products, func(a, b Product) int { return strings.Compare(a.Key, b.Key) })
	rep.Counts["products"] = len(res.Products)

	slices.SortFunc(rep.JoinedByNormalisedName, func(a, b Join) int { return strings.Compare(a.Name, b.Name) })
	slices.SortFunc(rep.CollisionNames, slices.Compare[[]string])
	slices.SortFunc(rep.ServiceNamed, func(a, b ServiceNote) int {
		return cmp.Or(strings.Compare(a.ServiceKey, b.ServiceKey), strings.Compare(a.Name, b.Name))
	})
	for _, l := range [][]KeyNote{rep.NumberedKeys, rep.IdentityChanged, rep.Retired, rep.New, rep.Returned} {
		slices.SortFunc(l, compareNotes)
	}
	res.Report = rep
	return res, nil
}

func compareNotes(a, b KeyNote) int {
	return cmp.Or(strings.Compare(a.Key, b.Key), strings.Compare(a.Name, b.Name))
}

// readNames applies step 1: it decodes the records that declare a product name or give a
// service, and returns every declaration, every live registry service (one per service
// key, sorted by service key) and the service keys listed more than once.
func readNames(records map[string][]source.Record) ([]declared, []liveService, []ServiceDuplicate, error) {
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
			if _, _, err := wappalyzer.Parse(r.Key, r.Document); err != nil {
				return nil, nil, nil, fail(source.Wappalyzer, r, err)
			}
			declare(source.Wappalyzer, r, r.Key)
		}
	}

	for _, r := range records[source.CompanyCollect] {
		switch r.Kind {
		case companycollect.KindTechnology:
			if _, err := companycollect.DecodeTechnology(r.Document); err != nil {
				return nil, nil, nil, fail(source.CompanyCollect, r, err)
			}
			declare(source.CompanyCollect, r, r.Key)
		case companycollect.KindDNSSignal:
			s, err := companycollect.DecodeSignal(r.Document)
			if err != nil {
				return nil, nil, nil, fail(source.CompanyCollect, r, err)
			}
			declare(source.CompanyCollect, r, s.Technology)
		}
	}

	for _, r := range records[source.PulsarProtect] {
		switch r.Kind {
		case pulsarprotect.KindProduct:
			p, err := pulsarprotect.DecodeProduct(r.Document)
			if err != nil {
				return nil, nil, nil, fail(source.PulsarProtect, r, err)
			}
			declare(source.PulsarProtect, r, p.Name)
		case pulsarprotect.KindHTMLPattern:
			if _, err := pulsarprotect.DecodePatterns(r.Document); err != nil {
				return nil, nil, nil, fail(source.PulsarProtect, r, err)
			}
			declare(source.PulsarProtect, r, r.Key)
		}
	}

	var services []liveService
	for _, r := range records[source.Registry] {
		if r.Kind != kindRegistryProvider {
			continue
		}
		p, err := registry.Decode(r.Document)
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
	// One service per service key: when two providers list a key, the provider first by slug
	// keeps it; when one provider lists it twice, the first in its document. Both are reported.
	slices.SortFunc(services, func(a, b liveService) int {
		return cmp.Or(strings.Compare(a.service.Key, b.service.Key), strings.Compare(a.ref.Key, b.ref.Key), cmp.Compare(a.order, b.order))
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
		if s.technology != "" {
			decls = append(decls, declared{name: s.technology, source: source.Registry, ref: s.ref})
		}
	}
	return decls, services, dups, nil
}
