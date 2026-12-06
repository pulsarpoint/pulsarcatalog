package merge_test

import (
	"encoding/json"
	"slices"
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
	return r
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
