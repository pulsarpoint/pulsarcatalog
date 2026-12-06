package merge

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/names"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// The kinds of identity key: a product's normalised name, an exact name inside a
// collision of one source, a registry service that names no product.
const (
	identityNorm    = "norm:"
	identityExact   = "exact:"
	identityService = "service:"
)

// declared is one source's declaration of a product name and the record that makes it.
type declared struct {
	name, source string
	ref          SourceRef
}

// liveService is a registry service that is not removed, with the technology it names
// ("" = none) and the provider record it comes from.
type liveService struct {
	technology string
	order      int // the service's place in its provider's document
	service    Service
	ref        SourceRef
}

// candidate is one product of this merge before it has a row and a key.
type candidate struct {
	identity, name string
	serviceKey     string         // set for a candidate named by its service
	spellings      []string       // its distinct declared names, sorted
	declared       []DeclaredName // its declared names with their sources, sorted
	services       []Service
	refs           []SourceRef
	sources        []string
}

func (c *candidate) namedByService() bool { return c.serviceKey != "" }

// nameOrder sorts candidates by name (byte order), then by identity key.
func nameOrder(a, b *candidate) int {
	return cmp.Or(strings.Compare(a.name, b.name), strings.Compare(a.identity, b.identity))
}

// buildCandidates applies steps 1 to 4: it groups the declared names into candidates,
// adds a candidate for every service that names no product and puts every other service
// under the candidate of the name it names. The candidates come in name order.
func buildCandidates(decls []declared, services []liveService, rep *Report) []*candidate {
	groups := map[string][]declared{}
	for _, d := range decls {
		n := names.Normalize(d.name)
		groups[n] = append(groups[n], d)
	}
	var cands []*candidate
	byName := map[string]*candidate{} // an exact declared name → its candidate
	for _, norm := range sortedKeys(groups) {
		group := groups[norm]
		perSource := map[string][]string{} // source → its distinct spellings in the group
		var spellings []string
		for _, d := range group {
			if !slices.Contains(perSource[d.source], d.name) {
				perSource[d.source] = append(perSource[d.source], d.name)
			}
			if !slices.Contains(spellings, d.name) {
				spellings = append(spellings, d.name)
			}
		}
		slices.Sort(spellings)
		collision := false
		for _, src := range sortedKeys(perSource) {
			if ns := perSource[src]; len(ns) > 1 {
				collision = true
				ns = slices.Sorted(slices.Values(ns))
				if !slices.ContainsFunc(rep.CollisionNames, func(e []string) bool { return slices.Equal(e, ns) }) {
					rep.CollisionNames = append(rep.CollisionNames, ns)
				}
			}
		}
		if collision {
			for _, name := range spellings {
				c := &candidate{identity: identityExact + name, name: name}
				for _, d := range group {
					if d.name == name {
						c.add(d)
					}
				}
				cands = append(cands, c)
				byName[name] = c
			}
			continue
		}
		c := &candidate{identity: identityNorm + norm}
		for _, src := range source.NameOrder {
			if ns := perSource[src]; len(ns) > 0 {
				c.name = ns[0]
				break
			}
		}
		for _, d := range group {
			c.add(d)
			byName[d.name] = c
		}
		if len(spellings) > 1 {
			rep.JoinedByNormalisedName = append(rep.JoinedByNormalisedName, Join{Name: c.name, Names: slices.Clone(c.declared)})
		}
		cands = append(cands, c)
	}
	for _, s := range services {
		if s.technology == "" {
			c := &candidate{identity: identityService + s.service.Key, name: s.service.DisplayName, serviceKey: s.service.Key}
			c.services = []Service{s.service}
			c.refs = []SourceRef{s.ref}
			c.sources = []string{source.Registry}
			cands = append(cands, c)
			continue
		}
		c := byName[s.technology] // every technology of a service was declared as a name
		c.services = append(c.services, s.service)
		c.refs = addSorted(c.refs, s.ref, compareRefs)
		c.sources = addSorted(c.sources, source.Registry, strings.Compare)
	}
	for _, c := range cands {
		slices.SortFunc(c.services, func(a, b Service) int { return strings.Compare(a.Key, b.Key) })
	}
	slices.SortFunc(cands, nameOrder)
	return cands
}

// add records one declaration of the candidate's name.
func (c *candidate) add(d declared) {
	c.spellings = addSorted(c.spellings, d.name, strings.Compare)
	c.declared = addSorted(c.declared, DeclaredName{Name: d.name, Source: d.source}, func(a, b DeclaredName) int {
		return cmp.Or(strings.Compare(a.Name, b.Name), strings.Compare(a.Source, b.Source))
	})
	c.refs = addSorted(c.refs, d.ref, compareRefs)
	c.sources = addSorted(c.sources, d.source, strings.Compare)
}

func compareRefs(a, b SourceRef) int {
	return cmp.Or(strings.Compare(a.Source, b.Source), strings.Compare(a.Kind, b.Kind), strings.Compare(a.Key, b.Key))
}

// addSorted inserts v into the sorted set s unless it is there.
func addSorted[T any](s []T, v T, compare func(a, b T) int) []T {
	i, found := slices.BinarySearchFunc(s, v, compare)
	if found {
		return s
	}
	return slices.Insert(s, i, v)
}

// assignKeys applies steps 5 to 7: every candidate gets a known row or a new key. It
// returns the key of every candidate, in the candidates' order.
func assignKeys(cands []*candidate, known []KnownProduct, rep *Report) []string {
	rows := slices.Clone(known)
	slices.SortFunc(rows, func(a, b KnownProduct) int {
		return cmp.Or(strings.Compare(a.Key, b.Key), strings.Compare(a.IdentityKey, b.IdentityKey), strings.Compare(a.Name, b.Name))
	})
	carried := map[string][]int{}    // declared name → rows of kind norm: or exact: that carried it, in key order
	byIdentity := map[string][]int{} // identity key → rows, in key order
	for i, r := range rows {
		byIdentity[r.IdentityKey] = append(byIdentity[r.IdentityKey], i)
		if strings.HasPrefix(r.IdentityKey, identityNorm) || strings.HasPrefix(r.IdentityKey, identityExact) {
			for _, n := range r.Names {
				if !slices.Contains(carried[n], i) {
					carried[n] = append(carried[n], i)
				}
			}
		}
	}
	taken := make([]bool, len(rows))
	rowOf := make([]int, len(cands))
	for i := range rowOf {
		rowOf[i] = -1
	}

	// (a) the row that carried one of the candidate's names
	claims := map[int][]int{} // row → the candidates that claim it, in name order
	for ci, c := range cands {
		if c.namedByService() {
			continue
		}
		best := -1
		for _, n := range c.spellings {
			for _, ri := range carried[n] {
				if best < 0 || preferRow(rows[ri], rows[best], c.name) {
					best = ri
				}
			}
		}
		if best >= 0 {
			claims[best] = append(claims[best], ci)
		}
	}
	for ri := range rows {
		cl := claims[ri]
		if len(cl) == 0 {
			continue
		}
		winner := cl[0]
		for _, ci := range cl {
			if cands[ci].name == rows[ri].Name {
				winner = ci
				break
			}
		}
		rowOf[winner], taken[ri] = ri, true
	}

	// (b) the row with the candidate's identity key; a service-named candidate has only this
	for ci, c := range cands {
		if rowOf[ci] >= 0 {
			continue
		}
		best := -1
		for _, ri := range byIdentity[c.identity] {
			if taken[ri] {
				continue
			}
			if best < 0 || preferByIdentity(rows[ri], rows[best], c.name) {
				best = ri
			}
		}
		if best >= 0 {
			rowOf[ci], taken[best] = best, true
		}
	}

	// (c) a new row, keys given in name order
	used := map[string]bool{}
	for _, r := range rows {
		used[r.Key] = true
	}
	out := make([]string, len(cands))
	for ci, c := range cands {
		if ri := rowOf[ci]; ri >= 0 {
			out[ci] = rows[ri].Key
			if rows[ri].IdentityKey != c.identity {
				rep.IdentityChanged = append(rep.IdentityChanged, KeyNote{Key: rows[ri].Key, Name: c.name})
			}
			if rows[ri].Retired {
				rep.Returned = append(rep.Returned, KeyNote{Key: rows[ri].Key, Name: c.name})
			}
			continue
		}
		base := names.Slug(c.name)
		if c.namedByService() {
			base = names.Slug(c.serviceKey)
		}
		key := base
		for n := 2; used[key]; n++ {
			key = fmt.Sprintf("%s-%d", base, n)
		}
		used[key] = true
		out[ci] = key
		rep.New = append(rep.New, KeyNote{Key: key, Name: c.name})
		if key != base {
			rep.NumberedKeys = append(rep.NumberedKeys, KeyNote{Key: key, Name: c.name})
		}
	}
	for ri, r := range rows {
		if !taken[ri] && !r.Retired {
			rep.Retired = append(rep.Retired, KeyNote{Key: r.Key, Name: r.Name})
		}
	}
	return out
}

// preferRow reports whether, of two rows that carried one of a candidate's names, a is
// preferred to b: a living row before a retired one (a product in the list never moves to
// an old key), then the one named as the candidate, else the lower key.
func preferRow(a, b KnownProduct, name string) bool {
	if a.Retired != b.Retired {
		return !a.Retired
	}
	if (a.Name == name) != (b.Name == name) {
		return a.Name == name
	}
	return a.Key < b.Key
}

// preferByIdentity reports whether, of two rows with a candidate's identity key, a is
// preferred to b: the living one, else the one that carried the candidate's name, else
// the lower key.
func preferByIdentity(a, b KnownProduct, name string) bool {
	if a.Retired != b.Retired {
		return !a.Retired
	}
	if ca, cb := slices.Contains(a.Names, name), slices.Contains(b.Names, name); ca != cb {
		return ca
	}
	return a.Key < b.Key
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
