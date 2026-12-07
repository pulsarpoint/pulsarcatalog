package publish

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
)

// namedMethods are the page methods whose rules are a map of a name (the rule's subject)
// to patterns in the fork's format.
var namedMethods = map[string]bool{"cookies": true, "headers": true, "js": true, "meta": true}

// productRelations are the relation kinds whose target is a product.
var productRelations = map[string]bool{"implies": true, "requires": true, "excludes": true}

// pageRules writes the page methods' rules back in the fork's format, the inverse of the
// stage 1 reader (internal/sources/wappalyzer/parse.go). Its technologies are every living
// product with page rules, and every living product reached from those through implies,
// requires or excludes, transitively: the engine drops a relation whose target it does
// not have. The int is the number of relations left out, those whose target is no living
// product (the engine would drop them too).
func pageRules(ctx context.Context, q *dbq.Queries, products []Product, cats []Category) (PageRules, int, error) {
	pr := PageRules{Technologies: map[string]Technology{}, Categories: map[string]PageCategory{}}
	for _, c := range cats {
		pr.Categories[strconv.Itoa(c.ID)] = PageCategory{Groups: c.Groups, Name: c.Name, Priority: c.Priority}
	}
	living := map[string]Product{}
	for _, p := range products {
		if !p.Retired {
			living[p.Key] = p
		}
	}
	rows, err := q.PublishPageRules(ctx, methodList(PageMethods))
	if err != nil {
		return PageRules{}, 0, err
	}
	rels, err := q.PublishRelations(ctx)
	if err != nil {
		return PageRules{}, 0, err
	}
	rowsOf := map[string][]dbq.PublishPageRulesRow{}
	for _, r := range rows {
		rowsOf[r.ProductKey] = append(rowsOf[r.ProductKey], r)
	}
	relsOf := map[string][]dbq.PublishRelationsRow{}
	for _, r := range rels {
		relsOf[r.ProductKey] = append(relsOf[r.ProductKey], r)
	}

	// the products with page rules, then what they reach
	in := map[string]bool{}
	var queue []string
	for key := range rowsOf {
		if _, ok := living[key]; ok {
			in[key] = true
			queue = append(queue, key)
		}
	}
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		for _, r := range relsOf[key] {
			if _, ok := living[r.TargetKey]; ok && productRelations[r.Kind] && !in[r.TargetKey] {
				in[r.TargetKey] = true
				queue = append(queue, r.TargetKey)
			}
		}
	}

	// Two living products may share a name (a product and a registry service named like it).
	// The engine looks a technology up by name, so one entry per name: the product with page
	// rules of its own, then the smaller key.
	keys := slices.SortedFunc(maps.Keys(in), func(a, b string) int {
		_, ra := rowsOf[a]
		_, rb := rowsOf[b]
		if ra != rb {
			if ra {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	leftOut := 0
	for _, key := range keys {
		p := living[key]
		if _, taken := pr.Technologies[p.Name]; taken {
			continue
		}
		t := Technology{"cats": p.Categories}
		if p.Website != "" {
			t["website"] = p.Website
		}
		if p.Icon != "" {
			t["icon"] = p.Icon
		}
		methods(t, rowsOf[key])
		relations := map[string][]any{}
		for _, r := range relsOf[key] {
			if !productRelations[r.Kind] {
				relations[r.Kind] = append(relations[r.Kind], categoryTarget(r))
				continue
			}
			if _, ok := living[r.TargetKey]; !ok {
				leftOut++
				continue
			}
			relations[r.Kind] = append(relations[r.Kind], r.TargetName+tags(r))
		}
		for kind, targets := range relations {
			t[kind] = one(targets)
		}
		pr.Technologies[p.Name] = t
	}
	return pr, leftOut, nil
}

// methods adds a product's page rules to its technology, one key per method, each pattern
// as the source wrote it (raw, tags included).
func methods(t Technology, rows []dbq.PublishPageRulesRow) {
	byMethod := map[string][]dbq.PublishPageRulesRow{}
	for _, r := range rows {
		byMethod[r.Method] = append(byMethod[r.Method], r)
	}
	for method, rs := range byMethod {
		switch {
		case method == "dom":
			t[method] = dom(rs)
		case namedMethods[method] && slices.ContainsFunc(rs, func(r dbq.PublishPageRulesRow) bool { return r.Subject != "" }):
			named := map[string][]any{}
			for _, r := range rs {
				named[r.Subject] = append(named[r.Subject], r.Raw)
			}
			t[method] = ones(named)
		default: // a list of patterns (a named method written as a bare pattern has subject "")
			var raws []any
			for _, r := range rs {
				raws = append(raws, r.Raw)
			}
			t[method] = one(raws)
		}
	}
}

// dom rebuilds the fork's "dom" from its rows, whose subject carries the check: "sel"
// (the element exists), "sel | text", "sel | prop:X" or "sel | attr:Y". When every row is
// a selector of the fork's list form (its raw is the selector, tags included) the list
// comes back; otherwise the object selector → {exists, text, properties, attributes}.
// An exists check comes back as {"exists": raw}, but for the raw wappalyzer.BareDOM: the
// fork's bare {}, which comes back as {} (the engine detects nothing with it).
func dom(rows []dbq.PublishPageRulesRow) any {
	type check struct{ sel, kind, name string }
	parse := func(subject string) check {
		if i := strings.LastIndex(subject, " | "); i >= 0 {
			sel, c := subject[:i], subject[i+3:]
			switch {
			case c == "text":
				return check{sel, "text", ""}
			case strings.HasPrefix(c, "prop:"):
				return check{sel, "properties", strings.TrimPrefix(c, "prop:")}
			case strings.HasPrefix(c, "attr:"):
				return check{sel, "attributes", strings.TrimPrefix(c, "attr:")}
			}
		}
		return check{subject, "exists", ""}
	}
	listed := func(c check, raw string) bool {
		text, _, _ := wappalyzer.SplitTags(raw)
		return c.kind == "exists" && raw != "" && text == c.sel
	}
	all := true
	var raws []any
	for _, r := range rows {
		if !listed(parse(r.Subject), r.Raw) {
			all = false
			break
		}
		raws = append(raws, r.Raw)
	}
	if all {
		return one(raws)
	}

	type spec struct {
		exists, text []any
		named        map[string]map[string][]any // properties, attributes → name → patterns
	}
	specs := map[string]*spec{}
	for _, r := range rows {
		c := parse(r.Subject)
		s := specs[c.sel]
		if s == nil {
			s = &spec{named: map[string]map[string][]any{}}
			specs[c.sel] = s
		}
		switch c.kind {
		case "exists":
			if r.Raw == wappalyzer.BareDOM { // the selector's spec stays {} unless other rows fill it
				continue
			}
			v := r.Raw
			if listed(c, r.Raw) { // a list form selector among object ones: its tags are the exists value
				v = strings.TrimPrefix(r.Raw, c.sel)
			}
			s.exists = append(s.exists, v)
		case "text":
			s.text = append(s.text, r.Raw)
		default:
			if s.named[c.kind] == nil {
				s.named[c.kind] = map[string][]any{}
			}
			s.named[c.kind][c.name] = append(s.named[c.kind][c.name], r.Raw)
		}
	}
	out := map[string]any{}
	for sel, s := range specs {
		o := map[string]any{}
		if s.exists != nil {
			o["exists"] = one(s.exists)
		}
		if s.text != nil {
			o["text"] = one(s.text)
		}
		for kind, named := range s.named {
			o[kind] = ones(named)
		}
		out[sel] = o
	}
	return out
}

// categoryTarget is a requiresCategory target as the fork writes it: the id as a number,
// or as text when it carries tags (or is not a number).
func categoryTarget(r dbq.PublishRelationsRow) any {
	if tg := tags(r); tg != "" {
		return r.Target + tg
	}
	if n, err := strconv.Atoi(r.Target); err == nil {
		return n
	}
	return r.Target
}

// tags writes a relation's confidence and version tags back.
func tags(r dbq.PublishRelationsRow) string {
	var b strings.Builder
	if r.Confidence.Valid {
		fmt.Fprintf(&b, `\;confidence:%d`, r.Confidence.Int32)
	}
	if r.Version != "" {
		b.WriteString(`\;version:` + r.Version)
	}
	return b.String()
}

// one gives a single value as itself and several as a list, sorted without repeats, as the
// fork writes them (the engine reads both).
func one(values []any) any {
	slices.SortFunc(values, func(a, b any) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
	values = slices.CompactFunc(values, func(a, b any) bool { return a == b })
	if len(values) == 1 {
		return values[0]
	}
	return values
}

// ones applies one to every value of a map.
func ones(m map[string][]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = one(v)
	}
	return out
}
