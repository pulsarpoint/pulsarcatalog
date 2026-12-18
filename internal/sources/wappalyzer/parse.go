package wappalyzer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
)

type Technology struct {
	Name, Description, Website, Icon, CPEVendor, CPEProduct string
	CPEPart                                                 string // "" without a usable CPE, else a, o or h
	Cats                                                    []int
	Pricing                                                 []string
	SaaS, OSS                                               *bool
	Rules                                                   []Rule
	Relations                                               []Relation
}

type Rule struct {
	Method, Subject, Pattern, VersionCapture, Raw string
	Confidence                                    *int
}

type Relation struct {
	Kind, Target, Version string
	Confidence            *int
}

// Evaluated lists the rule kinds the fork has and whether PulsarProtect evaluates them.
// Its keys are the only keys of a technology that are rules.
var Evaluated = map[string]bool{"cookies": true, "dom": true, "js": true, "headers": true, "html": true, "text": true, "css": true,
	"url": true, "xhr": true, "meta": true, "scriptSrc": true, "scripts": true,
	"dns": false, "robots": false, "certIssuer": false, "probe": false}

// namedMaps are the rule kinds whose value may be a map of a name to a pattern (or a list
// of patterns); the name becomes the rule's subject.
var namedMaps = map[string]bool{"headers": true, "cookies": true, "meta": true, "js": true, "dns": true, "probe": true}

// relationKinds in the order their relations come out.
var relationKinds = []string{"implies", "requires", "requiresCategory", "excludes"}

// Parse reads one technology's document into typed rules and relations. The second result
// names the kinds of rules whose value was in a shape Parse does not know (a number, a
// boolean, a nested list); those values are skipped and the rest of the technology is
// still parsed. An error is for a document that is not an object or has a field of the
// wrong type.
//
// Rules come out sorted by method, subject, pattern. An exact repeat of a rule inside
// one technology stays as two entries here; the merge of a later task collapses them.
func Parse(name string, doc json.RawMessage) (Technology, []string, error) {
	if firstByte(doc) != '{' {
		return Technology{}, nil, fmt.Errorf("wappalyzer: technology %q is not a JSON object", name)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(doc, &fields); err != nil {
		return Technology{}, nil, fmt.Errorf("wappalyzer: technology %q: %w", name, err)
	}
	var plain struct {
		Cats        []int    `json:"cats"`
		Pricing     []string `json:"pricing"`
		SaaS        *bool    `json:"saas"`
		OSS         *bool    `json:"oss"`
		Icon        string   `json:"icon"`
		Description string   `json:"description"`
		Website     string   `json:"website"`
		CPE         string   `json:"cpe"`
	}
	if err := json.Unmarshal(doc, &plain); err != nil {
		return Technology{}, nil, fmt.Errorf("wappalyzer: technology %q: %w", name, err)
	}
	t := Technology{
		Name: name, Description: plain.Description, Website: plain.Website, Icon: plain.Icon,
		Cats: plain.Cats, Pricing: plain.Pricing, SaaS: plain.SaaS, OSS: plain.OSS,
	}
	if part, v, p, ok := parseCPE(plain.CPE); ok {
		t.CPEPart, t.CPEVendor, t.CPEProduct = part, v, p
	}

	var odd []string
	for method := range Evaluated {
		raw, ok := fields[method]
		if !ok {
			continue
		}
		var rules []Rule
		var good bool
		if method == "dom" {
			rules, good = domRules(raw)
		} else {
			rules, good = walk(method, "", raw, namedMaps[method])
		}
		t.Rules = append(t.Rules, rules...)
		if !good {
			odd = append(odd, method)
		}
	}
	sort.SliceStable(t.Rules, func(i, j int) bool {
		a, b := t.Rules[i], t.Rules[j]
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		if a.Subject != b.Subject {
			return a.Subject < b.Subject
		}
		return a.Pattern < b.Pattern
	})

	for _, kind := range relationKinds {
		raw, ok := fields[kind]
		if !ok {
			continue
		}
		rels, good := relations(kind, raw)
		t.Relations = append(t.Relations, rels...)
		if !good {
			odd = append(odd, kind)
		}
	}
	sort.Strings(odd)
	return t, odd, nil
}

// walk reads a value that is a string (one rule), a list of strings (one rule each) or,
// when named is set, a map of a name to either. good is false when any part was in
// another shape; the parts that were not are skipped.
func walk(method, subject string, raw json.RawMessage, named bool) (rules []Rule, good bool) {
	switch firstByte(raw) {
	case '"':
		var s string
		_ = json.Unmarshal(raw, &s)
		return []Rule{newRule(method, subject, s)}, true
	case '[':
		var items []json.RawMessage
		_ = json.Unmarshal(raw, &items)
		good = true
		for _, it := range items {
			if firstByte(it) != '"' {
				good = false
				continue
			}
			var s string
			_ = json.Unmarshal(it, &s)
			rules = append(rules, newRule(method, subject, s))
		}
		return rules, good
	case '{':
		if !named {
			return nil, false
		}
		var m map[string]json.RawMessage
		_ = json.Unmarshal(raw, &m)
		good = true
		for _, k := range sortedKeys(m) {
			r, ok := walk(method, k, m[k], false)
			rules = append(rules, r...)
			good = good && ok
		}
		return rules, good
	}
	return nil, false
}

// BareDOM is the raw of a dom selector written as an empty object ({"sel": {}}). The
// engine detects nothing with it, unlike {"sel": {"exists": ""}}, whose raw is empty; both
// have the subject "sel" and an empty pattern, so the raw is what tells them apart.
const BareDOM = "{}"

// domRules reads "dom": a selector, a list of selectors (an empty pattern means the
// element exists) or an object selector -> {exists, text, properties, attributes}.
func domRules(raw json.RawMessage) ([]Rule, bool) {
	if firstByte(raw) != '{' {
		var sels []Rule
		r, good := walk("dom", "", raw, false)
		for _, x := range r { // the selector (tags split off) is the subject, the pattern is empty
			sels = append(sels, Rule{Method: "dom", Subject: x.Pattern, VersionCapture: x.VersionCapture, Confidence: x.Confidence, Raw: x.Raw})
		}
		return sels, good
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(raw, &m)
	var rules []Rule
	good := true
	add := func(subject string, v json.RawMessage) {
		r, ok := walk("dom", subject, v, false)
		rules = append(rules, r...)
		good = good && ok
	}
	for _, sel := range sortedKeys(m) {
		if firstByte(m[sel]) != '{' {
			good = false
			continue
		}
		var spec map[string]json.RawMessage
		_ = json.Unmarshal(m[sel], &spec)
		if len(spec) == 0 { // an empty object, kept as written: its raw "{}" tells it from {"exists": ""}
			rules = append(rules, Rule{Method: "dom", Subject: sel, Raw: BareDOM})
			continue
		}
		if v, ok := spec["exists"]; ok {
			add(sel, v)
		}
		if v, ok := spec["text"]; ok {
			add(sel+" | text", v)
		}
		for _, f := range []struct{ key, label string }{{"properties", "prop"}, {"attributes", "attr"}} {
			v, ok := spec[f.key]
			if !ok {
				continue
			}
			if firstByte(v) != '{' {
				good = false
				continue
			}
			var named map[string]json.RawMessage
			_ = json.Unmarshal(v, &named)
			for _, n := range sortedKeys(named) {
				add(sel+" | "+f.label+":"+n, named[n])
			}
		}
	}
	return rules, good
}

// relations reads a string or a list of targets, each with optional tags. Targets of
// requiresCategory are category ids, kept as their decimal text.
func relations(kind string, raw json.RawMessage) ([]Relation, bool) {
	var items []json.RawMessage
	switch firstByte(raw) {
	case '[':
		_ = json.Unmarshal(raw, &items)
	case '"', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		items = []json.RawMessage{raw}
	default:
		return nil, false
	}
	good := true
	var out []Relation
	for _, it := range items {
		var target string
		switch firstByte(it) {
		case '"':
			_ = json.Unmarshal(it, &target)
		case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
			if kind != "requiresCategory" {
				good = false
				continue
			}
			target = string(bytes.TrimSpace(it))
		default:
			good = false
			continue
		}
		text, conf, version := splitTags(target)
		out = append(out, Relation{Kind: kind, Target: text, Version: version, Confidence: conf})
	}
	return out, good
}

func newRule(method, subject, raw string) Rule {
	text, conf, version := splitTags(raw)
	return Rule{Method: method, Subject: subject, Pattern: text, VersionCapture: version, Confidence: conf, Raw: raw}
}

// splitTags cuts a pattern at the first `\;`; what follows is a list of tags separated by
// `\;`. confidence:N and version:X are read; an unknown tag is ignored (the caller keeps
// the whole string as Raw).
func splitTags(s string) (text string, confidence *int, version string) {
	text, rest, found := strings.Cut(s, `\;`)
	if !found {
		return s, nil, ""
	}
	for _, tag := range strings.Split(rest, `\;`) {
		k, v, _ := strings.Cut(tag, ":")
		switch k {
		case "confidence":
			if n, err := strconv.Atoi(v); err == nil {
				confidence = &n
			}
		case "version":
			version = v
		}
	}
	return text, confidence, version
}

func firstByte(raw json.RawMessage) byte {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return 0
	}
	return raw[0]
}

// parseCPE parses a Wappalyzer CPE string via the shared NISTIR 7695 parser and returns
// its part (a, o or h) and canonical lowercase vendor and product when both are literals.
func parseCPE(s string) (part, vendor, product string, ok bool) {
	n, err := cpe.Parse(strings.TrimSpace(s))
	if err != nil {
		return "", "", "", false
	}
	k, ok := n.ProductKey()
	if !ok {
		return "", "", "", false
	}
	return k.Part(), k.Vendor(), k.Product(), true
}

// SplitTags cuts a pattern written with tags (`text\;version:\1\;confidence:50`) into the
// pattern, its confidence tag as the number written (nil when there is none) and its
// version capture. Other sources that write patterns the same way use it.
func SplitTags(s string) (pattern string, confidence *int, version string) {
	return splitTags(s)
}
