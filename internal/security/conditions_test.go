package security

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func vm(criteria string) RawMatch { return RawMatch{Vulnerable: true, Criteria: criteria} }
func nm(criteria string) RawMatch { return RawMatch{Criteria: criteria} }

func runningOn() RawConfig {
	apache := vm("cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*")
	apache.EndExcluding = "2.4.60"
	return RawConfig{Operator: "AND", Nodes: []RawNode{
		{Operator: "OR", Matches: []RawMatch{apache}},
		{Operator: "OR", Matches: []RawMatch{
			nm("cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*"),
			nm("cpe:2.3:o:microsoft:windows_11:*:*:*:*:*:*:*:*"),
		}},
	}}
}

func TestAPlainListIsNotKept(t *testing.T) {
	raw := RawConfig{Nodes: []RawNode{{Operator: "OR", Matches: []RawMatch{
		vm("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"),
		vm("cpe:2.3:a:nginx:nginx:1.19.0:*:*:*:*:*:*:*"),
	}}}}
	ms, expr, keep, refused := ReadConfiguration("nvd", raw)
	if len(ms) != 2 || keep || refused != 0 || !reflect.DeepEqual(expr, ConfigExpr{}) {
		t.Fatalf("got %d matches keep=%v refused=%d expr=%+v", len(ms), keep, refused, expr)
	}
	if ms[0].Source != "nvd" {
		t.Errorf("source = %q", ms[0].Source)
	}
}

func TestRunningOnIsKept(t *testing.T) {
	ms, expr, keep, refused := ReadConfiguration("nvd", runningOn())
	if len(ms) != 1 || ms[0].Vendor != "apache" || !keep || refused != 0 {
		t.Fatalf("got %+v keep=%v refused=%d", ms, keep, refused)
	}
	b, err := json.Marshal(expr)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"operator":"AND","negate":false,"nodes":[{"operator":"OR","negate":false,"matches":[{"vulnerable":true,"part":"a","vendor":"apache","product":"http_server","end_excluding":"2.4.60"}]},{"operator":"OR","negate":false,"matches":[{"vulnerable":false,"part":"o","vendor":"microsoft","product":"windows_10"},{"vulnerable":false,"part":"o","vendor":"microsoft","product":"windows_11"}]}]}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
}

func TestAnAndOverOneOperandIsAPlainList(t *testing.T) {
	raw := RawConfig{Operator: "AND", Nodes: []RawNode{{Matches: []RawMatch{vm("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*")}}}}
	ms, _, keep, _ := ReadConfiguration("nvd", raw)
	if keep || len(ms) != 1 {
		t.Fatalf("keep=%v matches=%d", keep, len(ms))
	}
	raw = RawConfig{Nodes: []RawNode{{Operator: "AND", Matches: []RawMatch{vm("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*")}}}}
	if _, _, keep, _ = ReadConfiguration("nvd", raw); keep {
		t.Error("a node's AND over one match was kept")
	}
}

func TestAnAndInsideANodeIsKept(t *testing.T) {
	raw := RawConfig{Nodes: []RawNode{{Operator: "and", Matches: []RawMatch{
		vm("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"),
		vm("cpe:2.3:a:nginx:nginx:1.19.0:*:*:*:*:*:*:*"),
	}}}}
	ms, expr, keep, _ := ReadConfiguration("nvd", raw)
	if !keep || len(ms) != 2 || expr.Nodes[0].Operator != "AND" || len(expr.Nodes[0].Matches) != 2 {
		t.Fatalf("keep=%v matches=%d expr=%+v", keep, len(ms), expr)
	}
	if expr.Operator != "OR" {
		t.Errorf("operator = %q, want OR", expr.Operator)
	}
}

func TestANegationIsKept(t *testing.T) {
	nodes := []RawNode{{Matches: []RawMatch{vm("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*")}}}
	a := RawConfig{Negate: true, Nodes: nodes}
	b := RawConfig{Nodes: []RawNode{{Negate: true, Matches: nodes[0].Matches}}}
	for name, raw := range map[string]RawConfig{"configuration": a, "node": b} {
		ms, expr, keep, _ := ReadConfiguration("nvd", raw)
		if !keep || len(ms) != 1 {
			t.Errorf("%s: keep=%v matches=%d", name, keep, len(ms))
		}
		// the stored expression says so: the page never reads a negation as a plain list
		if (name == "configuration" && !expr.Negate) || (name == "node" && (expr.Negate || len(expr.Nodes) != 1 || !expr.Nodes[0].Negate)) {
			t.Errorf("%s: stored %+v", name, expr)
		}
	}
}

func TestRequiresRefusesAnOperatorThatIsNotANDOrOR(t *testing.T) {
	ms, expr, _, _ := ReadConfiguration("nvd", runningOn())
	for name, e := range map[string]ConfigExpr{
		"expression":                func() ConfigExpr { _, e, _, _ := ReadConfiguration("nvd", runningOn()); e.Operator = "XOR"; return e }(),
		"empty expression operator": func() ConfigExpr { _, e, _, _ := ReadConfiguration("nvd", runningOn()); e.Operator = ""; return e }(),
		"node": func() ConfigExpr {
			_, e, _, _ := ReadConfiguration("nvd", runningOn())
			e.Nodes[1].Operator = "NAND"
			return e
		}(),
		"own node": func() ConfigExpr {
			_, e, _, _ := ReadConfiguration("nvd", runningOn())
			e.Nodes[0].Operator = ""
			return e
		}(),
	} {
		if groups, ok := e.Requires(ms[0]); ok {
			t.Errorf("%s: ok with %+v", name, groups)
		}
	}
	if _, ok := expr.Requires(ms[0]); !ok {
		t.Error("the plain expression is refused")
	}
}

func TestRequiresRefusesAGroupWithNoNames(t *testing.T) {
	ms, e, _, _ := ReadConfiguration("nvd", runningOn())
	e.Nodes[1].Matches = []ConfigMatch{}
	if groups, ok := e.Requires(ms[0]); ok {
		t.Errorf("ok with %+v", groups)
	}
}

func TestANameThatIsRefusedIsMarkedNotDropped(t *testing.T) {
	raw := runningOn()
	raw.Nodes[1] = RawNode{Operator: "OR", Matches: []RawMatch{nm("cpe:2.3:x:bad")}}
	_, expr, keep, refused := ReadConfiguration("nvd", raw)
	if refused != 1 || !keep {
		t.Fatalf("refused=%d keep=%v", refused, keep)
	}
	if got := expr.Nodes[1].Matches[0]; got != (ConfigMatch{Unreadable: "cpe:2.3:x:bad"}) {
		t.Errorf("got %+v", got)
	}
}

// A refused name holding U+0000 is kept with U+FFFD in its place: the database refuses U+0000, and
// the name must not cost the whole item or record.
func TestARefusedNameKeepsNoUPlus0000(t *testing.T) {
	raw := runningOn()
	raw.Nodes[1] = RawNode{Operator: "OR", Matches: []RawMatch{nm("cpe:2.3:x:b\x00ad\x00")}}
	_, expr, keep, refused := ReadConfiguration("nvd", raw)
	if refused != 1 || !keep {
		t.Fatalf("refused=%d keep=%v", refused, keep)
	}
	if got := expr.Nodes[1].Matches[0]; got != (ConfigMatch{Unreadable: "cpe:2.3:x:b\uFFFDad\uFFFD"}) {
		t.Errorf("got %q", got.Unreadable)
	}
	if HasNUL(expr) {
		t.Error("the expression holds U+0000")
	}
}

// A criteria that is empty, null or missing is refused like any other, and its marker is never
// empty: an empty Unreadable would read as a readable name with no name fields. Requires then
// cannot say what the vulnerable match requires, before and after a round trip through JSON.
func TestACriteriaThatIsEmptyNullOrMissingIsUnreadable(t *testing.T) {
	for name, second := range map[string]string{
		"empty":   `{"vulnerable": false, "criteria": ""}`,
		"null":    `{"vulnerable": false, "criteria": null}`,
		"missing": `{"vulnerable": false}`,
	} {
		text := `{"operator": "AND", "nodes": [
			{"operator": "OR", "cpeMatch": [{"vulnerable": true, "criteria": "cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*", "versionEndExcluding": "2.0"}]},
			{"operator": "OR", "cpeMatch": [` + second + `]}]}`
		var raw RawConfig
		if err := json.Unmarshal([]byte(text), &raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		ms, expr, keep, refused := ReadConfiguration("nvd", raw)
		if refused != 1 || !keep || len(ms) != 1 {
			t.Fatalf("%s: refused=%d keep=%v matches=%d", name, refused, keep, len(ms))
		}
		if got := expr.Nodes[1].Matches[0]; got != (ConfigMatch{Unreadable: NoCriteria}) {
			t.Errorf("%s: kept %+v", name, got)
		}
		if groups, ok := expr.Requires(ms[0]); ok {
			t.Errorf("%s: ok with %+v", name, groups)
		}
		b, err := json.Marshal(expr)
		if err != nil {
			t.Fatal(err)
		}
		var back ConfigExpr
		if err := json.Unmarshal(b, &back); err != nil {
			t.Fatal(err)
		}
		if groups, ok := back.Requires(ms[0]); ok {
			t.Errorf("%s: after JSON, ok with %+v (%s)", name, groups, b)
		}
		if got := back.Nodes[1].Matches[0].Unreadable; got != NoCriteria {
			t.Errorf("%s: after JSON, the marker is %q", name, got)
		}
	}
}

// An expression stored before the marker was never empty holds a refused criteria as a match with
// no name at all: it is unreadable too, so no stored row has to be written again.
func TestAStoredMatchWithoutANameIsUnreadable(t *testing.T) {
	text := `{"operator":"AND","negate":false,"nodes":[` +
		`{"operator":"OR","negate":false,"matches":[{"vulnerable":true,"part":"a","vendor":"acme","product":"widget","end_excluding":"2.0"}]},` +
		`{"operator":"OR","negate":false,"matches":[{"vulnerable":false}]}]}`
	var expr ConfigExpr
	if err := json.Unmarshal([]byte(text), &expr); err != nil {
		t.Fatal(err)
	}
	m := CPEMatch{Source: "nvd", Part: "a", Vendor: "acme", Product: "widget", EndExcluding: "2.0"}
	if groups, ok := expr.Requires(m); ok {
		t.Errorf("ok with %+v", groups)
	}
	if (ConfigMatch{Vulnerable: false}).Readable() || (ConfigMatch{Unreadable: "x", Part: "a"}).Readable() || !(ConfigMatch{Part: "a"}).Readable() {
		t.Error("Readable")
	}
}

func TestAnUnknownOperatorMakesTheExpressionUnreadable(t *testing.T) {
	raw := runningOn()
	raw.Operator = "XOR"
	ms, expr, keep, _ := ReadConfiguration("nvd", raw)
	if !keep || expr.Unreadable != `operator "XOR"` || expr.Nodes != nil || len(ms) != 1 {
		t.Fatalf("keep=%v expr=%+v matches=%d", keep, expr, len(ms))
	}
	raw = runningOn()
	raw.Nodes[0].Operator = "NAND"
	if _, expr, keep, _ = ReadConfiguration("nvd", raw); !keep || expr.Unreadable != `operator "NAND"` {
		t.Errorf("node level: keep=%v expr=%+v", keep, expr)
	}
}

func TestAnExpressionOverACapIsUnreadableNotCut(t *testing.T) {
	lower := func(t *testing.T, p *int, v int) {
		old := *p
		*p = v
		t.Cleanup(func() { *p = old })
	}
	t.Run("matches", func(t *testing.T) {
		lower(t, &MaxConfigMatches, 2)
		ms, expr, keep, _ := ReadConfiguration("nvd", runningOn())
		if !keep || expr.Unreadable != "over the cap of 2 matches" || expr.Operator != "" || expr.Nodes != nil || len(ms) != 1 {
			t.Fatalf("keep=%v expr=%+v", keep, expr)
		}
	})
	t.Run("nodes", func(t *testing.T) {
		lower(t, &MaxConfigNodes, 1)
		_, expr, keep, _ := ReadConfiguration("nvd", runningOn())
		if !keep || expr.Unreadable != "over the cap of 1 nodes" {
			t.Fatalf("keep=%v expr=%+v", keep, expr)
		}
	})
	t.Run("bytes", func(t *testing.T) {
		lower(t, &MaxConfigBytes, 100)
		_, expr, keep, _ := ReadConfiguration("nvd", runningOn())
		if !keep || expr.Unreadable != "over the cap of 100 bytes" {
			t.Fatalf("keep=%v expr=%+v", keep, expr)
		}
	})
}

func TestAPlainListOverTheCapsIsStillNotKept(t *testing.T) {
	old := MaxConfigMatches
	MaxConfigMatches = 2
	t.Cleanup(func() { MaxConfigMatches = old })
	var raws []RawMatch
	for _, v := range []string{"1", "2", "3", "4", "5"} {
		raws = append(raws, vm("cpe:2.3:a:nginx:nginx:"+v+":*:*:*:*:*:*:*"))
	}
	ms, expr, keep, _ := ReadConfiguration("nvd", RawConfig{Nodes: []RawNode{{Operator: "OR", Matches: raws}}})
	if len(ms) != 5 || keep || expr.Unreadable != "" {
		t.Fatalf("matches=%d keep=%v expr=%+v", len(ms), keep, expr)
	}
}

func TestRequires(t *testing.T) {
	_, expr, _, _ := ReadConfiguration("nvd", runningOn())
	ms, _, _, _ := ReadConfiguration("nvd", runningOn())
	m := ms[0]

	groups, ok := expr.Requires(m)
	if !ok || len(groups) != 1 || len(groups[0]) != 2 || groups[0][0].Product != "windows_10" {
		t.Fatalf("running-on: %+v ok=%v", groups, ok)
	}

	orNode := RawConfig{Nodes: []RawNode{{Operator: "OR", Matches: []RawMatch{
		vm("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"),
		nm("cpe:2.3:o:microsoft:windows_10:*:*:*:*:*:*:*:*"),
	}}}}
	oms, oexpr, _, _ := ReadConfiguration("nvd", orNode)
	if groups, ok = oexpr.Requires(oms[0]); !ok || len(groups) != 0 {
		t.Errorf("or node: %+v ok=%v", groups, ok)
	}

	two := RawConfig{Operator: "AND", Nodes: []RawNode{
		{Matches: []RawMatch{vm("cpe:2.3:a:a:a:1:*:*:*:*:*:*:*")}},
		{Matches: []RawMatch{vm("cpe:2.3:a:b:b:1:*:*:*:*:*:*:*")}},
	}}
	tms, texpr, keep, _ := ReadConfiguration("nvd", two)
	if !keep {
		t.Fatal("AND of two nodes not kept")
	}
	if groups, ok = texpr.Requires(tms[0]); !ok || len(groups) != 1 || groups[0][0].Vendor != "b" {
		t.Errorf("and of two: %+v ok=%v", groups, ok)
	}

	bad := []struct {
		name string
		e    ConfigExpr
		m    CPEMatch
	}{
		{"negated expression", func() ConfigExpr { e := expr; e.Negate = true; return e }(), m},
		{"negated node", func() ConfigExpr {
			_, e, _, _ := ReadConfiguration("nvd", runningOn())
			e.Nodes[1].Negate = true
			return e
		}(), m},
		{"and inside a node", func() ConfigExpr {
			_, e, _, _ := ReadConfiguration("nvd", runningOn())
			e.Nodes[1].Operator = "AND"
			return e
		}(), m},
		{"unreadable", ConfigExpr{Unreadable: "over the cap of 2 matches"}, m},
		{"m in no node", expr, CPEMatch{Part: "a", Vendor: "x", Product: "y"}},
		{"group with an unreadable name", func() ConfigExpr {
			raw := runningOn()
			raw.Nodes[1].Matches[0] = nm("cpe:2.3:x:bad")
			_, e, _, _ := ReadConfiguration("nvd", raw)
			return e
		}(), m},
	}
	for _, c := range bad {
		if groups, ok := c.e.Requires(c.m); ok {
			t.Errorf("%s: ok with %+v", c.name, groups)
		}
	}
}

// A match in two nodes of an AND meets both itself: what it requires is the other nodes only, and
// when there are none it applies as it stands (no node is left that it does not meet).
func TestAMatchInTwoNodesOfAnAndRequiresOnlyTheOthers(t *testing.T) {
	widget := vm("cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*")
	widget.EndExcluding = "2.0"
	windows := nm("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*")
	three := RawConfig{Operator: "AND", Nodes: []RawNode{
		{Operator: "OR", Matches: []RawMatch{widget}},
		{Operator: "OR", Matches: []RawMatch{nm("cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"), widget}},
		{Operator: "OR", Matches: []RawMatch{windows}},
	}}
	ms, expr, keep, _ := ReadConfiguration("nvd", three)
	if !keep || len(ms) != 2 || ms[0] != ms[1] {
		t.Fatalf("keep=%v matches=%+v", keep, ms)
	}
	groups, ok := expr.Requires(ms[0])
	if !ok || len(groups) != 1 || len(groups[0]) != 1 || groups[0][0].Product != "windows" {
		t.Errorf("three nodes: %+v ok=%v", groups, ok)
	}

	// Only the two nodes that both hold it: nothing is left that it does not meet.
	two := RawConfig{Operator: "AND", Nodes: three.Nodes[:2]}
	ms, expr, keep, _ = ReadConfiguration("nvd", two)
	if !keep {
		t.Fatal("AND of two nodes not kept")
	}
	if groups, ok = expr.Requires(ms[0]); !ok || len(groups) != 0 {
		t.Errorf("two nodes: %+v ok=%v", groups, ok)
	}
}

// An operator of any JSON type decodes: one that is not a string is its JSON text, which is no
// AND or OR, so the expression is kept as unreadable with its vulnerable matches; null is none
// given (OR).
func TestAnOperatorOfAnyJSONTypeDecodes(t *testing.T) {
	nodes := `[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"}]},
		{"operator":"OR","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:acme:os:-:*:*:*:*:*:*:*"}]}]`
	for text, want := range map[string]string{
		`{"operator": 7, "nodes": ` + nodes + `}`: `operator "7"`,
		`{"operator": "AND", "nodes": [{"operator": {"x":1}, "cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"}]}]}`: `operator "{\"x\":1}"`,
		`{"operator": [true], "nodes": ` + nodes + `}`: `operator "[true]"`,
	} {
		var raw RawConfig
		if err := json.Unmarshal([]byte(text), &raw); err != nil {
			t.Errorf("%s: %v", text, err)
			continue
		}
		ms, expr, keep, refused := ReadConfiguration("nvd", raw)
		if !keep || expr.Unreadable != want || refused != 0 || len(ms) != 1 || ms[0].Product != "widget" {
			t.Errorf("%s: keep=%v expr=%+v refused=%d matches=%+v", text, keep, expr, refused, ms)
		}
	}
	var raw RawConfig
	if err := json.Unmarshal([]byte(`{"operator": null, "nodes": [{"operator": null, "cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"}]}]}`), &raw); err != nil {
		t.Fatal(err)
	}
	if ms, expr, keep, _ := ReadConfiguration("nvd", raw); keep || len(ms) != 1 || !reflect.DeepEqual(expr, ConfigExpr{}) {
		t.Errorf("null: keep=%v expr=%+v matches=%d", keep, expr, len(ms))
	}
}

// A very long operator that is not a string is cut to MaxRawOperator bytes.
func TestALongOddOperatorIsCut(t *testing.T) {
	var raw RawConfig
	long := `[` + strings.Repeat(`1,`, 100) + `1]`
	if err := json.Unmarshal([]byte(`{"operator": `+long+`}`), &raw); err != nil {
		t.Fatal(err)
	}
	if string(raw.Operator) != long[:MaxRawOperator] {
		t.Errorf("operator %q", raw.Operator)
	}
}

// A name the cpe package refuses is handed on wherever it stands: in a plain list of vulnerable
// names (not kept) with its configuration, and in a kept expression, where it also stays marked.
func TestARefusedNameIsHandedOn(t *testing.T) {
	plain := RawConfig{Nodes: []RawNode{{Operator: "OR", Matches: []RawMatch{
		vm("cpe:2.3:a:nginx:nginx:1.18.0:*:*:*:*:*:*:*"),
		vm("cpe:2.3:x:bad"),
	}}}}
	ms, expr, keep, refused := ReadConfigurationRefused("nvd", 3, plain)
	if keep || len(ms) != 1 || len(refused) != 1 || !reflect.DeepEqual(expr, ConfigExpr{}) {
		t.Fatalf("plain: keep=%v matches=%d refused=%+v", keep, len(ms), refused)
	}
	if r := refused[0]; r.Source != "nvd" || !r.Vulnerable || r.ConfigurationOrd == nil || *r.ConfigurationOrd != 3 ||
		r.AffectedEntry != nil || r.Criteria != "cpe:2.3:x:bad" {
		t.Errorf("plain: %+v", r)
	}
	if _, _, _, n := ReadConfiguration("nvd", plain); n != 1 {
		t.Errorf("ReadConfiguration counts %d", n)
	}

	kept := runningOn()
	kept.Nodes[1].Matches[0] = nm("cpe:2.3:x:bad")
	_, expr, keep, refused = ReadConfigurationRefused("cna", 0, kept)
	if !keep || len(refused) != 1 || refused[0].Vulnerable || refused[0].Criteria != "cpe:2.3:x:bad" || refused[0].Source != "cna" {
		t.Fatalf("kept: keep=%v refused=%+v", keep, refused)
	}
	if got := expr.Nodes[1].Matches[0]; got != (ConfigMatch{Unreadable: "cpe:2.3:x:bad"}) {
		t.Errorf("kept: the expression holds %+v", got)
	}
}

// A refused criteria is stored as written, with no U+0000, NoCriteria when empty, and at most
// MaxRefusedCriteria bytes cut at a rune boundary.
func TestARefusedCriteriaIsBounded(t *testing.T) {
	for name, second := range map[string]string{
		"empty":   `{"vulnerable": true, "criteria": ""}`,
		"null":    `{"vulnerable": true, "criteria": null}`,
		"missing": `{"vulnerable": true}`,
	} {
		var raw RawConfig
		if err := json.Unmarshal([]byte(`{"nodes": [{"operator": "OR", "cpeMatch": [`+second+`]}]}`), &raw); err != nil {
			t.Fatal(err)
		}
		if _, _, _, refused := ReadConfigurationRefused("nvd", 0, raw); len(refused) != 1 || refused[0].Criteria != NoCriteria {
			t.Errorf("%s: %+v", name, refused)
		}
	}
	// 511 bytes, then a rune of 3 bytes across byte 512, then more
	long := "cpe:2.3:x:" + strings.Repeat("a", 501) + "€" + strings.Repeat("b", 2000-514)
	if len(long) != 2000 || utf8.RuneStart(long[512]) {
		t.Fatalf("the test's text: %d bytes", len(long))
	}
	got := RefusedCriteria(long)
	if len(got) > MaxRefusedCriteria || !utf8.ValidString(got) || got != long[:511] {
		t.Errorf("cut to %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
	if got := RefusedCriteria("cpe:2.3:x:b\x00ad"); strings.ContainsRune(got, 0) || got != "cpe:2.3:x:b�ad" {
		t.Errorf("U+0000: %q", got)
	}
	raw := RawConfig{Nodes: []RawNode{{Matches: []RawMatch{vm("cpe:2.3:x:b\x00ad")}}}}
	if _, _, _, refused := ReadConfigurationRefused("nvd", 0, raw); len(refused) != 1 || HasNUL(refused) {
		t.Errorf("U+0000 in %+v", refused)
	}
}
