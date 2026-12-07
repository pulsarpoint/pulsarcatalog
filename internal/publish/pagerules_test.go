package publish_test

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// decoded gives a page rules entry as decoded JSON, as the engine reads it.
func decoded(t *testing.T, s publish.Snapshot, name string) map[string]any {
	t.Helper()
	tech, ok := s.PageRules.Technologies[name]
	if !ok {
		t.Fatalf("no page rules for %q in %v", name, slices.Sorted(maps.Keys(s.PageRules.Technologies)))
	}
	b, err := json.Marshal(tech)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// comparedKeys are the keys of a technology the round trip compares: the page methods,
// the categories and the four relations.
var comparedKeys = append([]string{"cats", "implies", "requires", "excludes", "requiresCategory"}, publish.PageMethods...)

// normal makes the fork's equivalent spellings one: a single value is a list of one, and a
// list is sorted without repeats (the engine reads every pattern of a list, in no order).
func normal(v any) any {
	switch x := v.(type) {
	case map[string]any:
		out := map[string]any{}
		for k, y := range x {
			out[k] = normal(y)
		}
		return out
	case []any:
		var out []any
		for _, y := range x {
			if m, ok := y.(map[string]any); ok {
				out = append(out, normal(m))
			} else {
				out = append(out, y)
			}
		}
		slices.SortFunc(out, func(a, b any) int {
			ja, _ := json.Marshal(a)
			jb, _ := json.Marshal(b)
			return strings.Compare(string(ja), string(jb))
		})
		return slices.CompactFunc(out, func(a, b any) bool { return reflect.DeepEqual(a, b) })
	case string, float64:
		return []any{x}
	}
	return v
}

// compared keeps the compared keys of a technology, normalised.
func compared(m map[string]any, without []string) map[string]any {
	out := map[string]any{}
	for _, k := range comparedKeys {
		if v, ok := m[k]; ok && !slices.Contains(without, k) {
			out[k] = normal(v)
		}
	}
	return out
}

func TestPageRulesRoundTrip(t *testing.T) {
	e := newEnv(t)
	w, _, err := wappalyzer.Read(os.DirFS(testdata.Path("fork-mini", "src")), strings.Repeat("a", 40))
	if err != nil {
		t.Fatal(err)
	}
	rep := e.load(t, w)
	s, prep := e.build(t)

	files, err := filepath.Glob(testdata.Path("fork-mini", "src", "technologies", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("fork files: %v", err)
	}
	fork := map[string]map[string]any{}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var techs map[string]map[string]any
		if err := json.Unmarshal(b, &techs); err != nil {
			t.Fatal(err)
		}
		maps.Copy(fork, techs)
	}
	// a kind the stage 1 reader did not understand (Odd's "html": 5) is not in the tables;
	// the merge reports it
	notRead := map[string][]string{}
	for _, n := range rep.RulesNotUnderstood {
		name, kind, _ := strings.Cut(n, ": ")
		notRead[name] = append(notRead[name], kind)
	}
	if !slices.Equal(notRead["Odd"], []string{"html"}) {
		t.Fatalf("the fixture's odd kind: %v", rep.RulesNotUnderstood)
	}

	if got, want := slices.Sorted(maps.Keys(s.PageRules.Technologies)), slices.Sorted(maps.Keys(fork)); !slices.Equal(got, want) {
		t.Fatalf("technologies %v, the fork has %v", got, want)
	}
	for name, doc := range fork {
		want := compared(doc, notRead[name])
		for _, k := range []string{"dns", "robots", "certIssuer", "probe"} { // not evaluated: not page rules
			delete(want, k)
		}
		if got := compared(decoded(t, s, name), nil); !reflect.DeepEqual(got, want) {
			gj, _ := json.Marshal(got)
			wj, _ := json.Marshal(want)
			t.Errorf("%s:\n got %s\nwant %s", name, gj, wj)
		}
	}
	if prep.RelationsLeftOut != 0 {
		t.Fatalf("relations left out: %d", prep.RelationsLeftOut)
	}

	// the categories in the fork's categories.json shape
	c, ok := s.PageRules.Categories["27"]
	if !ok || c.Name != "Programming languages" || c.Priority != 5 {
		t.Fatalf("categories %+v", s.PageRules.Categories)
	}
}

func TestARelationIsWrittenWithTheCentralName(t *testing.T) {
	e := newEnv(t)
	e.load(t,
		batch(source.Wappalyzer, tech("Sendgrid", `{"cats":[1]}`),
			tech("Mailer", `{"cats":[1],"html":"mailer","implies":["Sendgrid\\;confidence:50","Nowhere"]}`)),
		batch(source.Local, localProduct("sendgrid", `{"name":"SendGrid"}`)))
	s, rep := e.build(t)
	m := decoded(t, s, "Mailer")
	if m["implies"] != `SendGrid\;confidence:50` {
		t.Fatalf("implies %#v", m["implies"])
	}
	if _, ok := s.PageRules.Technologies["SendGrid"]; !ok {
		t.Fatal("the implied product is not under its central name")
	}
	if _, ok := s.PageRules.Technologies["Sendgrid"]; ok {
		t.Fatal("the implied product is under the fork's name")
	}
	if rep.RelationsLeftOut != 1 {
		t.Fatalf("relations left out: %d", rep.RelationsLeftOut)
	}
}

func TestLocalHTMLPatternsAreInThePageRules(t *testing.T) {
	e := newEnv(t)
	l, err := local.Read(os.DirFS(testdata.Path("local")))
	if err != nil {
		t.Fatal(err)
	}
	e.load(t, batch(source.Wappalyzer, tech("Apache Tomcat",
		`{"cats":[22],"headers":{"Server":"Apache-Coyote"},"html":["tomcat-b\\;confidence:50","tomcat-a"]}`)), l)
	s, _ := e.build(t)
	got := decoded(t, s, "Apache Tomcat")["html"]
	want := []any{`<title>\s*Apache Tomcat(?:[/ ](\d+\.\d+\.\d+))?\s*</title>\;version:\1`, "tomcat-a", `tomcat-b\;confidence:50`}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("html %#v", got)
	}
}

func TestAnImpliedProductWithoutPageRulesIsInThePageRules(t *testing.T) {
	e := newEnv(t)
	e.load(t, batch(source.Wappalyzer,
		tech("A", `{"cats":[1],"html":"a","implies":"B","requires":"E","excludes":"F"}`),
		tech("B", `{"cats":[2],"implies":["C\\;confidence:50","D"]}`),
		tech("C", `{"cats":[3]}`), tech("D", `{"cats":[4]}`), tech("E", `{"cats":[5]}`), tech("F", `{"cats":[6]}`),
		tech("Lone", `{"cats":[7]}`)))
	e.exec(t, `UPDATE products SET retired_at = $1 WHERE name = 'D'`, at)
	s, rep := e.build(t)
	if got := slices.Sorted(maps.Keys(s.PageRules.Technologies)); !slices.Equal(got, []string{"A", "B", "C", "E", "F"}) {
		t.Fatalf("technologies %v", got)
	}
	for name, cat := range map[string]float64{"B": 2, "C": 3, "E": 5, "F": 6} {
		if m := decoded(t, s, name); !reflect.DeepEqual(m["cats"], []any{cat}) {
			t.Errorf("%s: cats %#v", name, m["cats"])
		}
	}
	if b := decoded(t, s, "B"); b["implies"] != `C\;confidence:50` {
		t.Fatalf("B implies %#v", b["implies"])
	}
	if rep.RelationsLeftOut != 1 { // B implies the retired D
		t.Fatalf("relations left out: %d", rep.RelationsLeftOut)
	}
}

func TestDomRulesRoundTrip(t *testing.T) {
	e := newEnv(t)
	forms := map[string]string{
		"Listed":  `["div.a","span.b\\;version:1"]`,
		"One":     `"div.only"`,
		"Exists":  `{"div.x":{"exists":""}}`,
		"Tagged":  `{"div.t":{"exists":"\\;version:2"}}`,
		"Text":    `{"div.y":{"text":"hi"}}`,
		"Prop":    `{"div.z":{"properties":{"value":"^v([\\d.]+)$\\;version:\\1"}}}`,
		"Attr":    `{"a.w":{"attributes":{"href":"/w"}}}`,
		"All":     `{"div.x":{"exists":"","text":"hello","properties":{"value":"v"},"attributes":{"href":"/c","rel":"x"}}}`,
		"Bare":    `{"script.s":{}}`,
		"BareToo": `{"script.s":{},"div.q":{"text":"q"}}`,
	}
	var recs []source.Record
	for name, dom := range forms {
		recs = append(recs, tech(name, `{"cats":[1],"dom":`+dom+`}`))
	}
	e.load(t, batch(source.Wappalyzer, recs...))
	s, _ := e.build(t)
	for name, dom := range forms {
		var want any
		if err := json.Unmarshal([]byte(dom), &want); err != nil {
			t.Fatal(err)
		}
		if name == "Bare" || name == "BareToo" {
			// The one form that cannot come back: a bare {} and {"exists": ""} are the same
			// row (subject "script.s", empty pattern and raw), so it comes back as an exists
			// check.
			want.(map[string]any)["script.s"] = map[string]any{"exists": ""}
		}
		if got := decoded(t, s, name)["dom"]; !reflect.DeepEqual(got, want) {
			gj, _ := json.Marshal(got)
			t.Errorf("%s: got %s, the fork has %s", name, gj, dom)
		}
	}
}
