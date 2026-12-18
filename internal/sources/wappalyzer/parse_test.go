package wappalyzer_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
)

func ptr(n int) *int { return &n }

func TestParseSplitsTheTagsOffAPattern(t *testing.T) {
	tech, odd, err := wappalyzer.Parse("Nginx", json.RawMessage(`{"cats":[22],"headers":{"Server":"nginx(?:/([\\d.]+))?\\;version:\\1"},
		"html":["<nginx>\\;confidence:50","plain"],"implies":["PHP\\;confidence:50","Lua"],"cpe":"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"}`))
	if err != nil || len(odd) != 0 {
		t.Fatal(err, odd)
	}
	want := []wappalyzer.Rule{
		{Method: "headers", Subject: "Server", Pattern: `nginx(?:/([\d.]+))?`, VersionCapture: `\1`, Raw: `nginx(?:/([\d.]+))?\;version:\1`},
		{Method: "html", Pattern: "<nginx>", Confidence: ptr(50), Raw: `<nginx>\;confidence:50`},
		{Method: "html", Pattern: "plain", Raw: "plain"},
	}
	if !reflect.DeepEqual(tech.Rules, want) {
		t.Fatalf("rules:\n%+v\nwant\n%+v", tech.Rules, want)
	}
	if tech.CPEVendor != "f5" || tech.CPEProduct != "nginx" {
		t.Fatalf("cpe %q %q", tech.CPEVendor, tech.CPEProduct)
	}
	if !reflect.DeepEqual(tech.Relations, []wappalyzer.Relation{{Kind: "implies", Target: "PHP", Confidence: ptr(50)}, {Kind: "implies", Target: "Lua"}}) {
		t.Fatalf("relations: %+v", tech.Relations)
	}
}

func parse(t *testing.T, doc string) wappalyzer.Technology {
	t.Helper()
	tech, odd, err := wappalyzer.Parse("T", json.RawMessage(doc))
	if err != nil || len(odd) != 0 {
		t.Fatal(err, odd)
	}
	return tech
}

func subjects(rules []wappalyzer.Rule) [][2]string {
	var out [][2]string
	for _, r := range rules {
		out = append(out, [2]string{r.Subject, r.Pattern})
	}
	return out
}

func TestParseDomInItsThreeShapes(t *testing.T) {
	if got := subjects(parse(t, `{"dom":"div.x"}`).Rules); !reflect.DeepEqual(got, [][2]string{{"div.x", ""}}) {
		t.Fatalf("string: %v", got)
	}
	if got := subjects(parse(t, `{"dom":["span.y","div.x"]}`).Rules); !reflect.DeepEqual(got, [][2]string{{"div.x", ""}, {"span.y", ""}}) {
		t.Fatalf("list: %v", got)
	}
	tech := parse(t, `{"dom":{"div.x":{"exists":"","text":"hi","properties":{"value":"v1"},"attributes":{"href":"/a\\;confidence:50"}}}}`)
	want := []wappalyzer.Rule{
		{Method: "dom", Subject: "div.x", Raw: ""},
		{Method: "dom", Subject: "div.x | attr:href", Pattern: "/a", Confidence: ptr(50), Raw: `/a\;confidence:50`},
		{Method: "dom", Subject: "div.x | prop:value", Pattern: "v1", Raw: "v1"},
		{Method: "dom", Subject: "div.x | text", Pattern: "hi", Raw: "hi"},
	}
	if !reflect.DeepEqual(tech.Rules, want) {
		t.Fatalf("object:\n%+v\nwant\n%+v", tech.Rules, want)
	}
}

// A bare {} and {"exists": ""} have the same subject and pattern; the raw tells them apart.
func TestParseDomKeepsABareObjectApart(t *testing.T) {
	tech := parse(t, `{"dom":{"script.s":{},"div.x":{"exists":""}}}`)
	want := []wappalyzer.Rule{
		{Method: "dom", Subject: "div.x", Raw: ""},
		{Method: "dom", Subject: "script.s", Raw: "{}"},
	}
	if !reflect.DeepEqual(tech.Rules, want) {
		t.Fatalf("%+v\nwant\n%+v", tech.Rules, want)
	}
}

func TestParseDnsGivesTheRecordTypeAsSubject(t *testing.T) {
	tech := parse(t, `{"dns":{"TXT":["a=1","b=2"],"MX":"mail"}}`)
	if got, want := subjects(tech.Rules), [][2]string{{"MX", "mail"}, {"TXT", "a=1"}, {"TXT", "b=2"}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}

func TestParseNamedMapsGiveTheNameAsSubject(t *testing.T) {
	tech := parse(t, `{"js":{"A.b":"1"},"cookies":{"sid":""},"meta":{"generator":"g ([\\d.]+)"}}`)
	got := map[string]string{}
	for _, r := range tech.Rules {
		got[r.Method] = r.Subject
	}
	if !reflect.DeepEqual(got, map[string]string{"js": "A.b", "cookies": "sid", "meta": "generator"}) {
		t.Fatalf("%v", got)
	}
}

func TestParseSortsRulesByMethodSubjectPattern(t *testing.T) {
	tech := parse(t, `{"scriptSrc":["b","a"],"headers":{"Z":"1","A":"2"},"cookies":{"c":"x"}}`)
	var got []string
	for _, r := range tech.Rules {
		got = append(got, r.Method+"/"+r.Subject+"/"+r.Pattern)
	}
	if want := []string{"cookies/c/x", "headers/A/2", "headers/Z/1", "scriptSrc//a", "scriptSrc//b"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%v", got)
	}
}

func TestParseKeepsAnExactRepeat(t *testing.T) {
	if n := len(parse(t, `{"scriptSrc":["a\\.js","a\\.js"]}`).Rules); n != 2 {
		t.Fatalf("%d rules", n)
	}
}

func TestParseSkipsARuleInAnUnknownShapeAndSaysSo(t *testing.T) {
	tech, odd, err := wappalyzer.Parse("T", json.RawMessage(`{"html":5,"headers":{"Server":"x"}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(odd, []string{"html"}) {
		t.Fatalf("odd %v", odd)
	}
	if len(tech.Rules) != 1 || tech.Rules[0].Method != "headers" {
		t.Fatalf("%+v", tech.Rules)
	}
	for _, doc := range []string{`{"html":true}`, `{"html":[["a"]]}`} {
		if _, odd, err := wappalyzer.Parse("T", json.RawMessage(doc)); err != nil || !reflect.DeepEqual(odd, []string{"html"}) {
			t.Fatalf("%s: %v %v", doc, odd, err)
		}
	}
}

func TestParseSortsTheOddKindsOfRulesAndRelationsTogether(t *testing.T) {
	_, odd, err := wappalyzer.Parse("T", json.RawMessage(`{"url":5,"implies":true,"html":"<x"}`))
	if err != nil || !reflect.DeepEqual(odd, []string{"implies", "url"}) {
		t.Fatalf("odd %v %v", odd, err)
	}
}

func TestParseRelationsAndFields(t *testing.T) {
	tech := parse(t, `{"cats":[1,2],"implies":"A\\;confidence:25\\;version:\\1","requires":["B"],"requiresCategory":[27,"28"],"excludes":"C",
		"saas":true,"oss":false,"pricing":["low"],"icon":"i.svg","description":"d","website":"https://w","cpe":"cpe:2.3:a:v:p","unknown":{"x":"y"}}`)
	want := []wappalyzer.Relation{
		{Kind: "implies", Target: "A", Confidence: ptr(25), Version: `\1`},
		{Kind: "requires", Target: "B"},
		{Kind: "requiresCategory", Target: "27"},
		{Kind: "requiresCategory", Target: "28"},
		{Kind: "excludes", Target: "C"},
	}
	if !reflect.DeepEqual(tech.Relations, want) {
		t.Fatalf("%+v", tech.Relations)
	}
	if tech.SaaS == nil || !*tech.SaaS || tech.OSS == nil || *tech.OSS {
		t.Fatalf("saas/oss %v %v", tech.SaaS, tech.OSS)
	}
	if !reflect.DeepEqual(tech.Cats, []int{1, 2}) || !reflect.DeepEqual(tech.Pricing, []string{"low"}) ||
		tech.Icon != "i.svg" || tech.Description != "d" || tech.Website != "https://w" || tech.Name != "T" {
		t.Fatalf("%+v", tech)
	}
	if len(tech.Rules) != 0 {
		t.Fatalf("a key that is no method became a rule: %+v", tech.Rules)
	}
	none := parse(t, `{"cats":[1]}`)
	if none.SaaS != nil || none.OSS != nil || none.CPEVendor != "" {
		t.Fatalf("%+v", none)
	}
}

func TestParseUnknownTagIsKeptInRawOnly(t *testing.T) {
	tech := parse(t, `{"html":"x\\;foo:bar\\;confidence:7"}`)
	want := wappalyzer.Rule{Method: "html", Pattern: "x", Confidence: ptr(7), Raw: `x\;foo:bar\;confidence:7`}
	if !reflect.DeepEqual(tech.Rules, []wappalyzer.Rule{want}) {
		t.Fatalf("%+v", tech.Rules)
	}
}

func TestParseRefusesADocumentThatIsNotAnObject(t *testing.T) {
	if _, _, err := wappalyzer.Parse("T", json.RawMessage(`[1]`)); err == nil {
		t.Fatal("no error")
	}
}

func TestParseRefusesNullAndOtherNonObjects(t *testing.T) {
	for _, doc := range []string{`null`, `"x"`, `5`} {
		if _, _, err := wappalyzer.Parse("T", json.RawMessage(doc)); err == nil {
			t.Errorf("%s accepted", doc)
		}
	}
}

func TestParseDomSelectorWithAStringOrListValueIsOdd(t *testing.T) {
	for _, doc := range []string{`{"dom":{"div.x":"p"}}`, `{"dom":{"div.x":["p"]}}`} {
		tech, odd, err := wappalyzer.Parse("T", json.RawMessage(doc))
		if err != nil || !reflect.DeepEqual(odd, []string{"dom"}) || len(tech.Rules) != 0 {
			t.Fatalf("%s: %+v %v %v", doc, tech.Rules, odd, err)
		}
	}
}

func TestParseDomSelectorCarriesTags(t *testing.T) {
	tech := parse(t, `{"dom":["div.x\\;confidence:50","a.y\\;version:\\1"]}`)
	want := []wappalyzer.Rule{
		{Method: "dom", Subject: "a.y", VersionCapture: `\1`, Raw: `a.y\;version:\1`},
		{Method: "dom", Subject: "div.x", Confidence: ptr(50), Raw: `div.x\;confidence:50`},
	}
	if !reflect.DeepEqual(tech.Rules, want) {
		t.Fatalf("%+v", tech.Rules)
	}
	one := parse(t, `{"dom":"div.x\\;confidence:50"}`)
	if len(one.Rules) != 1 || one.Rules[0].Subject != "div.x" || one.Rules[0].Confidence == nil {
		t.Fatalf("%+v", one.Rules)
	}
}

func TestParseTagEdgeCases(t *testing.T) {
	for _, c := range []struct {
		raw  string
		want wappalyzer.Rule
	}{
		{`x\;confidence:50\;version:\1`, wappalyzer.Rule{Method: "html", Pattern: "x", Confidence: ptr(50), VersionCapture: `\1`}},
		{`x\;version:`, wappalyzer.Rule{Method: "html", Pattern: "x"}},
		{`\;confidence:30`, wappalyzer.Rule{Method: "html", Confidence: ptr(30)}},
		{`x\;confidence:high`, wappalyzer.Rule{Method: "html", Pattern: "x"}},
	} {
		c.want.Raw = c.raw
		doc, _ := json.Marshal(map[string]string{"html": c.raw})
		tech := parse(t, string(doc))
		if len(tech.Rules) != 1 || !reflect.DeepEqual(tech.Rules[0], c.want) {
			t.Errorf("%q: %+v, want %+v", c.raw, tech.Rules, c.want)
		}
	}
}

func TestSplitTagsReadsTheConfidenceAndTheVersionCapture(t *testing.T) {
	text, conf, version := wappalyzer.SplitTags(`<x-widget\;version:\1\;confidence:50\;other:1`)
	if text != "<x-widget" || conf == nil || *conf != 50 || version != `\1` {
		t.Fatalf("%q %v %q", text, conf, version)
	}
	text, conf, version = wappalyzer.SplitTags("plain")
	if text != "plain" || conf != nil || version != "" {
		t.Fatalf("%q %v %q", text, conf, version)
	}
}

func TestParseCPE(t *testing.T) {
	cases := []struct {
		raw     string
		vendor  string
		product string
	}{
		{"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "f5", "nginx"},
		{"cpe:/a:apache:http_server:2.4", "apache", "http_server"},
		{"cpe:2.3:a:foo\\:bar:baz:*:*:*:*:*:*:*:*", "foo:bar", "baz"},
		{"cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", "linux", "linux_kernel"},
		{"cpe:2.3:a:v:p", "", ""},
		{"cpe:2.3:a:*:nginx:*:*:*:*:*:*:*:*", "", ""},
		{"not-a-cpe", "", ""},
	}
	for _, tc := range cases {
		doc, _ := json.Marshal(map[string]string{"cpe": tc.raw})
		tech := parse(t, string(doc))
		if tech.CPEVendor != tc.vendor || tech.CPEProduct != tc.product {
			t.Errorf("%q -> (%q, %q), want (%q, %q)", tc.raw, tech.CPEVendor, tech.CPEProduct, tc.vendor, tc.product)
		}
	}
}

func TestParseCPEKeepsThePart(t *testing.T) {
	cases := []struct{ raw, part, vendor, product string }{
		{"cpe:2.3:o:canonical:ubuntu_linux:*:*:*:*:*:*:*:*", "o", "canonical", "ubuntu_linux"},
		{"cpe:2.3:h:hp:integrated_lights-out:*:*:*:*:*:*:*:*", "h", "hp", "integrated_lights-out"},
		{"cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "a", "f5", "nginx"},
		{"not-a-cpe", "", "", ""},
	}
	for _, tc := range cases {
		doc, _ := json.Marshal(map[string]string{"cpe": tc.raw})
		tech := parse(t, string(doc))
		if tech.CPEPart != tc.part || tech.CPEVendor != tc.vendor || tech.CPEProduct != tc.product {
			t.Errorf("%q -> (%q, %q, %q), want (%q, %q, %q)", tc.raw, tech.CPEPart, tech.CPEVendor, tech.CPEProduct, tc.part, tc.vendor, tc.product)
		}
	}
}
