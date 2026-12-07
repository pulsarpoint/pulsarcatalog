package merge_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

func TestRulesOnDifferentServicesAndMatcherTypesStayApart(t *testing.T) {
	r := merge1(t, recs(regDoc("acme", svc("acme.mail", "Acme", dnsRule("MX", "target", "suffix", "acme.net")),
		svc("acme.dns", "Acme", dnsRule("NS", "target", "suffix", "acme.net"), dnsRule("NS", "target", "exact", "acme.net"),
			removed(dnsRule("NS", "target", "suffix", "old.acme.net"))))), merge.Known{})
	if len(r.Detections) != 3 {
		t.Fatalf("%d rows: %+v", len(r.Detections), r.Detections)
	}
	seen := map[string]bool{}
	for _, d := range r.Detections {
		if d.Method != "dns_record" || d.ServiceKey == "" || !d.Evaluated || seen[d.Fingerprint()] {
			t.Fatalf("%+v", d)
		}
		seen[d.Fingerprint()] = true
	}
}

func TestRulesNoScannerEvaluatesAreMarkedAndNotCounted(t *testing.T) {
	r := merge1(t, recs(wapDoc("Thing", `{"dns":{"TXT":["thing-verify"]},"headers":{"X-Thing":""}}`),
		ccDoc("Legacy", `{"cats":[900],"description":"d","website":"https://l.example","dns":{"TXT":["^legacy="]}}`)), merge.Known{})
	if r.Report.Counts["detections"] != 1 || r.Report.Counts["not_evaluated"] != 2 {
		t.Fatalf("%v", r.Report.Counts)
	}
	var l merge.Detection
	for _, d := range r.Detections {
		if want := d.Method == "headers"; d.Evaluated != want {
			t.Errorf("%+v", d)
		}
		if d.Source == "companycollect" {
			l = d
		}
	}
	if l.Method != "dns" || l.Subject != "TXT" || l.Pattern != "^legacy=" || l.RecordKind != "technology" || l.RecordKey != "Legacy" || l.Raw != `{"TXT":"^legacy="}` {
		t.Fatalf("%+v", l)
	}
}

func TestAnExactRepeatInsideOneTechnologyIsOneRow(t *testing.T) {
	r := merge1(t, recs(wapDoc("Thing", `{"html":["<thing>","<thing>"],"scriptSrc":"thing\\.js"}`)), merge.Known{})
	if got := len(detectionsOf(r, "html")); got != 1 || len(r.Detections) != 2 {
		t.Fatalf("%d html rows: %+v", got, r.Detections)
	}
}

func TestWappalyzerRowsCarryTheRuleAsParsed(t *testing.T) {
	r := merge1(t, recs(wapDoc("Thing", `{"headers":{"Server":"thing/([\\d.]+)\\;version:\\1\\;confidence:50"}}`)), merge.Known{})
	d := oneRow(t, r.Detections)
	if d.Method != "headers" || d.Subject != "Server" || d.Pattern != "thing/([\\d.]+)" || d.VersionCapture != `\1` ||
		d.Confidence == nil || *d.Confidence != 0.5 || d.Raw != `thing/([\d.]+)\;version:\1\;confidence:50` ||
		d.Source != "wappalyzer" || d.ProductKey != "thing" || d.ServiceKey != "" || d.RecordKind != "technology" || d.RecordKey != "Thing" ||
		string(d.Constraints) != "{}" || string(d.Attributes) != "{}" || !d.Evaluated {
		t.Fatalf("%+v", d)
	}
}

func oneRow(t *testing.T, ds []merge.Detection) merge.Detection {
	t.Helper()
	if len(ds) != 1 {
		t.Fatalf("want one row, got %d: %+v", len(ds), ds)
	}
	return ds[0]
}

func TestSignalsOnTheSameLabelWithDifferentTargetsAreTwoRows(t *testing.T) {
	r := merge1(t, recs(wap("Mailer"),
		ccSignalDoc("Mailer#aaa", `{"technology":"Mailer","record_types":["TXT"],"labels":["_mailer"],"targets":["a.example"],"target_hosts":[],"service_type":"","confidence":0.9}`),
		ccSignalDoc("Mailer#bbb", `{"technology":"Mailer","record_types":["TXT"],"labels":["_mailer"],"targets":["b.example"],"target_hosts":[],"service_type":"","confidence":0.9}`)), merge.Known{})
	rows := detectionsOf(r, "dns_label")
	if len(rows) != 2 || rows[0].Fingerprint() == rows[1].Fingerprint() {
		t.Fatalf("%+v", rows)
	}
}

func TestASignalWithThreeLabelsIsThreeRows(t *testing.T) {
	r := merge1(t, recs(wap("Mailer"),
		ccSignalDoc("Mailer#aaa", `{"technology":"Mailer","record_types":["TXT","CNAME"],"labels":["_a","_b","_c"],"targets":[],"target_hosts":["h.example"],"service_type":"email","confidence":0.6}`)), merge.Known{})
	rows := detectionsOf(r, "dns_label")
	if len(rows) != 3 {
		t.Fatalf("%+v", rows)
	}
	d := rows[0]
	if d.Pattern != "_a" || d.Subject != "CNAME,TXT" || d.Source != "companycollect" || !d.Evaluated || d.Confidence == nil || *d.Confidence != 0.6 ||
		string(d.Constraints) != `{"target_hosts":["h.example"]}` || string(d.Attributes) != `{"service_type":"email"}` ||
		d.RecordKind != "dns_signal" || d.RecordKey != "Mailer#aaa" || d.ProductKey != "mailer" {
		t.Fatalf("%+v", d)
	}
	p := only(t, r.Products)
	if !slices.Contains(p.Records, merge.SourceRef{Source: "companycollect", Kind: "dns_signal", Key: "Mailer#aaa"}) {
		t.Fatalf("records %+v", p.Records)
	}
}

func TestProbeRulesOnTheSameLabelWithDifferentKindOrRecordTypeAreApart(t *testing.T) {
	r := merge1(t, recs(regDoc("acme", svc("acme.mail", "Acme",
		probeRule("subdomain", "send", ""), probeRule("record", "send", "TXT"), probeRule("record", "send", "CNAME"),
		removed(probeRule("record", "send", "MX"))))), merge.Known{})
	rows := detectionsOf(r, "probe")
	if len(rows) != 3 {
		t.Fatalf("%+v", rows)
	}
	cons := map[string]bool{}
	for _, d := range rows {
		if d.Subject != "send" || d.Pattern != "" || !d.Evaluated || d.ServiceKey != "acme.mail" || !strings.Contains(string(d.Attributes), `"purpose":"find it"`) {
			t.Fatalf("%+v", d)
		}
		cons[string(d.Constraints)] = true
	}
	for _, want := range []string{`{"kind":"subdomain"}`, `{"kind":"record","record_type":"TXT"}`, `{"kind":"record","record_type":"CNAME"}`} {
		if !cons[want] {
			t.Errorf("no row with %s in %v", want, cons)
		}
	}
}

func TestARegistryRuleOfEachKindMapsAsTheTableSays(t *testing.T) {
	dns := dnsRule("TXT", "value", "exact", "v=acme")
	dns.CaseSensitive, dns.Priority, dns.Note, dns.SourceURL, dns.Source = true, 5, "n", "https://u.example", "docs"
	h := httpRule("header", "Server", "regex", "acme")
	h.PathScope, h.CaseSensitive, h.Priority = "/x", true, 2
	s := svc("acme.mail", "Acme", dns, h, httpRule("body", "", "contains", "acme"),
		registry.PTRRule{MatcherType: "suffix", Pattern: ".acme.net", Confidence: 0.5},
		registry.EnvFromRule{MatcherType: "suffix", Pattern: "bounce.acme.net", Confidence: 0.5},
		registry.ASN{ASN: 64500, Confidence: 0.4},
		registry.CertificateIdentity{IdentityType: "san", IdentityValue: "*.acme.net", Confidence: 0.3},
		registry.BannerRule{Protocol: "smtp", Pattern: "^220 acme", Confidence: 0.2, Priority: 4},
		removed(registry.ASN{ASN: 1}))
	r := merge1(t, recs(regDoc("acme", s)), merge.Known{})
	got := map[string]merge.Detection{}
	for _, d := range r.Detections {
		got[d.Method+"|"+d.Subject] = d
	}
	check := func(key, matcher, pattern, constraints, attrs string) {
		t.Helper()
		d, ok := got[key]
		if !ok {
			t.Fatalf("no row %s in %+v", key, r.Detections)
		}
		if d.MatcherType != matcher || d.Pattern != pattern || string(d.Constraints) != constraints || string(d.Attributes) != attrs ||
			d.ServiceKey != "acme.mail" || d.Source != "registry" || !d.Evaluated || d.RecordKind != "provider" || d.RecordKey != "acme" || d.Confidence == nil {
			t.Errorf("%s: %+v", key, d)
		}
	}
	check("dns_record|TXT/value", "exact", "v=acme", `{"case_sensitive":true}`, `{"note":"n","priority":5,"source":"docs","source_url":"https://u.example"}`)
	check("http|header:Server", "regex", "acme", `{"case_sensitive":true,"path_scope":"/x"}`, `{"priority":2}`)
	check("http|body", "contains", "acme", `{}`, `{}`)
	check("ptr|", "suffix", ".acme.net", `{}`, `{}`)
	check("envelope_from|", "suffix", "bounce.acme.net", `{}`, `{}`)
	check("asn|", "", "AS64500", `{}`, `{}`)
	check("certificate|san", "", "*.acme.net", `{}`, `{}`)
	check("mail_banner|smtp", "", "^220 acme", `{}`, `{"priority":4}`)
	if len(r.Detections) != 8 {
		t.Errorf("%d rows", len(r.Detections))
	}
	if !strings.Contains(got["asn|"].Raw, `"asn":64500`) {
		t.Errorf("raw %s", got["asn|"].Raw)
	}
}

func TestAGreetingPatternIsOnItsFilesProductWithSubjectSMTP(t *testing.T) {
	r := merge1(t, recs(ppFile("postfix-file", map[string]any{"name": "Postfix", "banner_patterns": []string{"^220 .* ESMTP Postfix"}})), merge.Known{})
	d := oneRow(t, r.Detections)
	if d.Method != "mail_banner" || d.Subject != "smtp" || d.Pattern != "^220 .* ESMTP Postfix" || d.Raw != d.Pattern || d.Source != "local" ||
		d.ProductKey != "postfix" || d.RecordKind != "product" || d.RecordKey != "postfix-file" || !d.Evaluated {
		t.Fatalf("%+v", d)
	}
}

func TestAnHTMLPatternHasItsVersionCaptureSplitOff(t *testing.T) {
	r := merge1(t, recs(wap("Widget"), ppPatterns("Widget", `<x-widget v([\d.]+)\;version:\1\;confidence:50`, "<plain>")), merge.Known{})
	rows := detectionsOf(r, "html")
	if len(rows) != 2 {
		t.Fatalf("%+v", rows)
	}
	var d merge.Detection
	for _, x := range rows {
		if x.VersionCapture != "" {
			d = x
		}
	}
	if d.Pattern != `<x-widget v([\d.]+)` || d.VersionCapture != `\1` || d.Confidence == nil || *d.Confidence != 0.5 ||
		d.Raw != `<x-widget v([\d.]+)\;version:\1\;confidence:50` || d.Source != "local" || d.RecordKind != "product" || d.RecordKey != "widget-html" {
		t.Fatalf("%+v", d)
	}
}

func TestARuleKindTheParserDidNotUnderstandIsReported(t *testing.T) {
	r := merge1(t, recs(wapDoc("Zed", `{"headers":{"A":1},"html":"ok"}`), wapDoc("Abe", `{"js":5}`)), merge.Known{})
	if !slices.Equal(r.Report.RulesNotUnderstood, []string{"Abe: js", "Zed: headers"}) {
		t.Fatalf("%v", r.Report.RulesNotUnderstood)
	}
	if len(detectionsOf(r, "html")) != 1 {
		t.Fatalf("%+v", r.Detections)
	}
}

func TestTheFingerprintIsTheSameInASecondMerge(t *testing.T) {
	build := func() merge.Result {
		return merge1(t, recs(wapDoc("Thing", `{"headers":{"X-Thing":"yes"}}`),
			regDoc("acme", svc("acme.mail", "Acme", dnsRule("MX", "target", "suffix", "acme.net")))), merge.Known{})
	}
	a, b := build(), build()
	if len(a.Detections) != 2 {
		t.Fatalf("%+v", a.Detections)
	}
	for i := range a.Detections {
		fa, fb := a.Detections[i].Fingerprint(), b.Detections[i].Fingerprint()
		if fa != fb || len(fa) != 64 {
			t.Errorf("%q vs %q", fa, fb)
		}
	}
	// the constraints are canonical: key order and spacing do not matter, empty is {}
	d := merge.Detection{ProductKey: "p", Method: "m"}
	e := d
	e.Constraints = json.RawMessage("{}")
	if d.Fingerprint() != e.Fingerprint() {
		t.Error("nil and {} differ")
	}
	d.Constraints = json.RawMessage(`{"b": 1, "a": [2]}`)
	e.Constraints = json.RawMessage(`{"a":[2],"b":1}`)
	if d.Fingerprint() != e.Fingerprint() {
		t.Error("key order matters")
	}
}

func TestDetectionsAreSortedByProductMethodSubjectPattern(t *testing.T) {
	r := merge1(t, recs(wapDoc("Zed", `{"html":["b","a"]}`), wapDoc("Abe", `{"html":"z","headers":{"X":"y"}}`)), merge.Known{})
	var order []string
	for _, d := range r.Detections {
		order = append(order, d.ProductKey+"/"+d.Method+"/"+d.Pattern)
	}
	if !slices.Equal(order, []string{"abe/headers/y", "abe/html/z", "zed/html/a", "zed/html/b"}) {
		t.Fatalf("%v", order)
	}
}

func TestARuleWithoutAProductMakesNoRowAndIsReported(t *testing.T) {
	sig := func(tech, labels string) string {
		return `{"technology":"` + tech + `","record_types":["TXT"],"labels":` + labels + `,"targets":[],"target_hosts":[],"service_type":"","confidence":0.5}`
	}
	r, err := merge.Merge(recs(wap("Ok"),
		ccSignalDoc("Ghost#1", sig("", `["_x"]`)),
		ccSignalDoc("Ghost#1", sig("", `["_x"]`)),
		ccSignalDoc("Bare#2", sig("Bare", `[]`))), merge.Known{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Detections) != 0 {
		t.Fatalf("%+v", r.Detections)
	}
	want := []string{`companycollect dns_signal "Bare#2"`, `companycollect dns_signal "Ghost#1"`}
	if !slices.Equal(r.Report.RulesWithoutProduct, want) {
		t.Fatalf("%q", r.Report.RulesWithoutProduct)
	}
}

func TestASignalGetsRowsEvenWhenNoOtherSourceNamesItsTechnology(t *testing.T) {
	r := merge1(t, recs(ccSignalDoc("Lone#1", `{"technology":"Lone","record_types":["TXT"],"labels":["_l"],"targets":[],"target_hosts":[],"service_type":"","confidence":0.5}`)), merge.Known{})
	d := oneRow(t, r.Detections)
	if d.ProductKey != "lone" || len(r.Report.RulesWithoutProduct) != 0 {
		t.Fatalf("%+v %v", d, r.Report.RulesWithoutProduct)
	}
}

func TestRecordTypesAreSortedAndDeduplicatedInTheSubject(t *testing.T) {
	sig := func(types string) string {
		return `{"technology":"Mailer","record_types":` + types + `,"labels":["_a"],"targets":[],"target_hosts":[],"service_type":"","confidence":0.6}`
	}
	r := merge1(t, recs(wap("Mailer"), ccSignalDoc("Mailer#1", sig(`["TXT","CNAME","TXT"]`)), ccSignalDoc("Mailer#2", sig(`["CNAME","TXT"]`))), merge.Known{})
	d := oneRow(t, r.Detections)
	if d.Subject != "CNAME,TXT" {
		t.Fatalf("%+v", d)
	}
}

func TestAMissingRuleIsKeptAndARemovedOneIsDropped(t *testing.T) {
	missing := dnsRule("MX", "target", "suffix", "keep.net")
	missing.Status = "missing"
	r := merge1(t, recs(regDoc("acme", svc("acme.mail", "Acme", missing, removed(dnsRule("MX", "target", "suffix", "drop.net"))))), merge.Known{})
	if d := oneRow(t, r.Detections); d.Pattern != "keep.net" {
		t.Fatalf("%+v", d)
	}
}

func TestANullConstraintCountsAsEmpty(t *testing.T) {
	d := merge.Detection{ProductKey: "p", Method: "m"}
	e := d
	e.Constraints = json.RawMessage("null")
	if d.Fingerprint() != e.Fingerprint() {
		t.Error("null and nil differ")
	}
}

func TestTheHeaderAndGeneratorPatternsAreEvaluatedRowsOfTheirOwnMethods(t *testing.T) {
	r := merge1(t, recs(ppFile("cms", map[string]any{"name": "Cms",
		"server_patterns":     []string{"^Cms/"},
		"powered_by_patterns": []string{"Cms"},
		"generator_patterns":  []string{"^Cms ([\\d.]+)"}})), merge.Known{})
	want := map[string]string{"server_regex": "Server", "powered_by_regex": "X-Powered-By", "generator_regex": "generator"}
	if len(r.Detections) != 3 {
		t.Fatalf("%d rows", len(r.Detections))
	}
	for _, d := range r.Detections {
		if s, ok := want[d.Method]; !ok || d.Subject != s || !d.Evaluated || d.Source != "local" || d.Raw != d.Pattern || d.RecordKey != "cms" {
			t.Errorf("%+v", d)
		}
	}
}
