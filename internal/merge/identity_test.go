package merge_test

import (
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

func TestExactNamesAreOneProduct(t *testing.T) {
	r := merge1(t, recs(wap("Nginx"), cc("Nginx"), reg("f5", "f5.nginx", "Nginx", "NGINX hosting")), merge.Known{})
	p := only(t, r.Products)
	if p.Key != "nginx" || p.IdentityKey != "norm:nginx" || p.NameFrom != "product" || len(p.Services) != 1 ||
		!slices.Equal(p.Sources, []string{"companycollect", "registry", "wappalyzer"}) {
		t.Fatalf("%+v", p)
	}
}

func TestNormalisedJoinAcrossSources(t *testing.T) {
	r := merge1(t, recs(wap("Sendgrid"), reg("twilio", "twilio.sendgrid", "SendGrid", "SendGrid")), merge.Known{})
	p := only(t, r.Products)
	if p.Name != "Sendgrid" || p.Key != "sendgrid" || len(r.Report.JoinedByNormalisedName) != 1 {
		t.Fatalf("%+v %+v", p, r.Report)
	}
}

func TestACollisionInsideOneSourceStaysTwoProducts(t *testing.T) {
	r := merge1(t, recs(wap("FastSpring", "Fastspring"), cc("fastspring")), merge.Known{})
	got := keys(r)
	if len(r.Products) != 3 || got["FastSpring"] != "fastspring" || got["Fastspring"] != "fastspring-2" || got["fastspring"] != "fastspring-3" ||
		identity(r, "FastSpring") != "exact:FastSpring" {
		t.Fatalf("%v", got)
	}
}

func TestAServiceWithoutATechnologyNeverJoinsByItsDisplayName(t *testing.T) {
	in := recs(wap("Titan"), reg("titan", "titan.sending", "", "Titan"))
	first := merge1(t, in, merge.Known{})
	if len(first.Products) != 2 || keys(first)["Titan"] != "titan" || keyOfService(first, "titan.sending") != "titan-sending" ||
		first.Report.ServiceNamed[0].SameNameAs != "titan" {
		t.Fatalf("%+v", first.Products)
	}
	second := merge1(t, in, known(first)) // the second merge: two rows carried the name "Titan"
	if keys(second)["Titan"] != "titan" || keyOfService(second, "titan.sending") != "titan-sending" || len(second.Report.IdentityChanged) != 0 {
		t.Fatalf("%+v", second.Products)
	}
	// and when the product arrives later
	alone := merge1(t, recs(reg("titan", "titan.sending", "", "Titan")), merge.Known{})
	later := merge1(t, in, known(alone))
	if keyOfService(later, "titan.sending") != "titan-sending" || keys(later)["Titan"] != "titan" {
		t.Fatalf("%+v", later.Products)
	}
}

// rich is an input with every kind of candidate: a cross-source join, a collision, a
// service-named product, a service under a product, a DNS signal, an HTML pattern and a
// PulsarProtect file.
func rich() map[string][]source.Record {
	return recs(
		wap("Nginx", "Sendgrid", "FastSpring", "Fastspring", "Titan", "Apache HTTP Server"),
		cc("Nginx", "fastspring"), ccSignal("Mailgun"),
		reg("twilio", "twilio.sendgrid", "SendGrid", "SendGrid"),
		reg("titan", "titan.sending", "", "Titan"),
		reg("f5", "f5.nginx", "Nginx", "NGINX hosting"),
		pp("apache-httpd", "Apache HTTP Server"), ppPattern("Widgetly"),
	)
}

type keyIdentity struct{ Key, IdentityKey, Name string }

func keyIdentities(r merge.Result) []keyIdentity {
	var out []keyIdentity
	for _, p := range r.Products {
		out = append(out, keyIdentity{p.Key, p.IdentityKey, p.Name})
	}
	return out
}

func TestASecondMergeOfTheSameRecordsKeepsEveryKeyAndIdentity(t *testing.T) {
	first := merge1(t, rich(), merge.Known{})
	want := []keyIdentity{
		{"apache-http-server", "norm:apache http server", "Apache HTTP Server"},
		{"fastspring", "exact:FastSpring", "FastSpring"},
		{"fastspring-2", "exact:Fastspring", "Fastspring"},
		{"fastspring-3", "exact:fastspring", "fastspring"},
		{"mailgun", "norm:mailgun", "Mailgun"},
		{"nginx", "norm:nginx", "Nginx"},
		{"sendgrid", "norm:sendgrid", "Sendgrid"},
		{"titan", "norm:titan", "Titan"},
		{"titan-sending", "service:titan.sending", "Titan"},
		{"widgetly", "norm:widgetly", "Widgetly"},
	}
	if got := keyIdentities(first); !reflect.DeepEqual(got, want) {
		t.Fatalf("first merge:\n got %v\nwant %v", got, want)
	}
	if len(first.Report.New) != len(want) {
		t.Fatalf("first merge New: %v", first.Report.New)
	}
	second := merge1(t, rich(), known(first))
	if got := keyIdentities(second); !reflect.DeepEqual(got, want) {
		t.Fatalf("second merge:\n got %v\nwant %v", got, want)
	}
	if len(second.Report.New) != 0 || len(second.Report.Retired) != 0 || len(second.Report.IdentityChanged) != 0 || len(second.Report.NumberedKeys) != 0 {
		t.Fatalf("second merge report: %+v", second.Report)
	}
}

func TestTheWinningSpellingFlips(t *testing.T) {
	t.Run("the registry keeps the other spelling", func(t *testing.T) {
		first := merge1(t, recs(wap("Sendgrid"), reg("twilio", "twilio.sendgrid", "SendGrid", "SendGrid")), merge.Known{})
		second := merge1(t, recs(wap("SendGrid"), reg("twilio", "twilio.sendgrid", "SendGrid", "SendGrid")), known(first))
		p := only(t, second.Products)
		if p.Key != "sendgrid" || p.IdentityKey != "norm:sendgrid" || p.Name != "SendGrid" || len(second.Report.New) != 0 || len(second.Report.Retired) != 0 {
			t.Fatalf("%+v %+v", p, second.Report)
		}
	})
	t.Run("no row carried the new spelling", func(t *testing.T) {
		first := merge1(t, recs(wap("Sendgrid")), merge.Known{})
		second := merge1(t, recs(wap("SendGrid")), known(first))
		p := only(t, second.Products)
		if p.Key != "sendgrid" || p.IdentityKey != "norm:sendgrid" || p.Name != "SendGrid" || len(second.Report.New) != 0 || len(second.Report.Retired) != 0 {
			t.Fatalf("%+v %+v", p, second.Report)
		}
	})
}

func TestACollisionAppears(t *testing.T) {
	k := merge.Known{Products: []merge.KnownProduct{{Key: "sendgrid", IdentityKey: "norm:sendgrid", Name: "SendGrid", Names: []string{"SendGrid"}}}}
	r := merge1(t, recs(wap("SendGrid", "Sendgrid")), k)
	got := keys(r)
	if got["SendGrid"] != "sendgrid" || identity(r, "SendGrid") != "exact:SendGrid" ||
		got["Sendgrid"] != "sendgrid-2" || identity(r, "Sendgrid") != "exact:Sendgrid" {
		t.Fatalf("%v %+v", got, r.Products)
	}
	rep := r.Report
	if !slices.Equal(noteKeys(rep.IdentityChanged), []string{"sendgrid"}) || !slices.Equal(noteKeys(rep.New), []string{"sendgrid-2"}) ||
		!slices.Equal(noteKeys(rep.NumberedKeys), []string{"sendgrid-2"}) || len(rep.Retired) != 0 {
		t.Fatalf("%+v", rep)
	}
}

func TestACollisionGoes(t *testing.T) {
	k := merge.Known{Products: []merge.KnownProduct{
		{Key: "fastspring", IdentityKey: "exact:FastSpring", Name: "FastSpring", Names: []string{"FastSpring"}},
		{Key: "fastspring-2", IdentityKey: "exact:Fastspring", Name: "Fastspring", Names: []string{"Fastspring"}},
	}}
	r := merge1(t, recs(wap("FastSpring")), k)
	p := only(t, r.Products)
	if p.Key != "fastspring" || p.IdentityKey != "norm:fastspring" {
		t.Fatalf("%+v", p)
	}
	if !slices.Equal(noteKeys(r.Report.Retired), []string{"fastspring-2"}) || !slices.Equal(noteKeys(r.Report.IdentityChanged), []string{"fastspring"}) ||
		len(r.Report.New) != 0 {
		t.Fatalf("%+v", r.Report)
	}
}

func TestTheSameExactNameInTwoSourcesOneDropsIt(t *testing.T) {
	first := merge1(t, recs(wap("Nginx"), cc("Nginx")), merge.Known{})
	second := merge1(t, recs(cc("Nginx")), known(first))
	p := only(t, second.Products)
	if p.Key != "nginx" || p.IdentityKey != "norm:nginx" || !slices.Equal(p.Sources, []string{"companycollect"}) ||
		len(second.Report.New) != 0 || len(second.Report.Retired) != 0 || len(second.Report.IdentityChanged) != 0 {
		t.Fatalf("%+v %+v", p, second.Report)
	}
}

func TestANameLeavesAndReturnsTwoMergesLater(t *testing.T) {
	first := merge1(t, recs(wap("Alpha", "Beta")), merge.Known{})
	second := merge1(t, recs(wap("Alpha")), known(first))
	if !slices.Equal(noteKeys(second.Report.Retired), []string{"beta"}) {
		t.Fatalf("%+v", second.Report)
	}
	k := known(second)
	k.Products = append(k.Products, merge.KnownProduct{Key: "beta", IdentityKey: "norm:beta", Name: "Beta", Names: []string{"Beta"}, Retired: true})
	third := merge1(t, recs(wap("Alpha", "Beta")), k)
	if got := keys(third); got["Beta"] != "beta" || identity(third, "Beta") != "norm:beta" || got["Alpha"] != "alpha" || identity(third, "Alpha") != "norm:alpha" ||
		len(third.Report.New) != 0 || len(third.Report.NumberedKeys) != 0 ||
		!reflect.DeepEqual(third.Report.Returned, []merge.KeyNote{{Key: "beta", Name: "Beta"}}) {
		t.Fatalf("%v %+v", got, third.Report)
	}
}

func TestANewNameWhoseSlugARetiredProductHas(t *testing.T) {
	k := merge.Known{Products: []merge.KnownProduct{{Key: "foo", IdentityKey: "norm:foo", Name: "Foo", Names: []string{"Foo"}, Retired: true}}}
	r := merge1(t, recs(wap("Foo!")), k)
	p := only(t, r.Products)
	if p.Key != "foo-2" || p.IdentityKey != "norm:foo!" || !slices.Equal(noteKeys(r.Report.NumberedKeys), []string{"foo-2"}) ||
		!slices.Equal(noteKeys(r.Report.New), []string{"foo-2"}) || len(r.Report.Retired) != 0 {
		t.Fatalf("%+v %+v", p, r.Report)
	}
}

func TestTwoRetiredRowsHoldTheSameIdentityKey(t *testing.T) {
	t.Run("the row that carried the name", func(t *testing.T) {
		k := merge.Known{Products: []merge.KnownProduct{
			{Key: "foo", IdentityKey: "norm:foo", Name: "FOO", Names: []string{"FOO"}, Retired: true},
			{Key: "foo-2", IdentityKey: "norm:foo", Name: "Foo", Names: []string{"Foo"}, Retired: true},
		}}
		r := merge1(t, recs(wap("Foo")), k)
		if p := only(t, r.Products); p.Key != "foo-2" || p.IdentityKey != "norm:foo" || len(r.Report.New) != 0 {
			t.Fatalf("%+v %+v", p, r.Report)
		}
	})
	t.Run("neither carried it: the lowest key", func(t *testing.T) {
		k := merge.Known{Products: []merge.KnownProduct{
			{Key: "foo-3", IdentityKey: "norm:foo", Name: "FOO", Names: []string{"FOO"}, Retired: true},
			{Key: "foo-2", IdentityKey: "norm:foo", Name: "fOO", Names: []string{"fOO"}, Retired: true},
		}}
		r := merge1(t, recs(wap("Foo")), k)
		if p := only(t, r.Products); p.Key != "foo-2" || p.IdentityKey != "norm:foo" || len(r.Report.New) != 0 {
			t.Fatalf("%+v %+v", p, r.Report)
		}
	})
	t.Run("a name that lost its carried row takes the retired row that carried it", func(t *testing.T) {
		// A collision appears; both names were carried by the living row, which goes to the
		// name it had. The other name lost that row and finds its own identity in two
		// retired rows; the one that carried it wins over the lower key.
		k := merge.Known{Products: []merge.KnownProduct{
			{Key: "sendgrid", IdentityKey: "norm:sendgrid", Name: "Sendgrid", Names: []string{"SendGrid", "Sendgrid"}},
			{Key: "sendgrid-2", IdentityKey: "exact:SendGrid", Name: "Other", Names: []string{"Other"}, Retired: true},
			{Key: "sendgrid-3", IdentityKey: "exact:SendGrid", Name: "Other", Names: []string{"SendGrid"}, Retired: true},
		}}
		r := merge1(t, recs(wap("SendGrid", "Sendgrid")), k)
		got := keys(r)
		if got["Sendgrid"] != "sendgrid" || got["SendGrid"] != "sendgrid-3" || len(r.Report.New) != 0 {
			t.Fatalf("%v %+v", got, r.Report)
		}
	})
}

func TestAServiceGetsATechnology(t *testing.T) {
	first := merge1(t, recs(wap("Titan"), reg("titan", "titan.sending", "", "Titan")), merge.Known{})
	second := merge1(t, recs(wap("Titan"), reg("titan", "titan.sending", "Titan", "Titan")), known(first))
	p := only(t, second.Products)
	if p.Key != "titan" || p.IdentityKey != "norm:titan" || len(p.Services) != 1 || p.Services[0].Key != "titan.sending" ||
		!slices.Equal(noteKeys(second.Report.Retired), []string{"titan-sending"}) || len(second.Report.ServiceNamed) != 0 {
		t.Fatalf("%+v %+v", p, second.Report)
	}
}

func TestADNSSignalsTechnologyNobodyElseNames(t *testing.T) {
	r := merge1(t, recs(ccSignal("Mailgun")), merge.Known{})
	p := only(t, r.Products)
	if p.Key != "mailgun" || p.IdentityKey != "norm:mailgun" || !slices.Equal(p.Sources, []string{"companycollect"}) ||
		!slices.Equal(p.Records, []merge.SourceRef{{Source: "companycollect", Kind: "dns_signal", Key: "Mailgun#0123456789ab"}}) {
		t.Fatalf("%+v", p)
	}
}

func TestAnHTMLPatternForANameNobodyElseNames(t *testing.T) {
	r := merge1(t, recs(ppPattern("Widgetly")), merge.Known{})
	p := only(t, r.Products)
	if p.Key != "widgetly" || p.IdentityKey != "norm:widgetly" || p.Name != "Widgetly" || !slices.Equal(p.Sources, []string{"pulsarprotect"}) ||
		!slices.Equal(p.Records, []merge.SourceRef{{Source: "pulsarprotect", Kind: "html_pattern", Key: "Widgetly"}}) {
		t.Fatalf("%+v", p)
	}
}

func TestAnUpstreamFallbackFileJoinsTheWappalyzerProduct(t *testing.T) {
	file := []rec{{source.PulsarProtect, source.Record{Kind: "product", Key: "apache-httpd",
		Document: json.RawMessage(`{"name":"Apache HTTP Server","upstream_fallback":true}`)}}}
	r := merge1(t, recs(wap("Apache HTTP Server"), file), merge.Known{})
	p := only(t, r.Products)
	if p.Key != "apache-http-server" || p.IdentityKey != "norm:apache http server" || p.Name != "Apache HTTP Server" ||
		!slices.Equal(p.Sources, []string{"pulsarprotect", "wappalyzer"}) ||
		!slices.Equal(p.Names, []merge.DeclaredName{{Name: "Apache HTTP Server", Source: "pulsarprotect"}, {Name: "Apache HTTP Server", Source: "wappalyzer"}}) ||
		!slices.Equal(p.Records, []merge.SourceRef{{Source: "pulsarprotect", Kind: "product", Key: "apache-httpd"}, {Source: "wappalyzer", Kind: "technology", Key: "Apache HTTP Server"}}) ||
		len(r.Report.JoinedByNormalisedName) != 0 {
		t.Fatalf("%+v %+v", p, r.Report)
	}
}

func TestReportLines(t *testing.T) {
	r := merge1(t, rich(), merge.Known{})
	rep := r.Report
	if !reflect.DeepEqual(rep.CollisionNames, [][]string{{"FastSpring", "Fastspring"}}) {
		t.Errorf("collision names: %v", rep.CollisionNames)
	}
	wantJoin := []merge.Join{{Name: "Sendgrid", Names: []merge.DeclaredName{{Name: "SendGrid", Source: "registry"}, {Name: "Sendgrid", Source: "wappalyzer"}}}}
	if !reflect.DeepEqual(rep.JoinedByNormalisedName, wantJoin) {
		t.Errorf("joins: %+v", rep.JoinedByNormalisedName)
	}
	if !reflect.DeepEqual(rep.ServiceNamed, []merge.ServiceNote{{ServiceKey: "titan.sending", Name: "Titan", SameNameAs: "titan"}}) {
		t.Errorf("service named: %+v", rep.ServiceNamed)
	}
	if !slices.Equal(noteKeys(rep.NumberedKeys), []string{"fastspring-2", "fastspring-3"}) {
		t.Errorf("numbered keys: %+v", rep.NumberedKeys)
	}
	if rep.Counts["products"] != 10 || rep.Counts["services"] != 3 {
		t.Errorf("counts: %v", rep.Counts)
	}
	nginx := r.Products[slices.IndexFunc(r.Products, func(p merge.Product) bool { return p.Key == "nginx" })]
	if !slices.Equal(nginx.Records, []merge.SourceRef{
		{Source: "companycollect", Kind: "technology", Key: "Nginx"}, {Source: "registry", Kind: "provider", Key: "f5"}, {Source: "wappalyzer", Kind: "technology", Key: "Nginx"},
	}) || len(nginx.Names) != 3 {
		t.Errorf("nginx: %+v", nginx)
	}
}

func TestTheReportsListsAreEmptyListsInJSON(t *testing.T) {
	r := merge1(t, nil, merge.Known{})
	b, err := json.Marshal(r.Report)
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"joined_by_normalised_name", "collision_names", "numbered_keys", "service_named", "identity_changed", "retired", "new",
		"returned", "duplicate_service_keys", "vendors_joined_by_name", "vendor_disagreements", "field_disagreements", "technology_on_two_providers",
		"vendor_lines_without_product", "registry_only_technologies", "protocol_marks_without_product", "unknown_vendor_keys", "unknown_categories", "vendors_joined_twice", "rules_not_understood", "rules_without_product",
		"relations_without_target", "records_not_read"} {
		if !strings.Contains(string(b), `"`+field+`":[]`) {
			t.Errorf("%s is not an empty list in %s", field, b)
		}
	}
	if !strings.Contains(string(b), `"counts":{`) {
		t.Errorf("counts missing in %s", b)
	}
}

func TestARemovedServiceIsIgnored(t *testing.T) {
	in := recs(regServices("acme",
		registry.Service{Key: "acme.old", DisplayName: "Old", Technology: "Acme Old", RemovedAt: "2026-11-01T00:00:00Z"},
		registry.Service{Key: "acme.gone", DisplayName: "Gone", RemovedAt: "2026-11-01T00:00:00Z"},
		registry.Service{Key: "acme.mail", DisplayName: "Acme Mail"},
	))
	r := merge1(t, in, merge.Known{})
	if p := only(t, r.Products); p.Key != "acme-mail" || p.NameFrom != "service" || len(p.Names) != 0 || len(p.Services) != 1 {
		t.Fatalf("%+v", p)
	}
}

func TestARecordThatCannotBeReadIsSkippedAndReported(t *testing.T) {
	in := recs(
		wapDoc("Priced", `{"pricing":"low-secret-text"}`),
		wapDoc("Catted", `{"cats":["web"]}`),
		[]rec{{source.PulsarProtect, source.Record{Kind: "product", Key: "broken", Document: json.RawMessage(`["secret-text"]`)}}},
		[]rec{{source.Wappalyzer, source.Record{Kind: "category", Key: "x", Document: json.RawMessage(`{"name":"X"}`)}}},
		[]rec{{source.Registry, source.Record{Kind: "provider", Key: "acme", Document: json.RawMessage(`{"document":"secret-text"}`)}}},
		wap("Nginx"), ccTech("Apache", map[string]any{"description": "d"}), ppFile("pp", map[string]any{"name": "Postfix"}),
	)
	r := merge1(t, in, merge.Known{})
	var got []string
	for _, n := range r.Report.RecordsNotRead {
		got = append(got, n.Source+" "+n.Kind+" "+n.Key)
		if n.Reason == "" || strings.Contains(n.Reason, "secret") || strings.Contains(n.Reason, "web") {
			t.Errorf("reason %q", n.Reason)
		}
	}
	want := []string{"pulsarprotect product broken", "registry provider acme", "wappalyzer category x", "wappalyzer technology Catted", "wappalyzer technology Priced"}
	if !slices.Equal(got, want) {
		t.Fatalf("records_not_read %v, want %v", got, want)
	}
	var names []string
	for _, p := range r.Products {
		names = append(names, p.Name)
	}
	if !slices.Equal(names, []string{"Apache", "Nginx", "Postfix"}) {
		t.Fatalf("products %v", names)
	}
	if len(r.Vendors) != 0 || len(r.Categories) != 0 {
		t.Fatalf("vendors %+v categories %+v", r.Vendors, r.Categories)
	}
}

func TestMergeIsDeterministic(t *testing.T) {
	first := merge1(t, rich(), merge.Known{})
	k := known(first)
	k.Products = append(k.Products,
		merge.KnownProduct{Key: "gone", IdentityKey: "norm:gone", Name: "Gone", Names: []string{"Gone"}},
		merge.KnownProduct{Key: "old", IdentityKey: "norm:old", Name: "Old", Names: []string{"Old"}, Retired: true},
	)
	in := rich()
	for s, rs := range recs(wap("Gone2", "gone2"), reg("acme", "acme.mail", "", "Titan"), pp("x", "Nginx"),
		ppFile("tool", map[string]any{"name": "Tool", "aliases": []string{"B", "A"}, "saas": false, "categories": []int{4, 1}}), ppMark("Tool"), ppMark("Ghost"),
		ccTech("Tool", map[string]any{"description": "d", "vendor": "acme", "cats": []int{3, 1}}),
		wapDoc("TOOL", `{"description":"e","implies":["X","Y","X"],"cats":[1,99],"cpe":"cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*"}`),
		wapCategory(1, "One", 5, 6), wapGroup(5, "G"), ccCategory(3, "Three"), ccCategory(1, "Uno"),
		ccVendor("acme", map[string]any{"name": "Acme", "cpe_vendors": []string{"acme"}}), provider("acmeinc", "Acme Inc", []string{"Acme"}, registry.Service{Key: "acmeinc.x", DisplayName: "X", Technology: "Tool"}),
		wapDoc("Rooter", `{"headers":{"X-Rooter":"a"},"html":["<tool>","<tool>"],"dns":{"TXT":"x"},"js":3}`),
		ppFile("mta", map[string]any{"name": "Mta", "banner_patterns": []string{"^220 mta"}}), ppPatterns("Tool", `<t\;version:\1`),
		ccSignalDoc("Tool#1", `{"technology":"Tool","record_types":["TXT","A"],"labels":["_b","_a"],"targets":["z"],"target_hosts":[],"service_type":"s","confidence":0.5}`),
		regDoc("rr", svc("rr.s", "RR", dnsRule("MX", "target", "suffix", "rr.net"), probeRule("record", "p", "TXT"))),
		ccVendor("acme2", map[string]any{"name": "acme inc"}), ccLine("Tool", "acme2"), ccLine("Nobody", "acme"), ccLine("Gone2", "nonesuch"),
		provider("p1", "P1", nil, registry.Service{Key: "p1.s", DisplayName: "S", Technology: "Twice"}),
		provider("p2", "P2", nil, registry.Service{Key: "p2.s", DisplayName: "S2", Technology: "Twice"})) {
		in[s] = append(in[s], rs...)
	}
	want := merge1(t, in, k)
	for seed := range uint64(20) {
		rnd := rand.New(rand.NewPCG(seed, 7))
		shuffled := map[string][]source.Record{}
		for s, rs := range in {
			rs = slices.Clone(rs)
			rnd.Shuffle(len(rs), func(i, j int) { rs[i], rs[j] = rs[j], rs[i] })
			shuffled[s] = rs
		}
		ks := merge.Known{Products: slices.Clone(k.Products)}
		rnd.Shuffle(len(ks.Products), func(i, j int) { ks.Products[i], ks.Products[j] = ks.Products[j], ks.Products[i] })
		if got := merge1(t, shuffled, ks); !reflect.DeepEqual(got, want) {
			t.Fatalf("seed %d: the result differs\n got %+v\nwant %+v", seed, got, want)
		}
	}
}

func TestALivingRowComesBeforeARetiredOneThatCarriedTheName(t *testing.T) {
	k := merge.Known{Products: []merge.KnownProduct{
		{Key: "sendgrid", IdentityKey: "norm:sendgrid", Name: "SendGrid", Names: []string{"SendGrid", "Sendgrid"}},
		{Key: "sendgrid-2", IdentityKey: "exact:Sendgrid", Name: "Sendgrid", Names: []string{"Sendgrid"}, Retired: true},
	}}
	r := merge1(t, recs(wap("Sendgrid")), k)
	p := only(t, r.Products)
	if p.Key != "sendgrid" || p.IdentityKey != "norm:sendgrid" || len(r.Report.Retired) != 0 || len(r.Report.New) != 0 || len(r.Report.Returned) != 0 {
		t.Fatalf("%+v %+v", p, r.Report)
	}
}

func TestACollisionEpisodeNeverMovesALivingProductToAnOldKey(t *testing.T) {
	steps := []map[string][]source.Record{
		recs(wap("Sendgrid"), reg("twilio", "twilio.sendgrid", "Sendgrid", "SendGrid"), cc("SendGrid")),             // one product
		recs(wap("Sendgrid", "SendGrid"), reg("twilio", "twilio.sendgrid", "Sendgrid", "SendGrid"), cc("SendGrid")), // a collision appears
		recs(wap("SendGrid"), reg("twilio", "twilio.sendgrid", "Sendgrid", "SendGrid"), cc("SendGrid")),             // it goes
		recs(wap("SendGrid"), reg("twilio", "twilio.sendgrid", "Sendgrid", "SendGrid"), cc("Sendgrid")),             // the winning spelling becomes Sendgrid
	}
	// per merge: the key of the product holding twilio.sendgrid, the living keys, the retired keys
	want := []struct {
		service      string
		living, gone []string
	}{
		{"sendgrid", []string{"sendgrid"}, []string{}},
		{"sendgrid-2", []string{"sendgrid", "sendgrid-2"}, []string{}}, // SendGrid keeps the row, Sendgrid is new
		{"sendgrid", []string{"sendgrid"}, []string{"sendgrid-2"}},     // the collision goes: the name that is left keeps its row
		{"sendgrid", []string{"sendgrid"}, []string{}},                 // the living row stays; the retired one stays retired
	}
	var k merge.Known
	for i, in := range steps {
		r := merge1(t, in, k)
		var living []string
		for _, p := range r.Products {
			living = append(living, p.Key)
		}
		if got := keyOfService(r, "twilio.sendgrid"); got != want[i].service || !slices.Equal(living, want[i].living) ||
			!slices.Equal(noteKeys(r.Report.Retired), want[i].gone) || len(r.Report.Returned) != 0 {
			t.Fatalf("merge %d: twilio.sendgrid under %q, living %v, report %+v; want %+v", i+1, got, living, r.Report, want[i])
		}
		k = carry(k, r)
	}
}

func TestACollisionVariantKeepsTheLivingRow(t *testing.T) {
	k := merge.Known{Products: []merge.KnownProduct{
		{Key: "fastspring", IdentityKey: "norm:fastspring", Name: "FastSpring", Names: []string{"FastSpring"}},
		{Key: "fastspring-2", IdentityKey: "exact:Fastspring", Name: "Fastspring", Names: []string{"Fastspring"}, Retired: true},
	}}
	r := merge1(t, recs(wap("FastSpring"), cc("Fastspring")), k)
	p := only(t, r.Products)
	if p.Key != "fastspring" || p.IdentityKey != "norm:fastspring" || len(r.Report.Returned) != 0 || len(r.Report.Retired) != 0 || len(r.Report.New) != 0 {
		t.Fatalf("%+v %+v", p, r.Report)
	}
}

func TestAServiceKeyTwoProvidersListIsReported(t *testing.T) {
	in := recs(
		reg("zeta", "shared.mail", "", "Zeta Mail"),
		reg("alpha", "shared.mail", "", "Alpha Mail"),
		reg("mid", "shared.mail", "", "Mid Mail"),
	)
	r := merge1(t, in, merge.Known{})
	p := only(t, r.Products)
	if p.Name != "Alpha Mail" || !slices.Equal(p.Records, []merge.SourceRef{{Source: "registry", Kind: "provider", Key: "alpha"}}) {
		t.Fatalf("%+v", p)
	}
	want := []merge.ServiceDuplicate{{ServiceKey: "shared.mail", Kept: "alpha", Dropped: []string{"mid", "zeta"}}}
	if !reflect.DeepEqual(r.Report.DuplicateServiceKeys, want) {
		t.Fatalf("%+v", r.Report.DuplicateServiceKeys)
	}
}

func TestAServiceKeyOneProviderListsTwiceIsReported(t *testing.T) {
	in := recs(regServices("acme",
		registry.Service{Key: "acme.mail", DisplayName: "Second", Technology: "Zed"},
		registry.Service{Key: "acme.mail", DisplayName: "First"},
	), regServices("beta", registry.Service{Key: "beta.mail", DisplayName: "Beta Mail"}))
	r := merge1(t, in, merge.Known{})
	if keyOfService(r, "acme.mail") != "zed" || len(r.Products) != 2 {
		t.Fatalf("the first in document order is kept: %+v", r.Products)
	}
	want := []merge.ServiceDuplicate{{ServiceKey: "acme.mail", Kept: "acme", Dropped: []string{"acme"}}}
	if !reflect.DeepEqual(r.Report.DuplicateServiceKeys, want) {
		t.Fatalf("%+v", r.Report.DuplicateServiceKeys)
	}
}
