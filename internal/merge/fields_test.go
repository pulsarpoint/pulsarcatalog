package merge_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
)

func TestFieldsComeFromTheFirstSourceThatSetsThem(t *testing.T) {
	in := recs(
		ppFile("tool", map[string]any{"name": "Tool", "description": "from pp"}),
		ccTech("Tool", map[string]any{"description": "from cc", "website": "https://cc.example"}),
		wapDoc("Tool", `{"description":"from wap","website":"https://wap.example","saas":true,"oss":false,"pricing":["free","poa"],"icon":"tool.svg","cats":[9,1],"cpe":"cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*"}`),
	)
	r := merge1(t, in, merge.Known{})
	p := only(t, r.Products)
	if p.Description != "from pp" || p.Website != "https://cc.example" || p.SaaS == nil || !*p.SaaS || p.OSS == nil || *p.OSS ||
		!slices.Equal(p.Pricing, []string{"free", "poa"}) || p.Icon != "tool.svg" || p.CPEVendor != "acme" || p.CPEProduct != "tool" {
		t.Fatalf("%+v", p)
	}
	if got := fieldValues(p, "description"); !slices.Equal(got, []string{"pulsarprotect=from pp*", "companycollect=from cc", "wappalyzer=from wap"}) {
		t.Errorf("description: %v", got)
	}
	if got := fieldValues(p, "website"); !slices.Equal(got, []string{"companycollect=https://cc.example*", "wappalyzer=https://wap.example"}) {
		t.Errorf("website: %v", got)
	}
	if got := fieldValues(p, "pricing"); !slices.Equal(got, []string{"wappalyzer=free,poa*"}) {
		t.Errorf("pricing: %v", got)
	}
	if got := fieldValues(p, "cpe"); !slices.Equal(got, []string{"wappalyzer=acme:tool*"}) {
		t.Errorf("cpe: %v", got)
	}
	// the order of the fields, and one disagreement per field with more than one value
	var order []string
	for _, f := range p.Fields {
		if len(order) == 0 || order[len(order)-1] != f.Field {
			order = append(order, f.Field)
		}
	}
	if !slices.Equal(order, []string{"description", "website", "saas", "oss", "pricing", "cpe", "icon", "categories"}) {
		t.Errorf("field order: %v", order)
	}
	var dis []string
	for _, d := range r.Report.FieldDisagreements {
		if d.Key != p.Key {
			t.Errorf("key: %+v", d)
		}
		dis = append(dis, d.Field)
	}
	if !slices.Equal(dis, []string{"description", "website"}) {
		t.Errorf("disagreements: %v", dis)
	}
}

func TestAnUnsetBooleanIsNoValue(t *testing.T) {
	in := recs(
		ppFile("tool", map[string]any{"name": "Tool", "upstream_fallback": true}),
		wapDoc("Tool", `{"saas":true}`))
	p := only(t, merge1(t, in, merge.Known{}).Products)
	if p.SaaS == nil || !*p.SaaS || !slices.Equal(fieldValues(p, "saas"), []string{"wappalyzer=true*"}) {
		t.Fatalf("%+v", p.Fields)
	}
	if p.OSS != nil {
		t.Errorf("oss: %v", *p.OSS)
	}
}

func TestAnEmptyOrHalfSetValueIsNotSet(t *testing.T) {
	in := recs(
		ppFile("tool", map[string]any{"name": "Tool", "description": "  ", "cpe_vendor": "acme", "categories": []int{}}),
		wapDoc("Tool", `{"description":"real","cpe":"cpe:2.3:a:acme:tool:*:*:*:*:*:*:*:*"}`))
	r := merge1(t, in, merge.Known{})
	p := only(t, r.Products)
	if p.Description != "real" || len(fieldValues(p, "description")) != 1 || len(fieldValues(p, "cpe")) != 1 || len(r.Report.FieldDisagreements) != 0 {
		t.Fatalf("%+v %+v", p.Fields, r.Report.FieldDisagreements)
	}
}

func TestProtocolIsSetByAMarkWithTheProductsName(t *testing.T) {
	r := merge1(t, recs(ccSignal("IMAP"), ppMark("IMAP"), ccSignal("SMTP")), merge.Known{})
	if !productNamed(t, r, "IMAP").Protocol || productNamed(t, r, "SMTP").Protocol {
		t.Fatalf("%+v", r.Products)
	}
	if !slices.Contains(productNamed(t, r, "IMAP").Records, merge.SourceRef{Source: "pulsarprotect", Kind: "protocol_mark", Key: "IMAP"}) {
		t.Errorf("the mark is not a contributing record")
	}
	if len(r.Report.ProtocolMarksWithoutProduct) != 0 {
		t.Errorf("%+v", r.Report.ProtocolMarksWithoutProduct)
	}
}

func TestCategoriesOfBothSourcesAndTheirGroups(t *testing.T) {
	in := recs(
		wapCategory(1, "CMS", 3, 9), wapCategory(2, "Blogs", 3), wapGroup(3, "Content"),
		ccCategory(2, "Weblogs"), ccCategory(7, "Mail"), ccCategory(1, "CMS"),
		wapDoc("Press", `{"cats":[2,1,40]}`))
	r := merge1(t, in, merge.Known{})
	want := []merge.Category{
		{ID: 1, Name: "CMS", Priority: 1, Source: "companycollect"},
		{ID: 2, Name: "Weblogs", Priority: 1, Source: "companycollect"},
		{ID: 7, Name: "Mail", Priority: 1, Source: "companycollect"},
	}
	if !slices.EqualFunc(r.Categories, want, func(a, b merge.Category) bool {
		return a.ID == b.ID && a.Name == b.Name && a.Priority == b.Priority && a.Source == b.Source && len(a.Groups) == 0
	}) {
		t.Fatalf("%+v", r.Categories)
	}
	var clashes []string // wappalyzer's priority is 2 and companycollect's 1: every id both have clashes on it
	for _, d := range r.Report.FieldDisagreements {
		if d.Values[0].Source != "companycollect" || !d.Values[0].Wins || d.Values[1].Source != "wappalyzer" {
			t.Errorf("%+v", d)
		}
		clashes = append(clashes, d.Key+"/"+d.Field)
	}
	if !slices.Equal(clashes, []string{"category:1/priority", "category:2/name", "category:2/priority"}) {
		t.Errorf("%v", clashes)
	}
	p := only(t, r.Products)
	if !slices.Equal(p.Categories, []int{1, 2, 40}) || !slices.Equal(r.Report.UnknownCategories, []merge.KeyNote{{Key: "40", Name: "Press"}}) {
		t.Errorf("%+v %+v", p.Categories, r.Report.UnknownCategories)
	}
	// a different priority is a clash too, reported under its own field
	pr := merge1(t, recs(wapCategory(1, "CMS"), raw("companycollect", "category", "1", map[string]any{"name": "CMS", "priority": 9})), merge.Known{})
	if len(pr.Report.FieldDisagreements) != 1 || pr.Report.FieldDisagreements[0].Field != "priority" || pr.Report.FieldDisagreements[0].Values[0].Value != "9" ||
		pr.Categories[0].Priority != 9 {
		t.Errorf("%+v", pr.Report.FieldDisagreements)
	}
	// without companycollect's, Wappalyzer's categories carry the names of their groups
	only1 := merge1(t, recs(wapCategory(1, "CMS", 3, 9), wapGroup(3, "Content")), merge.Known{})
	if len(only1.Categories) != 1 || !slices.Equal(only1.Categories[0].Groups, []string{"Content", "9"}) || only1.Categories[0].Source != "wappalyzer" || only1.Categories[0].Priority != 2 {
		t.Errorf("%+v", only1.Categories)
	}
}

func TestAliasesAndRelations(t *testing.T) {
	in := recs(
		ppFile("sg", map[string]any{"name": "Sendgrid", "aliases": []string{"SG", "Sendgrid"}}),
		wapDoc("SendGrid", `{"implies":["PHP","PHP"],"requires":"Apache","excludes":"Mailgun"}`),
		reg("twilio", "twilio.sendgrid", "SENDGRID", "SendGrid"))
	p := only(t, merge1(t, in, merge.Known{}).Products)
	if p.Name != "Sendgrid" {
		t.Fatalf("name %q", p.Name)
	}
	wantAliases := []merge.Alias{{Name: "SENDGRID", Source: "registry"}, {Name: "SG", Source: "pulsarprotect"}, {Name: "SendGrid", Source: "wappalyzer"}}
	if !slices.Equal(p.Aliases, wantAliases) {
		t.Errorf("aliases: %+v", p.Aliases)
	}
	var rels []string
	for _, r := range p.Relations {
		rels = append(rels, r.Kind+":"+r.Target)
	}
	if !slices.Equal(rels, []string{"excludes:Mailgun", "implies:PHP", "requires:Apache"}) {
		t.Errorf("relations: %v", rels)
	}
}

func TestARelationTargetResolvesToTheKeyOfItsProduct(t *testing.T) {
	in := recs(
		wapDoc("WordPress", `{"implies":["PHP","Ghost\\;confidence:50"],"requiresCategory":[6,99],"excludes":"WordPress"}`),
		wap("PHP"), wapCategory(6, "Blogs"))
	r := merge1(t, in, merge.Known{})
	wp := productNamed(t, r, "WordPress")
	got := make([]string, len(wp.Relations))
	for i, rel := range wp.Relations {
		got[i] = rel.Kind + "|" + rel.Target + "|" + rel.TargetKey + "|" + rel.TargetName
	}
	want := []string{
		"excludes|WordPress|wordpress|WordPress",
		"implies|Ghost||Ghost",
		"implies|PHP|php|PHP",
		"requiresCategory|6||Blogs",
		"requiresCategory|99||99",
	}
	if !slices.Equal(got, want) {
		t.Errorf("relations:\n%v\nwant\n%v", got, want)
	}
	if want := []merge.RelationNote{{ProductKey: "wordpress", Kind: "implies", Target: "Ghost"}}; !slices.Equal(r.Report.RelationsWithoutTarget, want) {
		t.Errorf("relations_without_target: %+v", r.Report.RelationsWithoutTarget)
	}
}

func TestMergeFieldsAreDeterministic(t *testing.T) {
	in := recs(
		ppFile("tool", map[string]any{"name": "Tool", "aliases": []string{"B", "A"}, "saas": false}), ppMark("Tool"),
		ccTech("Tool", map[string]any{"description": "d", "vendor": "acme", "cats": []int{3, 1}}),
		wapDoc("TOOL", `{"description":"e","implies":["X","Y"],"cats":[1]}`), wapCategory(1, "One", 5), wapGroup(5, "G"), ccCategory(3, "Three"),
		ccVendor("acme", map[string]any{"name": "Acme"}), provider("acme", "Acme Inc", []string{"Acme"}),
		ccVendor("acme2", map[string]any{"name": "acme inc"}), ccLine("Tool", "acme2"), ccLine("Nobody", "acme"))
	b1, _ := json.Marshal(merge1(t, in, merge.Known{}))
	for range 10 {
		b2, _ := json.Marshal(merge1(t, in, merge.Known{}))
		if string(b1) != string(b2) {
			t.Fatalf("\n%s\n%s", b1, b2)
		}
	}
}
