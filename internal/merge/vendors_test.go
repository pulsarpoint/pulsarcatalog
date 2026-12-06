package merge_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

func TestAVendorWithTheKeyOfAProviderIsOneVendor(t *testing.T) {
	r := merge1(t, recs(provider("microsoft", "Microsoft", nil),
		ccVendor("microsoft", map[string]any{"name": "Microsoft Corp", "description": "Software maker"})), merge.Known{})
	v := vendorOf(t, r, "microsoft")
	if len(r.Vendors) != 1 || v.Description != "Software maker" || v.Name != "Microsoft Corp" ||
		!slices.Equal(v.Sources, []string{"companycollect", "registry"}) || len(r.Report.VendorsJoinedByName) != 0 || r.Report.Counts["vendors"] != 1 {
		t.Fatalf("%+v %+v", r.Vendors, r.Report)
	}
	if got := []string{v.Website, v.Country}; got[0] != "https://microsoft.example" || got[1] != "US" || !slices.Equal(v.ProviderKeys, []string{"microsoft-key"}) {
		t.Errorf("registry fields lost: %+v", v)
	}
}

func TestAVendorJoinsAProviderByNameAndKeepsTheProvidersKey(t *testing.T) {
	r := merge1(t, recs(provider("aws", "Amazon Web Services", []string{"AWS Cloud"}),
		ccVendor("amazon", map[string]any{"name": "amazon  web services", "cpe_vendors": []string{"amazon"}, "website": "https://aws.amazon.com"}),
	), merge.Known{})
	v := vendorOf(t, r, "aws")
	if len(r.Vendors) != 1 || !slices.Equal(v.Aliases, []string{"AWS Cloud", "amazon"}) || !slices.Equal(v.CPEVendors, []string{"amazon"}) ||
		v.Website != "https://aws.amazon.com" || v.Name != "amazon  web services" {
		t.Fatalf("%+v", r.Vendors)
	}
	want := []merge.Join{
		{Name: "amazon  web services", Names: []merge.DeclaredName{{Name: "Amazon Web Services", Source: "registry"}, {Name: "amazon  web services", Source: "companycollect"}}},
	}
	if got := r.Report.VendorsJoinedByName; !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
}

func TestTwoCompanycollectVendorsJoiningOneProviderGiveOneValuePerField(t *testing.T) {
	// The companycollect vendor with the provider's own key gives the fields, although
	// "amazon" (joined by its name) and "amzn" (joined by the provider's alias) sort before it;
	// the others are reported in key order, whatever the order of the records.
	groups := [][]rec{provider("aws", "Amazon Web Services", []string{"AWS Cloud"}),
		ccVendor("aws", map[string]any{"name": "AWS", "website": "https://aws.example/cc"}),
		ccVendor("amazon", map[string]any{"name": "amazon web services", "website": "https://amazon.example", "description": "second"}),
		ccVendor("amzn", map[string]any{"name": "AWS Cloud", "website": "https://amzn.example", "description": "third"})}
	r := merge1(t, recs(groups...), merge.Known{})
	slices.Reverse(groups)
	if back := merge1(t, recs(groups...), merge.Known{}); !reflect.DeepEqual(back, r) {
		t.Fatalf("the order of the records changes the result:\n%+v\n%+v", r.Vendors, back.Vendors)
	}
	v := vendorOf(t, r, "aws")
	if len(r.Vendors) != 1 || v.Name != "AWS" || v.Website != "https://aws.example/cc" || v.Description != "" ||
		!slices.Equal(v.Aliases, []string{"AWS Cloud", "amazon", "amzn"}) {
		t.Fatalf("%+v", v)
	}
	if got := r.Report.VendorsJoinedTwice; !slices.Equal(got, []merge.KeyNote{{Key: "aws", Name: "amazon"}, {Key: "aws", Name: "amzn"}}) {
		t.Fatalf("%+v", got)
	}
	n := 0
	for _, f := range v.Fields {
		if f.Field == "website" && f.Source == "companycollect" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%+v", v.Fields)
	}
}

func TestAVendorOfItsOwn(t *testing.T) {
	r := merge1(t, recs(ccVendor("acme", map[string]any{"name": "Acme"})), merge.Known{})
	if v := vendorOf(t, r, "acme"); len(r.Vendors) != 1 || !slices.Equal(v.Sources, []string{"companycollect"}) || v.Name != "Acme" {
		t.Fatalf("%+v", r.Vendors)
	}
}

func TestTheRegistryComesFirstForAProductsVendor(t *testing.T) {
	in := recs(
		provider("microsoft", "Microsoft", nil, registry.Service{Key: "microsoft.intune", DisplayName: "Intune", Technology: "Microsoft Intune"}),
		ccVendor("other", map[string]any{"name": "Other"}), ccLine("Microsoft Intune", "other"))
	r := merge1(t, in, merge.Known{})
	p := productNamed(t, r, "Microsoft Intune")
	if p.VendorKey != "microsoft" || len(r.Report.VendorDisagreements) != 1 {
		t.Fatalf("%q %+v", p.VendorKey, r.Report.VendorDisagreements)
	}
	d := r.Report.VendorDisagreements[0]
	if d.Key != p.Key || d.Field != "vendor" || len(d.Values) != 2 || d.Values[0] != (merge.FieldValue{Field: "vendor", Source: "registry", Value: "microsoft", Wins: true}) ||
		d.Values[1] != (merge.FieldValue{Field: "vendor", Source: "technology_vendors", Value: "other"}) {
		t.Fatalf("%+v", d)
	}
	if !slices.Contains(p.Records, merge.SourceRef{Source: "companycollect", Kind: "technology_vendor", Key: "Microsoft Intune"}) {
		t.Errorf("the line is not a contributing record: %+v", p.Records)
	}
}

func TestAServiceNamedProductHasTheProviderOfItsService(t *testing.T) {
	r := merge1(t, recs(provider("titan", "Titan", nil, registry.Service{Key: "titan.sending", DisplayName: "Titan"})), merge.Known{})
	if p := only(t, r.Products); p.NameFrom != "service" || p.VendorKey != "titan" {
		t.Fatalf("%+v", p)
	}
}

func TestTheLineThenTheInlineVendorThenTheCPEVendor(t *testing.T) {
	in := recs(
		ccVendor("v1", map[string]any{"name": "V1"}), ccVendor("v2", map[string]any{"name": "V2"}),
		ccVendor("v3", map[string]any{"name": "V3", "cpe_vendors": []string{"vendorthree"}}),
		cc("ByLine"), ccLine("ByLine", "v1"),
		ccTech("ByInline", map[string]any{"vendor": "v2"}),
		wapDoc("ByCPE", `{"cpe":"cpe:2.3:a:vendorthree:thing:*:*:*:*:*:*:*:*"}`),
	)
	r := merge1(t, in, merge.Known{})
	got := map[string]string{}
	for _, p := range r.Products {
		got[p.Name] = p.VendorKey
	}
	if got["ByLine"] != "v1" || got["ByInline"] != "v2" || got["ByCPE"] != "v3" || len(r.Report.VendorDisagreements) != 0 {
		t.Fatalf("%v %+v", got, r.Report.VendorDisagreements)
	}
}

func TestACPEVendorTwoVendorsListGivesNoVendor(t *testing.T) {
	in := recs(
		ccVendor("a", map[string]any{"name": "A", "cpe_vendors": []string{"apache"}}),
		ccVendor("b", map[string]any{"name": "B", "cpe_vendors": []string{"apache"}}),
		wapDoc("Httpd", `{"cpe":"cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*"}`))
	if p := only(t, merge1(t, in, merge.Known{}).Products); p.VendorKey != "" {
		t.Fatalf("%q", p.VendorKey)
	}
}

func TestATechnologyOnTwoProvidersGetsNoVendorFromTheRegistry(t *testing.T) {
	in := recs(
		provider("a", "A", nil, registry.Service{Key: "a.shared", DisplayName: "Shared A", Technology: "Shared"}),
		provider("b", "B", nil, registry.Service{Key: "b.shared", DisplayName: "Shared B", Technology: "Shared"}))
	r := merge1(t, in, merge.Known{})
	if p := only(t, r.Products); p.VendorKey != "" || !slices.Equal(r.Report.TechnologyOnTwoProviders, []string{"Shared"}) {
		t.Fatalf("%q %+v", p.VendorKey, r.Report)
	}
}

func TestAVendorKeyNoVendorHasIsReportedAndDoesNotApply(t *testing.T) {
	in := recs(cc("Lonely"), ccLine("Lonely", "ghost"), ccTech("Other", map[string]any{"vendor": "phantom"}))
	r := merge1(t, in, merge.Known{})
	if len(r.Vendors) != 0 {
		t.Fatalf("%+v", r.Vendors)
	}
	for _, p := range r.Products {
		if p.VendorKey != "" {
			t.Errorf("%s: %q", p.Name, p.VendorKey)
		}
	}
	want := []merge.KeyNote{{Key: "ghost", Name: "Lonely"}, {Key: "phantom", Name: "Other"}}
	if !slices.Equal(r.Report.UnknownVendorKeys, want) {
		t.Fatalf("%+v", r.Report.UnknownVendorKeys)
	}
}

func TestALineWithoutAProductIsReported(t *testing.T) {
	r := merge1(t, recs(wap("Nginx"), ccLine("Nobody", "acme"), ccVendor("acme", map[string]any{})), merge.Known{})
	if !slices.Equal(r.Report.VendorLinesWithoutProduct, []string{"Nobody"}) {
		t.Fatalf("%+v", r.Report.VendorLinesWithoutProduct)
	}
}

func TestAKeyOfAVendorJoinedByNameStillResolves(t *testing.T) {
	in := recs(provider("aws", "Amazon Web Services", nil), ccVendor("amazon", map[string]any{"name": "Amazon Web Services"}),
		cc("S3"), ccLine("S3", "amazon"))
	r := merge1(t, in, merge.Known{})
	if p := productNamed(t, r, "S3"); p.VendorKey != "aws" || len(r.Report.UnknownVendorKeys) != 0 {
		t.Fatalf("%q %+v", p.VendorKey, r.Report.UnknownVendorKeys)
	}
}

func TestOnlyTheRegistryDeclaresAndTheMarksWithoutProduct(t *testing.T) {
	in := recs(reg("acme", "acme.x", "Acme X", "Acme X"), reg("acme2", "acme2.y", "Both", "Both"), wap("Both"), reg("acme3", "acme3.z", "", "Svc"),
		ppMark("Ghost"))
	r := merge1(t, in, merge.Known{})
	if !slices.Equal(r.Report.RegistryOnlyTechnologies, []string{"Acme X"}) || !slices.Equal(r.Report.ProtocolMarksWithoutProduct, []string{"Ghost"}) {
		t.Fatalf("%+v", r.Report)
	}
}
