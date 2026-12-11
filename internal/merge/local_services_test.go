package merge

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/custom"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

func TestMergeLocalServicesAndRegistryPrecedence(t *testing.T) {
	records := map[string][]source.Record{
		source.Wappalyzer: {
			{
				Kind:     kindWappalyzerTechnology,
				Key:      "Amazon ELB",
				Document: json.RawMessage(`{"cats":[]}`),
			},
			{
				Kind:     kindWappalyzerTechnology,
				Key:      "Cloudflare",
				Document: json.RawMessage(`{"cats":[31]}`),
			},
		},
		source.Custom: {
			{
				Kind:     custom.KindVendor,
				Key:      "aws",
				Document: json.RawMessage(`{"name":"Amazon Web Services"}`),
			},
			{
				Kind:     custom.KindVendor,
				Key:      "cloudflare",
				Document: json.RawMessage(`{"name":"Cloudflare"}`),
			},
			{
				Kind:     custom.KindTechnologyVendor,
				Key:      "Amazon ELB",
				Document: json.RawMessage(`{"vendor":"aws"}`),
			},
		},
		source.Registry: {
			{
				Kind: kindRegistryProvider,
				Key:  "cloudflare",
				Document: json.RawMessage(`{
					"document": {
						"version": "provider-recon/v1",
						"slug": "cloudflare",
						"display_name": "Cloudflare",
						"services": [{
							"service_key": "cloudflare.edge",
							"display_name": "Cloudflare Edge (Registry)",
							"technology": "Cloudflare",
							"service_types": ["cdn", "waf"],
							"evidence": {
								"dns_rules": [{
									"record_type": "CNAME",
									"match_field": "target",
									"matcher_type": "suffix",
									"pattern": "cdn.cloudflare.net",
									"confidence": 0.99,
									"lifecycle": {"status": "active"}
								}]
							}
						}]
					}
				}`),
			},
		},
		source.Local: {
			{
				Kind: local.KindProduct,
				Key:  "amazon-elb",
				Document: json.RawMessage(`{
					"name": "Amazon ELB",
					"delivery": "managed_service",
					"nmap_aliases": ["AWS Elastic Load Balancing"],
					"server_patterns": ["(?i)^awselb(?:/(?P<version>\\d+(?:\\.\\d+)*))?\\b"],
					"services": [{
						"key": "aws.elb",
						"display_name": "AWS Elastic Load Balancing",
						"types": ["load_balancer"],
						"dns_rules": [{
							"record_type": "CNAME",
							"match_field": "target",
							"matcher_type": "suffix",
							"pattern": "elb.amazonaws.com",
							"confidence": 0.95
						}]
					}]
				}`),
			},
			{
				Kind: local.KindProduct,
				Key:  "cloudflare",
				Document: json.RawMessage(`{
					"name": "Cloudflare",
					"services": [{
						"key": "cloudflare.edge",
						"display_name": "Cloudflare Edge (Local Shadowed)",
						"types": ["edge_proxy"],
						"dns_rules": [{
							"record_type": "CNAME",
							"match_field": "target",
							"matcher_type": "suffix",
							"pattern": "local-shadowed.example",
							"confidence": 0.5
						}]
					}]
				}`),
			},
		},
	}

	res, err := Merge(records, Known{})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}

	byKey := map[string]Product{}
	for _, p := range res.Products {
		byKey[p.Key] = p
	}

	elb, ok := byKey["amazon-elb"]
	if !ok {
		t.Fatalf("missing amazon-elb product in %v", byKey)
	}
	if elb.VendorKey != "aws" {
		t.Errorf("amazon-elb vendor = %q, want aws", elb.VendorKey)
	}
	if elb.Delivery != local.DeliveryManagedService {
		t.Errorf("amazon-elb delivery = %q, want managed_service", elb.Delivery)
	}
	if len(elb.Services) != 1 || elb.Services[0].Key != "aws.elb" || !slices.Equal(elb.Services[0].Types, []string{"load_balancer"}) {
		t.Errorf("amazon-elb services = %+v, want [aws.elb load_balancer]", elb.Services)
	}
	if len(elb.NmapAliases) != 1 || elb.NmapAliases[0].Alias != "AWS Elastic Load Balancing" {
		t.Errorf("amazon-elb nmap aliases = %+v", elb.NmapAliases)
	}
	if slices.Contains(elb.Sources, source.Registry) {
		t.Errorf("amazon-elb sources = %v, should not claim registry source", elb.Sources)
	}

	cf, ok := byKey["cloudflare"]
	if !ok {
		t.Fatalf("missing cloudflare product")
	}
	if len(cf.Services) != 1 || cf.Services[0].DisplayName != "Cloudflare Edge (Registry)" || !slices.Equal(cf.Services[0].Types, []string{"cdn", "waf"}) {
		t.Errorf("registry should win on duplicate service_key: got %+v", cf.Services)
	}
	if len(res.Report.DuplicateServiceKeys) != 1 || res.Report.DuplicateServiceKeys[0].ServiceKey != "cloudflare.edge" {
		t.Errorf("DuplicateServiceKeys = %+v, want cloudflare.edge", res.Report.DuplicateServiceKeys)
	}

	var sawELBDNS, sawELBServer, sawShadowed bool
	for _, d := range res.Detections {
		if d.ProductKey == "amazon-elb" && d.ServiceKey == "aws.elb" && d.Method == methodDNSRecord && d.Subject == "CNAME/target" && d.Pattern == "elb.amazonaws.com" && d.Evaluated {
			sawELBDNS = true
		}
		if d.ProductKey == "amazon-elb" && d.Method == methodServerRegex && d.Subject == "Server" && d.Evaluated {
			sawELBServer = true
		}
		if d.Pattern == "local-shadowed.example" {
			sawShadowed = true
		}
	}
	if !sawELBDNS {
		t.Errorf("missing evaluated local dns_record detection for aws.elb")
	}
	if !sawELBServer {
		t.Errorf("missing evaluated server_regex detection for amazon-elb")
	}
	if sawShadowed {
		t.Errorf("shadowed local service DNS rule should not be emitted when registry wins")
	}
}

func TestLocalEmptyCPEClearsUpstreamCPE(t *testing.T) {
	records := map[string][]source.Record{
		source.Wappalyzer: {
			{
				Kind:     kindWappalyzerTechnology,
				Key:      "AWS Certificate Manager",
				Document: json.RawMessage(`{"cpe":"cpe:2.3:a:awstats:awstats:*:*:*:*:*:*:*:*","cats":[70],"saas":true}`),
			},
		},
		source.Local: {
			{
				Kind:     local.KindProduct,
				Key:      "aws-certificate-manager",
				Document: json.RawMessage(`{"name":"AWS Certificate Manager","delivery":"managed_service","cpe_vendor":"","cpe_product":""}`),
			},
		},
	}
	res, err := Merge(records, Known{})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if len(res.Products) != 1 {
		t.Fatalf("products = %d, want 1", len(res.Products))
	}
	p := res.Products[0]
	if p.CPEVendor != "" || p.CPEProduct != "" || len(p.CPEs) != 0 {
		t.Errorf("local empty CPE did not clear upstream CPE: vendor=%q product=%q cpes=%+v", p.CPEVendor, p.CPEProduct, p.CPEs)
	}
	if p.Delivery != local.DeliveryManagedService {
		t.Errorf("delivery = %q, want managed_service", p.Delivery)
	}
}

func TestLocalServiceWithoutVendorIsReported(t *testing.T) {
	records := map[string][]source.Record{
		source.Local: {
			{
				Kind: local.KindProduct,
				Key:  "orphan-lb",
				Document: json.RawMessage(`{
					"name": "Orphan LB",
					"services": [{"key": "orphan.lb", "types": ["load_balancer"]}]
				}`),
			},
		},
	}
	res, err := Merge(records, Known{})
	if err != nil {
		t.Fatalf("Merge: %v", err)
	}
	if len(res.Report.ServicesWithoutVendor) != 1 || res.Report.ServicesWithoutVendor[0].Key != "orphan-lb" {
		t.Errorf("ServicesWithoutVendor = %+v, want [orphan-lb]", res.Report.ServicesWithoutVendor)
	}
}
