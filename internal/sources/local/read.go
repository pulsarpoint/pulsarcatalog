// Package local reads PulsarCatalog's own definitions: the product files, the
// plain-protocol marks and the definitions pulled from the other sources, from a folder
// (the embedded definitions/ folder, or a test fixture) into raw records.
package local

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/cpe"
	"github.com/pulsarpoint/pulsarcatalog/internal/names"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// The places in the definitions folder.
const (
	ProductsDir        = "products"
	NetworkServicesDir = "network_services"
	ProtocolsFile      = "protocols.json"
)

// The kinds of record this source produces.
const (
	KindProduct        = "product"
	KindNetworkService = "network_service"
	KindProtocolMark   = "protocol_mark"
)

// Valid values for local.Product.Delivery.
const (
	DeliverySelfHosted     = "self_hosted"
	DeliveryManagedService = "managed_service"
	DeliveryHybrid         = "hybrid"
	DeliveryWebTech        = "web_tech"
	DeliveryProtocol       = "protocol"
)

// ValidDelivery reports whether v is one of the five product delivery values.
func ValidDelivery(v string) bool {
	switch v {
	case DeliverySelfHosted, DeliveryManagedService, DeliveryHybrid, DeliveryWebTech, DeliveryProtocol:
		return true
	default:
		return false
	}
}

// ValidServiceType reports whether v is one of the closed provider-recon service types
// accepted by PulsarProtect.
func ValidServiceType(v string) bool {
	switch v {
	case "cdn", "ddos_protection", "dns", "email", "email_security", "email_sending",
		"hosting", "iaas", "paas", "saas_verification", "waf", "dmarc_reporting",
		"collaboration", "identity",
		"load_balancer", "edge_proxy", "api_gateway", "object_storage":
		return true
	default:
		return false
	}
}

// LocalService is a curated provider service attached to a local product definition.
type LocalService struct {
	Key         string         `json:"key"`
	DisplayName string         `json:"display_name,omitempty"`
	Types       []string       `json:"types"`
	DNSRules    []LocalDNSRule `json:"dns_rules,omitempty"`
}

// LocalDNSRule is a DNS detection rule attached to a LocalService.
type LocalDNSRule struct {
	RecordType    string  `json:"record_type"`
	MatchField    string  `json:"match_field"`
	MatcherType   string  `json:"matcher_type"`
	Pattern       string  `json:"pattern"`
	Confidence    float64 `json:"confidence,omitempty"`
	Priority      int     `json:"priority,omitempty"`
	CaseSensitive bool    `json:"case_sensitive,omitempty"`
}

// Product is a product file's document as far as the catalogue reads it; the record keeps
// every field of the file. The four Go pattern lists are regular expressions of Go's
// regexp package; HTMLPatterns are Wappalyzer-style page patterns (JavaScript).
// Setting both cpe_vendor and cpe_product to "" explicitly clears an upstream (e.g.
// Wappalyzer) CPE during merge rather than inheriting it.
type Product struct {
	Name              string         `json:"name"`
	Description       *string        `json:"description,omitempty"`
	Website           *string        `json:"website,omitempty"`
	Icon              *string        `json:"icon,omitempty"`
	Delivery          *string        `json:"delivery,omitempty"`
	CPEPart           *string        `json:"cpe_part,omitempty"` // a, o or h; absent means a
	CPEVendor         *string        `json:"cpe_vendor,omitempty"`
	CPEProduct        *string        `json:"cpe_product,omitempty"`
	CPEAliases        []string       `json:"cpe_aliases,omitempty"`
	SaaS              *bool          `json:"saas,omitempty"`
	OSS               *bool          `json:"oss,omitempty"`
	Categories        []int          `json:"categories,omitempty"`
	Aliases           []string       `json:"aliases,omitempty"`
	NmapAliases       []string       `json:"nmap_aliases,omitempty"`
	BannerPatterns    []string       `json:"banner_patterns,omitempty"`
	ServerPatterns    []string       `json:"server_patterns,omitempty"`
	PoweredByPatterns []string       `json:"powered_by_patterns,omitempty"`
	GeneratorPatterns []string       `json:"generator_patterns,omitempty"`
	HTMLPatterns      []string       `json:"html_patterns,omitempty"`
	Services          []LocalService `json:"services,omitempty"`
	UpstreamFallback  bool           `json:"upstream_fallback,omitempty"`
}

// DecodeProduct reads a product record's document back.
func DecodeProduct(doc json.RawMessage) (Product, error) {
	var p Product
	if err := json.Unmarshal(doc, &p); err != nil {
		return Product{}, fmt.Errorf("local: product document: %w", err)
	}
	return p, nil
}

// CheckGoPatterns compiles the four lists of patterns Go evaluates and names the first
// that does not compile. html_patterns are JavaScript and are not compiled here.
func CheckGoPatterns(p Product) error {
	lists := []struct {
		field    string
		patterns []string
	}{
		{"banner_patterns", p.BannerPatterns},
		{"server_patterns", p.ServerPatterns},
		{"powered_by_patterns", p.PoweredByPatterns},
		{"generator_patterns", p.GeneratorPatterns},
	}
	for _, l := range lists {
		for _, pat := range l.patterns {
			if _, err := regexp.Compile(pat); err != nil {
				return fmt.Errorf("%s: pattern %q: %w", l.field, pat, err)
			}
		}
	}
	return nil
}

// ProductCPEKeys validates and returns the deduplicated CPE keys declared by p (its
// cpe_vendor/cpe_product pair, with the part of cpe_part, plus its canonical cpe_aliases).
func ProductCPEKeys(p Product) ([]cpe.ProductKey, error) {
	var out []cpe.ProductKey
	seen := map[cpe.ProductKey]bool{}
	var v, prod string
	if p.CPEVendor != nil {
		v = strings.TrimSpace(*p.CPEVendor)
	}
	if p.CPEProduct != nil {
		prod = strings.TrimSpace(*p.CPEProduct)
	}
	if (v == "") != (prod == "") {
		return nil, fmt.Errorf("cpe_vendor and cpe_product must both be set or both empty")
	}
	part := "a"
	if p.CPEPart != nil {
		part = *p.CPEPart
		switch part {
		case "a", "o", "h":
		default:
			return nil, fmt.Errorf("cpe_part: unknown value %q", part)
		}
		if v == "" {
			return nil, fmt.Errorf("cpe_part is set but cpe_vendor and cpe_product are empty")
		}
	}
	if v != "" {
		k, err := cpe.NewProductKey(part, v, prod)
		if err != nil {
			return nil, fmt.Errorf("cpe_vendor/cpe_product: %w", err)
		}
		seen[k] = true
		out = append(out, k)
	}
	for _, raw := range p.CPEAliases {
		k, err := cpe.ParseProductKey(raw)
		if err != nil {
			return nil, fmt.Errorf("cpe_aliases: %q: %w", raw, err)
		}
		if !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out, nil
}

// CheckProduct validates a local product's delivery override, Go regex patterns, CPE claims,
// and Nmap aliases.
func CheckProduct(p Product) error {
	if p.Delivery != nil {
		if !ValidDelivery(*p.Delivery) {
			return fmt.Errorf("delivery: unknown value %q", *p.Delivery)
		}
	}
	if err := CheckGoPatterns(p); err != nil {
		return err
	}
	if _, err := ProductCPEKeys(p); err != nil {
		return err
	}
	seenNmap := map[string]bool{}
	for _, raw := range p.NmapAliases {
		t := strings.TrimSpace(raw)
		if t == "" {
			return fmt.Errorf("nmap_aliases: empty alias")
		}
		norm := names.Normalize(t)
		if norm == "" {
			return fmt.Errorf("nmap_aliases: %q normalizes to empty", raw)
		}
		if seenNmap[norm] {
			return fmt.Errorf("nmap_aliases: duplicate alias %q", raw)
		}
		seenNmap[norm] = true
	}
	seenService := map[string]bool{}
	for _, svc := range p.Services {
		sk := strings.TrimSpace(svc.Key)
		if sk == "" {
			return fmt.Errorf("services: empty key")
		}
		if seenService[sk] {
			return fmt.Errorf("services: duplicate key %q", sk)
		}
		seenService[sk] = true
		if len(svc.Types) == 0 {
			return fmt.Errorf("services %q: at least one type is required", sk)
		}
		for _, ty := range svc.Types {
			if !ValidServiceType(ty) {
				return fmt.Errorf("services %q: unknown service type %q", sk, ty)
			}
		}
		for _, rule := range svc.DNSRules {
			if strings.TrimSpace(rule.RecordType) == "" || strings.TrimSpace(rule.MatchField) == "" || strings.TrimSpace(rule.Pattern) == "" {
				return fmt.Errorf("services %q: dns_rules requires record_type, match_field, and pattern", sk)
			}
			switch rule.MatcherType {
			case "exact", "suffix", "prefix", "contains", "glob", "regex":
			default:
				return fmt.Errorf("services %q: dns_rules: unknown matcher_type %q", sk, rule.MatcherType)
			}
			if rule.MatcherType == "regex" {
				if _, err := regexp.Compile(rule.Pattern); err != nil {
					return fmt.Errorf("services %q: dns_rules: pattern %q: %w", sk, rule.Pattern, err)
				}
			}
		}
	}
	return nil
}

// Fingerprint is the lowercase hex SHA-256 over the sorted names and the bytes of every
// file in fsys.
func Fingerprint(fsys fs.FS) (string, error) {
	var names []string
	err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() {
			names = append(names, p)
		}
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("local: %w", err)
	}
	sort.Strings(names)
	h := sha256.New()
	for _, n := range names {
		b, err := fs.ReadFile(fsys, n)
		if err != nil {
			return "", fmt.Errorf("local: %s: %w", n, err)
		}
		fmt.Fprintf(h, "%d:%s\n%d:", len(n), n, len(b))
		h.Write(b)
		h.Write([]byte{'\n'})
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Read turns the definitions in fsys into one batch. It writes nothing. pulled.json is
// not read yet.
func Read(fsys fs.FS) (source.Batch, error) {
	productFiles, err := fs.Glob(fsys, ProductsDir+"/*.json")
	if err != nil {
		return source.Batch{}, fmt.Errorf("local: %s: %w", ProductsDir, err)
	}
	if len(productFiles) == 0 {
		return source.Batch{}, fmt.Errorf("local: %s: no product files (*.json)", ProductsDir)
	}
	sort.Strings(productFiles)
	fail := func(rel string, err error) (source.Batch, error) {
		return source.Batch{}, fmt.Errorf("local: %s: %w", rel, err)
	}
	version, err := Fingerprint(fsys)
	if err != nil {
		return source.Batch{}, err
	}

	var recs []source.Record
	cpeOwner := map[cpe.ProductKey]string{}
	nmapAliasOwner := map[string]string{}
	serviceOwner := map[string]string{}
	for _, rel := range productFiles {
		data, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return fail(rel, err)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
			return fail(rel, fmt.Errorf("expected a JSON object"))
		}
		p, err := DecodeProduct(data)
		if err != nil {
			return fail(rel, err)
		}
		if p.Name == "" {
			return fail(rel, fmt.Errorf("the product has no name"))
		}
		if err := CheckProduct(p); err != nil {
			return fail(rel, err)
		}
		key := strings.TrimSuffix(path.Base(rel), ".json")
		cpes, _ := ProductCPEKeys(p)
		for _, k := range cpes {
			if prev, ok := cpeOwner[k]; ok {
				return fail(rel, fmt.Errorf("cpe %q is already claimed by product %q", k.FormattedString(), prev))
			}
			cpeOwner[k] = key
		}
		for _, raw := range p.NmapAliases {
			norm := names.Normalize(strings.TrimSpace(raw))
			if prev, ok := nmapAliasOwner[norm]; ok {
				return fail(rel, fmt.Errorf("nmap_aliases: %q is already claimed by product %q", raw, prev))
			}
			nmapAliasOwner[norm] = key
		}
		for _, svc := range p.Services {
			sk := strings.TrimSpace(svc.Key)
			if prev, ok := serviceOwner[sk]; ok {
				return fail(rel, fmt.Errorf("services: %q is already claimed by product %q", sk, prev))
			}
			serviceOwner[sk] = key
		}
		c, err := compact(data)
		if err != nil {
			return fail(rel, err)
		}
		recs = append(recs, source.Record{Kind: KindProduct, Key: key, Document: c})
	}

	nsNames, err := fs.Glob(fsys, NetworkServicesDir+"/*.json")
	if err != nil {
		return source.Batch{}, fmt.Errorf("local: %s: %w", NetworkServicesDir, err)
	}
	sort.Strings(nsNames)
	aliasOwner := make(map[string]string)
	for _, rel := range nsNames {
		data, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return fail(rel, err)
		}
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
			return fail(rel, fmt.Errorf("expected a JSON object"))
		}
		ns, err := DecodeNetworkService(data)
		if err != nil {
			return fail(rel, err)
		}
		key := strings.TrimSuffix(path.Base(rel), ".json")
		if err := CheckNetworkService(key, ns); err != nil {
			return fail(rel, err)
		}
		for _, alias := range ns.NmapNames {
			if prev, ok := aliasOwner[alias]; ok {
				return fail(rel, fmt.Errorf("nmap_names: %q is already claimed by network service %q", alias, prev))
			}
			aliasOwner[alias] = key
		}
		c, err := compact(data)
		if err != nil {
			return fail(rel, err)
		}
		recs = append(recs, source.Record{Kind: KindNetworkService, Key: key, Document: c})
	}

	data, err := fs.ReadFile(fsys, ProtocolsFile)
	if err != nil {
		return fail(ProtocolsFile, err)
	}
	var marks []string
	if err := json.Unmarshal(data, &marks); err != nil {
		return fail(ProtocolsFile, fmt.Errorf("expected a list of technology names: %w", err))
	}
	seen := map[string]bool{}
	for _, m := range marks {
		if m == "" {
			return fail(ProtocolsFile, fmt.Errorf("an empty name"))
		}
		if seen[m] {
			continue
		}
		seen[m] = true
		recs = append(recs, source.Record{Kind: KindProtocolMark, Key: m, Document: []byte("{}")})
	}

	if ignoreData, err := fs.ReadFile(fsys, NmapIgnoresFile); err == nil {
		ignores, err := DecodeNmapIgnores(ignoreData)
		if err != nil {
			return fail(NmapIgnoresFile, err)
		}
		norm, err := NormalizeNmapIgnores(ignores)
		if err != nil {
			return fail(NmapIgnoresFile, err)
		}
		doc, err := json.Marshal(norm)
		if err != nil {
			return fail(NmapIgnoresFile, err)
		}
		recs = append(recs, source.Record{Kind: KindNmapIgnore, Key: NmapIgnoresKey, Document: doc})
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fail(NmapIgnoresFile, err)
	}

	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Kind != recs[j].Kind {
			return recs[i].Kind < recs[j].Kind
		}
		return recs[i].Key < recs[j].Key
	})
	return source.Batch{Source: source.Local, Version: version, Records: recs}, nil
}

func compact(doc []byte) ([]byte, error) {
	var b bytes.Buffer
	if err := json.Compact(&b, doc); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
