// Package local reads PulsarCatalog's own definitions: the product files, the
// plain-protocol marks and the definitions pulled from the other sources, from a folder
// (the embedded definitions/ folder, or a test fixture) into raw records.
package local

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"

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

// Product is a product file's document as far as the catalogue reads it; the record keeps
// every field of the file. The four Go pattern lists are regular expressions of Go's
// regexp package; HTMLPatterns are Wappalyzer-style page patterns (JavaScript).
type Product struct {
	Name              string   `json:"name"`
	Description       *string  `json:"description,omitempty"`
	Website           *string  `json:"website,omitempty"`
	Icon              *string  `json:"icon,omitempty"`
	CPEVendor         *string  `json:"cpe_vendor,omitempty"`
	CPEProduct        *string  `json:"cpe_product,omitempty"`
	SaaS              *bool    `json:"saas,omitempty"`
	OSS               *bool    `json:"oss,omitempty"`
	Categories        []int    `json:"categories,omitempty"`
	Aliases           []string `json:"aliases,omitempty"`
	BannerPatterns    []string `json:"banner_patterns,omitempty"`
	ServerPatterns    []string `json:"server_patterns,omitempty"`
	PoweredByPatterns []string `json:"powered_by_patterns,omitempty"`
	GeneratorPatterns []string `json:"generator_patterns,omitempty"`
	HTMLPatterns      []string `json:"html_patterns,omitempty"`
	UpstreamFallback  bool     `json:"upstream_fallback,omitempty"`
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
	names, err := fs.Glob(fsys, ProductsDir+"/*.json")
	if err != nil {
		return source.Batch{}, fmt.Errorf("local: %s: %w", ProductsDir, err)
	}
	if len(names) == 0 {
		return source.Batch{}, fmt.Errorf("local: %s: no product files (*.json)", ProductsDir)
	}
	sort.Strings(names)
	fail := func(rel string, err error) (source.Batch, error) {
		return source.Batch{}, fmt.Errorf("local: %s: %w", rel, err)
	}
	version, err := Fingerprint(fsys)
	if err != nil {
		return source.Batch{}, err
	}

	var recs []source.Record
	for _, rel := range names {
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
		if err := CheckGoPatterns(p); err != nil {
			return fail(rel, err)
		}
		c, err := compact(data)
		if err != nil {
			return fail(rel, err)
		}
		recs = append(recs, source.Record{Kind: KindProduct, Key: strings.TrimSuffix(path.Base(rel), ".json"), Document: c})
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
