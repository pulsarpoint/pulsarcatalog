// Package pulsarprotect reads PulsarProtect's own product files, its local HTML patterns
// and the plain-protocol marks of its DNS signal file from a checkout directory into raw
// records.
package pulsarprotect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// The places in a checkout that hold the files, relative to its root.
const (
	ProductsDir  = "catalogue/products"
	PatternsFile = "browser/extension/local-html-patterns.json"
	SignalsFile  = "internal/provrecon/signals/dns_signals.yaml"
)

// The kinds of record this source produces.
const (
	KindProduct      = "product"
	KindHTMLPattern  = "html_pattern"
	KindProtocolMark = "protocol_mark"
)

// Product is a product file's document as far as the catalogue reads it; the record keeps
// every field of the file.
type Product struct {
	Name             string   `json:"name"`
	Description      *string  `json:"description,omitempty"`
	Website          *string  `json:"website,omitempty"`
	Icon             *string  `json:"icon,omitempty"`
	CPEVendor        *string  `json:"cpe_vendor,omitempty"`
	CPEProduct       *string  `json:"cpe_product,omitempty"`
	SaaS             *bool    `json:"saas,omitempty"`
	OSS              *bool    `json:"oss,omitempty"`
	Categories       []int    `json:"categories,omitempty"`
	Aliases          []string `json:"aliases,omitempty"`
	BannerPatterns   []string `json:"banner_patterns,omitempty"`
	UpstreamFallback bool     `json:"upstream_fallback,omitempty"`
}

// DecodeProduct reads a product record's document back.
func DecodeProduct(doc json.RawMessage) (Product, error) {
	var p Product
	if err := json.Unmarshal(doc, &p); err != nil {
		return Product{}, fmt.Errorf("pulsarprotect: product document: %w", err)
	}
	return p, nil
}

// DecodePatterns reads an html_pattern record's document: its pattern strings.
func DecodePatterns(doc json.RawMessage) ([]string, error) {
	var d struct {
		Patterns []string `json:"patterns"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return nil, fmt.Errorf("pulsarprotect: html pattern document: %w", err)
	}
	return d.Patterns, nil
}

// Read turns the files of the checkout at dir into one batch. It writes nothing.
func Read(dir string) (source.Batch, error) {
	names, err := filepath.Glob(filepath.Join(dir, filepath.FromSlash(ProductsDir), "*.json"))
	if err != nil {
		return source.Batch{}, fmt.Errorf("pulsarprotect: %s: %w", ProductsDir, err)
	}
	if len(names) == 0 {
		return source.Batch{}, fmt.Errorf("pulsarprotect: %s: no product files (*.json)", ProductsDir)
	}
	sort.Strings(names)
	rels := make([]string, 0, len(names)+2)
	for _, n := range names {
		rels = append(rels, path.Join(ProductsDir, filepath.Base(n)))
	}
	rels = append(rels, PatternsFile, SignalsFile)

	h := sha256.New()
	data := make(map[string][]byte, len(rels))
	for _, rel := range rels {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil {
			return source.Batch{}, fmt.Errorf("pulsarprotect: %s: %s", rel, reason(err))
		}
		data[rel] = b
		fmt.Fprintf(h, "%d:%s\n%d:", len(rel), rel, len(b))
		h.Write(b)
		h.Write([]byte{'\n'})
	}
	batch := source.Batch{Source: source.PulsarProtect, Version: hex.EncodeToString(h.Sum(nil))}
	fail := func(rel string, err error) (source.Batch, error) {
		return source.Batch{}, fmt.Errorf("pulsarprotect: %s: %w", rel, err)
	}

	var recs []source.Record
	for _, rel := range rels[:len(rels)-2] {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(data[rel], &obj); err != nil || obj == nil {
			return fail(rel, fmt.Errorf("expected a JSON object"))
		}
		p, err := DecodeProduct(data[rel])
		if err != nil {
			return fail(rel, err)
		}
		if p.Name == "" {
			return fail(rel, fmt.Errorf("the product has no name"))
		}
		c, err := compact(data[rel])
		if err != nil {
			return fail(rel, err)
		}
		recs = append(recs, source.Record{Kind: KindProduct, Key: strings.TrimSuffix(path.Base(rel), ".json"), Document: c})
	}

	var pats map[string][]string
	if err := json.Unmarshal(data[PatternsFile], &pats); err != nil {
		return fail(PatternsFile, fmt.Errorf("expected an object of technology name to a list of patterns: %w", err))
	}
	for tech, list := range pats {
		if list == nil {
			list = []string{}
		}
		doc, err := json.Marshal(map[string][]string{"patterns": list})
		if err != nil {
			return fail(PatternsFile, err)
		}
		recs = append(recs, source.Record{Kind: KindHTMLPattern, Key: tech, Document: doc})
	}

	var sf struct {
		Signals []struct {
			Technology string `yaml:"technology"`
			Protocol   bool   `yaml:"protocol"`
		} `yaml:"signals"`
	}
	if err := yaml.Unmarshal(data[SignalsFile], &sf); err != nil {
		return fail(SignalsFile, err)
	}
	marked := map[string]bool{}
	for _, s := range sf.Signals {
		if !s.Protocol || marked[s.Technology] {
			continue
		}
		marked[s.Technology] = true
		recs = append(recs, source.Record{Kind: KindProtocolMark, Key: s.Technology, Document: []byte("{}")})
	}

	sort.Slice(recs, func(i, j int) bool {
		if recs[i].Kind != recs[j].Kind {
			return recs[i].Kind < recs[j].Kind
		}
		return recs[i].Key < recs[j].Key
	})
	batch.Records = recs
	return batch, nil
}

func compact(doc []byte) ([]byte, error) {
	var b bytes.Buffer
	if err := json.Compact(&b, doc); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// reason is the error without the absolute path os puts in it.
func reason(err error) string {
	if pe, ok := err.(*os.PathError); ok {
		return pe.Err.Error()
	}
	return err.Error()
}
