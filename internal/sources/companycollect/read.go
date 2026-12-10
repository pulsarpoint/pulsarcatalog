// Package companycollect reads the technology, vendor, mapping, category and DNS-signal files
// taken over from companycollect (built into the service: definitions.CompanyCollect) into raw
// records. The files keep the paths they had in companycollect's checkout, so the version of
// the same bytes is the same as it was when they were imported from there.
package companycollect

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"sort"

	"gopkg.in/yaml.v3"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// The places that hold the files, relative to the folder's root: the five files of
// CustomDir, SignalsFile, and the vendors' logos in LogosDir (named by vendors.json's icon).
const (
	CustomDir   = "corpscout/services/dagster_v3/src/dagster_v3/defs/technology_catalog/custom"
	SignalsFile = "corpscout/services/provider_recon/detect/signals/dns_signals.yaml"
	LogosDir    = CustomDir + "/icons/vendors"
)

// The kinds of record this source produces.
const (
	KindTechnology       = "technology"
	KindCategory         = "category"
	KindVendor           = "vendor"
	KindTechnologyVendor = "technology_vendor"
	KindTechnologyAlias  = "technology_alias"
	KindDNSSignal        = "dns_signal"
)

// files are the six files read, in the fixed order the version is computed over.
var files = []string{
	CustomDir + "/technologies.json",
	CustomDir + "/categories.json",
	CustomDir + "/vendors.json",
	CustomDir + "/technology_vendors.json",
	CustomDir + "/technology_aliases.json",
	SignalsFile,
}

// Technology is a technology's document; DNS is the legacy dns block.
type Technology struct {
	Cats        []int               `json:"cats"`
	Description string              `json:"description"`
	Website     string              `json:"website"`
	Vendor      string              `json:"vendor"`
	SaaS        *bool               `json:"saas"`
	DNS         map[string][]string `json:"dns"`
}

// Vendor is a vendor's document.
type Vendor struct {
	Vendor      string   `json:"vendor"`
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Website     string   `json:"website"`
	Country     string   `json:"country"`
	Icon        string   `json:"icon"`
	CPEVendors  []string `json:"cpe_vendors"`
	Aliases     []string `json:"aliases"`
}

// Signal is a DNS signal's document. Its JSON keys, in this order, are canonical.
type Signal struct {
	Technology  string   `json:"technology" yaml:"technology"`
	RecordTypes []string `json:"record_types" yaml:"record_types"`
	Labels      []string `json:"labels" yaml:"labels"`
	Targets     []string `json:"targets" yaml:"targets"`
	TargetHosts []string `json:"target_hosts" yaml:"target_hosts"`
	ServiceType string   `json:"service_type" yaml:"service_type"`
	Confidence  float64  `json:"confidence" yaml:"confidence"`
}

// DecodeTechnology reads a technology record's document back.
func DecodeTechnology(doc json.RawMessage) (Technology, error) {
	var t Technology
	if err := json.Unmarshal(doc, &t); err != nil {
		return Technology{}, fmt.Errorf("companycollect: technology document: %w", err)
	}
	return t, nil
}

// DecodeVendor reads a vendor record's document back.
func DecodeVendor(doc json.RawMessage) (Vendor, error) {
	var v Vendor
	if err := json.Unmarshal(doc, &v); err != nil {
		return Vendor{}, fmt.Errorf("companycollect: vendor document: %w", err)
	}
	return v, nil
}

// DecodeSignal reads a DNS signal record's document back.
func DecodeSignal(doc json.RawMessage) (Signal, error) {
	var s Signal
	if err := json.Unmarshal(doc, &s); err != nil {
		return Signal{}, fmt.Errorf("companycollect: signal document: %w", err)
	}
	return s, nil
}

// DecodeTechnologyVendor reads a technology_vendor record's document: the vendor key.
func DecodeTechnologyVendor(doc json.RawMessage) (vendorKey string, err error) {
	var d struct {
		Vendor string `json:"vendor"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return "", fmt.Errorf("companycollect: technology vendor document: %w", err)
	}
	return d.Vendor, nil
}

// DecodeCategory reads a category record's document.
func DecodeCategory(doc json.RawMessage) (name string, priority int, err error) {
	var d struct {
		Name     string `json:"name"`
		Priority int    `json:"priority"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		return "", 0, fmt.Errorf("companycollect: category document: %w", err)
	}
	return d.Name, d.Priority, nil
}

// readFiles reads the files Read uses and returns them with their fingerprint: the six files,
// then every file in LogosDir (by name; a folder without it has none), so a logo
// changed alone gives a new version. data holds the six files, logos the logos by file name.
func readFiles(fsys fs.FS) (data, logos map[string][]byte, fingerprint string, err error) {
	h := sha256.New()
	add := func(rel string, b []byte) {
		fmt.Fprintf(h, "%d:%s\n%d:", len(rel), rel, len(b))
		h.Write(b)
		h.Write([]byte{'\n'})
	}
	data = make(map[string][]byte, len(files))
	for _, rel := range files {
		b, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return nil, nil, "", fmt.Errorf("companycollect: %s: %s", rel, reason(err))
		}
		data[rel] = b
		add(rel, b)
	}
	logos = map[string][]byte{}
	entries, err := fs.ReadDir(fsys, LogosDir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, nil, "", fmt.Errorf("companycollect: %s: %s", LogosDir, reason(err))
	}
	for _, e := range entries { // sorted by name
		if !e.Type().IsRegular() {
			continue
		}
		rel := LogosDir + "/" + e.Name()
		b, err := fs.ReadFile(fsys, rel)
		if err != nil {
			return nil, nil, "", fmt.Errorf("companycollect: %s: %s", rel, reason(err))
		}
		logos[e.Name()] = b
		add(rel, b)
	}
	return data, logos, hex.EncodeToString(h.Sum(nil)), nil
}

// Fingerprint is the hash of the files Read uses: the version of the batch Read would give,
// without parsing them.
func Fingerprint(fsys fs.FS) (string, error) {
	_, _, f, err := readFiles(fsys)
	return f, err
}

// Read turns the files of fsys into one batch. It writes nothing. The batch's
// icons are the logos the vendors name (kind vendor, once per file); the warnings name a logo
// that is left out (no plain file name, no such file, or not SVG or PNG), never a byte of it.
func Read(fsys fs.FS) (source.Batch, []string, error) {
	data, logoFiles, fingerprint, err := readFiles(fsys)
	if err != nil {
		return source.Batch{}, nil, err
	}
	batch := source.Batch{Source: source.CompanyCollect, Version: fingerprint}
	fail := func(rel string, err error) (source.Batch, []string, error) {
		return source.Batch{}, nil, fmt.Errorf("companycollect: %s: %w", rel, err)
	}
	logos := map[string]bool{}

	var recs []source.Record
	add := func(kind, key string, doc []byte) {
		recs = append(recs, source.Record{Kind: kind, Key: key, Document: doc})
	}

	// technologies, categories: an object of objects, the key is the record's key.
	for _, f := range []struct{ rel, kind string }{{files[0], KindTechnology}, {files[1], KindCategory}} {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(data[f.rel], &m); err != nil {
			return fail(f.rel, fmt.Errorf("expected an object keyed by name: %w", err))
		}
		if len(m) == 0 {
			return fail(f.rel, fmt.Errorf("no entries"))
		}
		for k, doc := range m {
			if f.kind == KindTechnology {
				if !isObject(doc) {
					return fail(f.rel, fmt.Errorf("technology %q: not an object", k))
				}
				if _, err := DecodeTechnology(doc); err != nil {
					return fail(f.rel, fmt.Errorf("technology %q: %w", k, err))
				}
			} else {
				if !isObject(doc) {
					return fail(f.rel, fmt.Errorf("category %q: not an object", k))
				}
				name, _, err := DecodeCategory(doc)
				if err != nil {
					return fail(f.rel, fmt.Errorf("category %q: %w", k, err))
				}
				if name == "" {
					return fail(f.rel, fmt.Errorf("category %q: no name", k))
				}
			}
			c, err := compact(doc)
			if err != nil {
				return fail(f.rel, err)
			}
			add(f.kind, k, c)
		}
	}

	var vf struct {
		Vendors []json.RawMessage `json:"vendors"`
	}
	if err := json.Unmarshal(data[files[2]], &vf); err != nil {
		return fail(files[2], fmt.Errorf(`expected {"vendors": [...]}: %w`, err))
	}
	seenVendor := map[string]bool{}
	for _, doc := range vf.Vendors {
		v, err := DecodeVendor(doc)
		if err != nil {
			return fail(files[2], err)
		}
		if v.Vendor == "" {
			return fail(files[2], fmt.Errorf("a vendor has no vendor key"))
		}
		if seenVendor[v.Vendor] {
			return fail(files[2], fmt.Errorf("vendor %q appears twice", v.Vendor))
		}
		seenVendor[v.Vendor] = true
		if v.Icon != "" {
			logos[v.Icon] = true
		}
		c, err := compact(doc)
		if err != nil {
			return fail(files[2], err)
		}
		add(KindVendor, v.Vendor, c)
	}

	var tv map[string]string
	if err := json.Unmarshal(data[files[3]], &tv); err != nil {
		return fail(files[3], fmt.Errorf("expected an object of technology name to vendor key: %w", err))
	}
	for tech, vendor := range tv {
		doc, err := json.Marshal(map[string]string{"vendor": vendor})
		if err != nil {
			return fail(files[3], err)
		}
		add(KindTechnologyVendor, tech, doc)
	}

	var af struct {
		Aliases []json.RawMessage `json:"aliases"`
	}
	if err := json.Unmarshal(data[files[4]], &af); err != nil {
		return fail(files[4], fmt.Errorf(`expected {"aliases": [...]}: %w`, err))
	}
	seenAlias := map[string]bool{}
	for _, doc := range af.Aliases {
		var a struct {
			Alias string `json:"alias"`
		}
		if err := json.Unmarshal(doc, &a); err != nil || a.Alias == "" {
			return fail(files[4], fmt.Errorf("an alias needs an \"alias\" text"))
		}
		if seenAlias[a.Alias] {
			return fail(files[4], fmt.Errorf("alias %q appears twice", a.Alias))
		}
		seenAlias[a.Alias] = true
		c, err := compact(doc)
		if err != nil {
			return fail(files[4], err)
		}
		add(KindTechnologyAlias, a.Alias, c)
	}

	var sf struct {
		Signals []Signal `yaml:"signals"`
	}
	if err := yaml.Unmarshal(data[files[5]], &sf); err != nil {
		return fail(files[5], err)
	}
	if len(sf.Signals) == 0 {
		return fail(files[5], fmt.Errorf("no signals"))
	}
	seenSignal := map[string]bool{}
	for _, s := range sf.Signals {
		for _, l := range []*[]string{&s.RecordTypes, &s.Labels, &s.Targets, &s.TargetHosts} {
			if *l == nil {
				*l = []string{}
			}
		}
		doc, err := json.Marshal(s)
		if err != nil {
			return fail(files[5], err)
		}
		sum := sha256.Sum256(doc)
		key := s.Technology + "#" + hex.EncodeToString(sum[:])[:12]
		if seenSignal[key] { // the same signal written twice
			continue
		}
		seenSignal[key] = true
		add(KindDNSSignal, key, doc)
	}

	sort.SliceStable(recs, func(i, j int) bool {
		if recs[i].Kind != recs[j].Kind {
			return recs[i].Kind < recs[j].Kind
		}
		return recs[i].Key < recs[j].Key
	})
	batch.Records = recs
	var warnings []string
	for _, name := range slices.Sorted(maps.Keys(logos)) {
		b, ok := logoFiles[name]
		var problem string
		switch {
		case !source.IconNameOK(name):
			problem = "it is not a plain file name"
		case !ok:
			problem = "there is no such file in " + LogosDir
		default:
			_, problem = source.IconType(name, b)
		}
		if problem != "" {
			warnings = append(warnings, fmt.Sprintf("logo %q: %s; it is left out", name, problem))
			continue
		}
		batch.Icons = append(batch.Icons, source.Icon{Kind: source.IconVendor, Name: name, Data: b})
	}
	return batch, warnings, nil
}

func isObject(doc []byte) bool {
	return len(bytes.TrimSpace(doc)) > 0 && bytes.TrimSpace(doc)[0] == '{'
}

func compact(doc []byte) ([]byte, error) {
	var b bytes.Buffer
	if err := json.Compact(&b, doc); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// reason is the error without the path the file system puts in it.
func reason(err error) string {
	if pe, ok := err.(*fs.PathError); ok {
		return pe.Err.Error()
	}
	return err.Error()
}
