package local

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
)

// LocalExport is what the database holds of the definitions: the product and network
// service records of the source local (key to document), the plain-protocol marks, and
// the edit marks scoped by definition kind.
type LocalExport struct {
	Definitions         map[string]json.RawMessage `json:"definitions"`
	NetworkServices     map[string]json.RawMessage `json:"network_services,omitempty"`
	NmapIgnores         json.RawMessage            `json:"nmap_ignores,omitempty"`
	Protocols           []string                   `json:"protocols"`
	Marks               map[string]string          `json:"marks"`
	NetworkServiceMarks map[string]string          `json:"network_service_marks,omitempty"`
	NmapIgnoreMarks     map[string]string          `json:"nmap_ignore_marks,omitempty"`
}

func fieldOrder(t reflect.Type) []string {
	out := make([]string, 0, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		out = append(out, strings.Split(t.Field(i).Tag.Get("json"), ",")[0])
	}
	return out
}

// productFieldOrder and networkServiceFieldOrder are the json names of Product's and
// NetworkService's fields, in declaration order.
var (
	productFieldOrder        = fieldOrder(reflect.TypeOf(Product{}))
	networkServiceFieldOrder = fieldOrder(reflect.TypeOf(NetworkService{}))
)

// orderedFile renders a JSON object with known fields first (in order), any other key
// after them sorted; 2-space indent and a trailing newline.
func orderedFile(doc json.RawMessage, order []string) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(doc, &obj); err != nil || obj == nil {
		return nil, fmt.Errorf("expected a JSON object")
	}
	var rest []string
	for k := range obj {
		if !slices.Contains(order, k) {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	var b bytes.Buffer
	b.WriteByte('{')
	n := 0
	for _, k := range append(slices.Clone(order), rest...) {
		v, ok := obj[k]
		if !ok {
			continue
		}
		if n > 0 {
			b.WriteByte(',')
		}
		n++
		kb, _ := json.Marshal(k)
		b.Write(kb)
		b.WriteByte(':')
		b.Write(v)
	}
	b.WriteByte('}')
	var out bytes.Buffer
	if err := json.Indent(&out, b.Bytes(), "", "  "); err != nil {
		return nil, err
	}
	out.WriteByte('\n')
	return out.Bytes(), nil
}

func marshalFile(v any) ([]byte, error) {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WriteFolder writes the export into the checkout dir: products/<key>.json for every
// product definition, network_services/<key>.json for every network service, protocols.json,
// and each edit mark merged into pulled.json (scoped by kind, appended to its key's list,
// never removed).
func WriteFolder(dir string, e LocalExport) error {
	fail := func(what string, err error) error { return fmt.Errorf("local: write %s: %w", what, err) }
	if err := os.MkdirAll(filepath.Join(dir, ProductsDir), 0o755); err != nil {
		return fail(ProductsDir, err)
	}
	for key, doc := range e.Definitions {
		if key == "" || strings.ContainsAny(key, `/\`) || strings.HasPrefix(key, ".") {
			return fail("product", fmt.Errorf("the key %q is not a file name", key))
		}
		b, err := orderedFile(doc, productFieldOrder)
		if err != nil {
			return fail(ProductsDir+"/"+key+".json", err)
		}
		if err := os.WriteFile(filepath.Join(dir, ProductsDir, key+".json"), b, 0o644); err != nil {
			return fail(ProductsDir+"/"+key+".json", err)
		}
	}
	if len(e.NetworkServices) > 0 {
		if err := os.MkdirAll(filepath.Join(dir, NetworkServicesDir), 0o755); err != nil {
			return fail(NetworkServicesDir, err)
		}
		for key, doc := range e.NetworkServices {
			if key == "" || strings.ContainsAny(key, `/\`) || strings.HasPrefix(key, ".") {
				return fail("network_service", fmt.Errorf("the key %q is not a file name", key))
			}
			b, err := orderedFile(doc, networkServiceFieldOrder)
			if err != nil {
				return fail(NetworkServicesDir+"/"+key+".json", err)
			}
			if err := os.WriteFile(filepath.Join(dir, NetworkServicesDir, key+".json"), b, 0o644); err != nil {
				return fail(NetworkServicesDir+"/"+key+".json", err)
			}
		}
	}
	protocols := slices.Clone(e.Protocols)
	if protocols == nil {
		protocols = []string{}
	}
	sort.Strings(protocols)
	b, err := marshalFile(protocols)
	if err != nil {
		return fail(ProtocolsFile, err)
	}
	if err := os.WriteFile(filepath.Join(dir, ProtocolsFile), b, 0o644); err != nil {
		return fail(ProtocolsFile, err)
	}
	if len(e.NmapIgnores) > 0 {
		ignores, err := DecodeNmapIgnores(e.NmapIgnores)
		if err != nil {
			return fail(NmapIgnoresFile, err)
		}
		norm, err := NormalizeNmapIgnores(ignores)
		if err != nil {
			return fail(NmapIgnoresFile, err)
		}
		ib, err := marshalFile(norm)
		if err != nil {
			return fail(NmapIgnoresFile, err)
		}
		if err := os.WriteFile(filepath.Join(dir, NmapIgnoresFile), ib, 0o644); err != nil {
			return fail(NmapIgnoresFile, err)
		}
	}

	pulled, err := ReadPulled(os.DirFS(dir))
	if err != nil {
		return err
	}
	for key, mark := range e.Marks {
		pulled.Add(KindProduct, key, mark)
	}
	for key, mark := range e.NetworkServiceMarks {
		pulled.Add(KindNetworkService, key, mark)
	}
	for key, mark := range e.NmapIgnoreMarks {
		pulled.Add(KindNmapIgnore, key, mark)
	}
	b, err = marshalFile(pulled)
	if err != nil {
		return fail(PulledFile, err)
	}
	if err := os.WriteFile(filepath.Join(dir, PulledFile), b, 0o644); err != nil {
		return fail(PulledFile, err)
	}
	return nil
}

// Guard returns, sorted, the keys whose edit mark in the export is not in the folder's
// pulled.json: edits made in the database that git does not have yet. Product keys appear as
// "<key>", network service keys as "network_service:<key>" so a shared key never collides.
// A pulled.json that cannot be read counts as empty.
func Guard(fsys fs.FS, e LocalExport) []string {
	pulled, err := ReadPulled(fsys)
	if err != nil {
		pulled = NewPulled()
	}
	var out []string
	for key, mark := range e.Marks {
		if !pulled.Has(KindProduct, key, mark) {
			out = append(out, key)
		}
	}
	for key, mark := range e.NetworkServiceMarks {
		if !pulled.Has(KindNetworkService, key, mark) {
			out = append(out, KindNetworkService+":"+key)
		}
	}
	for key, mark := range e.NmapIgnoreMarks {
		if !pulled.Has(KindNmapIgnore, key, mark) {
			out = append(out, KindNmapIgnore+":"+key)
		}
	}
	sort.Strings(out)
	return out
}
