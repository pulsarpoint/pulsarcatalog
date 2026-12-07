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

// LocalExport is what the database holds of the definitions: the product records of the
// source local (key to document), the plain-protocol marks and the edit marks.
type LocalExport struct {
	Definitions map[string]json.RawMessage `json:"definitions"`
	Protocols   []string                   `json:"protocols"`
	Marks       map[string]string          `json:"marks"`
}

// productFieldOrder is the json names of Product's fields, in declaration order.
var productFieldOrder = func() []string {
	t := reflect.TypeOf(Product{})
	out := make([]string, 0, t.NumField())
	for i := 0; i < t.NumField(); i++ {
		out = append(out, strings.Split(t.Field(i).Tag.Get("json"), ",")[0])
	}
	return out
}()

// productFile renders a product document as a file: the keys of Product first, in its
// order, any other key after them sorted; 2-space indent and a trailing newline.
func productFile(doc json.RawMessage) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(doc, &obj); err != nil || obj == nil {
		return nil, fmt.Errorf("expected a JSON object")
	}
	var rest []string
	for k := range obj {
		if !slices.Contains(productFieldOrder, k) {
			rest = append(rest, k)
		}
	}
	sort.Strings(rest)
	var b bytes.Buffer
	b.WriteByte('{')
	n := 0
	for _, k := range append(slices.Clone(productFieldOrder), rest...) {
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
// definition, protocols.json, and each edit mark merged into pulled.json (appended to its
// key's list, never removed).
func WriteFolder(dir string, e LocalExport) error {
	fail := func(what string, err error) error { return fmt.Errorf("local: write %s: %w", what, err) }
	if err := os.MkdirAll(filepath.Join(dir, ProductsDir), 0o755); err != nil {
		return fail(ProductsDir, err)
	}
	for key, doc := range e.Definitions {
		if key == "" || strings.ContainsAny(key, `/\`) || strings.HasPrefix(key, ".") {
			return fail("product", fmt.Errorf("the key %q is not a file name", key))
		}
		b, err := productFile(doc)
		if err != nil {
			return fail(ProductsDir+"/"+key+".json", err)
		}
		if err := os.WriteFile(filepath.Join(dir, ProductsDir, key+".json"), b, 0o644); err != nil {
			return fail(ProductsDir+"/"+key+".json", err)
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

	pulled, err := ReadPulled(os.DirFS(dir))
	if err != nil {
		return err
	}
	for key, mark := range e.Marks {
		if !slices.Contains(pulled[key], mark) {
			pulled[key] = append(pulled[key], mark)
		}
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
// pulled.json: edits made in the database that git does not have yet. A pulled.json that
// cannot be read counts as empty.
func Guard(fsys fs.FS, e LocalExport) []string {
	pulled, err := ReadPulled(fsys)
	if err != nil {
		pulled = nil
	}
	var out []string
	for key, mark := range e.Marks {
		if !slices.Contains(pulled[key], mark) {
			out = append(out, key)
		}
	}
	sort.Strings(out)
	return out
}
