package wappalyzer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"slices"
	"sort"
	"strconv"

	"github.com/pulsarpoint/pulsarcatalog/internal/github"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// Read turns the fork's src/ directory (fsys is rooted there) at one commit into raw
// records: one "technology" record per technology (key = its name), one "category" and
// one "group" record per entry (key = the id as the fork's file writes it). A record's
// document is the object as the fork has it, compacted.
//
// The warnings name a technology that is in two files (the later one is dropped), a
// technology whose document is not a JSON object or that Parse cannot read, and a category
// or group the merge cannot read (each is dropped, so one mistyped entry never stops a
// merge). A warning names the entry, its file (relative to src/) and a short reason, never
// a value of the document. A file that is not valid JSON is an error naming the file.
func Read(fsys fs.FS, commit string) (source.Batch, []string, error) {
	if !github.ValidRef(commit) {
		return source.Batch{}, nil, fmt.Errorf("wappalyzer: commit %q is not 40 lowercase hex characters", commit)
	}
	b := source.Batch{Source: source.Wappalyzer, Version: commit}
	var warnings []string

	for _, c := range []struct{ file, kind string }{{"categories.json", "category"}, {"groups.json", "group"}} {
		entries, err := readObject(fsys, c.file)
		if err != nil {
			return source.Batch{}, nil, err
		}
		for _, key := range sortedKeys(entries) {
			doc, err := compact(entries[key])
			if err != nil {
				return source.Batch{}, nil, fmt.Errorf("wappalyzer: %s: %q: %w", c.file, key, err)
			}
			if reason := entryProblem(c.kind, key, doc); reason != "" {
				warnings = append(warnings, fmt.Sprintf("%s %q in %s cannot be read (%s); it is dropped", c.kind, key, c.file, reason))
				continue
			}
			b.Records = append(b.Records, source.Record{Kind: c.kind, Key: key, Document: doc})
		}
	}

	files, err := fs.Glob(fsys, "technologies/*.json")
	if err != nil {
		return source.Batch{}, nil, err
	}
	sort.Strings(files)
	seen := map[string]string{}
	icons := map[string]bool{} // the icon file names the kept technologies name
	for _, f := range files {
		entries, err := readObject(fsys, f)
		if err != nil {
			return source.Batch{}, nil, err
		}
		for _, name := range sortedKeys(entries) {
			if prev, dup := seen[name]; dup {
				warnings = append(warnings, fmt.Sprintf("technology %q is in both %s and %s; the one in %s is dropped", name, prev, f, f))
				continue
			}
			seen[name] = f
			doc, err := compact(entries[name])
			if err != nil {
				return source.Batch{}, nil, fmt.Errorf("wappalyzer: %s: %q: %w", f, name, err)
			}
			if len(doc) == 0 || doc[0] != '{' {
				warnings = append(warnings, fmt.Sprintf("technology %q in %s is not a JSON object; it is dropped", name, f))
				continue
			}
			tech, _, err := Parse(name, doc)
			if err != nil {
				warnings = append(warnings, fmt.Sprintf("technology %q in %s cannot be read (%s); it is dropped", name, f, reason(err)))
				continue
			}
			if tech.Icon != "" {
				icons[tech.Icon] = true
			}
			b.Records = append(b.Records, source.Record{Kind: "technology", Key: name, Document: doc})
		}
	}
	b.Icons, warnings = readIcons(fsys, icons, warnings)
	return b, warnings, nil
}

// IconsDir is where the archive's icon files are, under src/.
const IconsDir = "images/icons"

// readIcons reads the icon file of every name in names (sorted), kind product. A name that is
// no plain file name, a file that is missing, and a file that is not SVG or PNG by its name
// and its start are left out, each with a warning naming it.
func readIcons(fsys fs.FS, names map[string]bool, warnings []string) ([]source.Icon, []string) {
	var out []source.Icon
	for _, name := range slices.Sorted(maps.Keys(names)) {
		if !source.IconNameOK(name) {
			warnings = append(warnings, fmt.Sprintf("icon %q is not a plain file name; it is left out", name))
			continue
		}
		data, err := fs.ReadFile(fsys, IconsDir+"/"+name)
		if err != nil {
			why := "it cannot be read"
			if errors.Is(err, fs.ErrNotExist) {
				why = "there is no such file"
			}
			warnings = append(warnings, fmt.Sprintf("icon %q: %s in %s; it is left out", name, why, IconsDir))
			continue
		}
		if _, problem := source.IconType(name, data); problem != "" {
			warnings = append(warnings, fmt.Sprintf("icon %q in %s: %s; it is left out", name, IconsDir, problem))
			continue
		}
		out = append(out, source.Icon{Kind: source.IconProduct, Name: name, Data: data})
	}
	return out, warnings
}

// entryProblem gives why the merge could not read a category or group entry ("" = it can):
// a category's key is its numeric id, and both documents decode into the merge's shape.
func entryProblem(kind, key string, doc json.RawMessage) string {
	var err error
	switch kind {
	case "category":
		if _, aerr := strconv.Atoi(key); aerr != nil {
			return "the key is not a number"
		}
		var d struct {
			Groups   []int  `json:"groups"`
			Name     string `json:"name"`
			Priority int    `json:"priority"`
		}
		err = json.Unmarshal(doc, &d)
	case "group":
		var d struct {
			Name string `json:"name"`
		}
		err = json.Unmarshal(doc, &d)
	}
	if err != nil {
		return reason(err)
	}
	return ""
}

// reason describes a decoding error in a few fixed words and the field's name, never with
// a value of the document.
func reason(err error) string {
	var te *json.UnmarshalTypeError
	if errors.As(err, &te) && te.Field != "" {
		return fmt.Sprintf("the field %q has a value of the wrong type", te.Field)
	}
	return "it is not in the shape of its kind"
}

func readObject(fsys fs.FS, name string) (map[string]json.RawMessage, error) {
	data, err := fs.ReadFile(fsys, name)
	if err != nil {
		return nil, fmt.Errorf("wappalyzer: %w", err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("wappalyzer: %s: %w", name, err)
	}
	return m, nil
}

func compact(raw json.RawMessage) (json.RawMessage, error) {
	var buf bytes.Buffer
	if err := json.Compact(&buf, raw); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func sortedKeys(m map[string]json.RawMessage) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
