package wappalyzer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/fs"
	"sort"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// Read turns the fork's src/ directory (fsys is rooted there) at one commit into raw
// records: one "technology" record per technology (key = its name), one "category" and
// one "group" record per entry (key = the id as the fork's file writes it). A record's
// document is the object as the fork has it, compacted.
//
// The warnings name a technology that is in two files (the later one is dropped) and a
// technology whose document is not a JSON object (it is dropped). A file that is not
// valid JSON is an error naming the file.
func Read(fsys fs.FS, commit string) (source.Batch, []string, error) {
	if !refRE.MatchString(commit) {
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
			b.Records = append(b.Records, source.Record{Kind: c.kind, Key: key, Document: doc})
		}
	}

	files, err := fs.Glob(fsys, "technologies/*.json")
	if err != nil {
		return source.Batch{}, nil, err
	}
	sort.Strings(files)
	seen := map[string]string{}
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
			b.Records = append(b.Records, source.Record{Kind: "technology", Key: name, Document: doc})
		}
	}
	return b, warnings, nil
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
