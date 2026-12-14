// Package nuclei reads Nuclei template files. It only reads: nothing here runs a template, a
// helper file or Nuclei.
package nuclei

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Template is one template file's facts.
type Template struct {
	Path, ID, Name, Severity string
	Authors, Tags, CVEs      []string        // CVEs upper-cased, checked, distinct, sorted
	Verified                 bool            // info.metadata.verified
	Runs                     []string        // stored names, sorted, distinct
	UnknownKeys              []string        // sorted
	Workflow                 bool            // Runs has "workflows"
	SignatureLine            bool            // a line that starts "# digest: "
	SHA256                   string          // of the file
	Body                     string          // sha256 of the check without info or helpers
	Helpers                  []string        // candidate helper paths it names, sorted, distinct
	Info                     json.RawMessage // the info block as JSON
	Content                  []byte
}

// ErrNotATemplate is returned for YAML that parses and lacks a top-level id or info.
var ErrNotATemplate = errors.New("not a template")

var (
	idPattern  = regexp.MustCompile(`^([a-zA-Z0-9]+[-_])*[a-zA-Z0-9]+$`)
	cvePattern = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

// runNames maps a top-level key to the name stored for what it runs.
var runNames = map[string]string{
	"http": "http", "requests": "http", "dns": "dns", "file": "file", "tcp": "tcp", "network": "tcp",
	"headless": "headless", "ssl": "ssl", "websocket": "websocket", "whois": "whois",
	"code": "code", "javascript": "javascript", "workflows": "workflows",
}

var otherKnownKeys = map[string]bool{
	"id": true, "info": true, "flow": true, "variables": true, "constants": true,
	"self-contained": true, "stop-at-first-match": true, "signature": true,
}

var severities = map[string]bool{"info": true, "low": true, "medium": true, "high": true, "critical": true, "unknown": true}

// quotedRunes is the most runes of one value from a file (an id, a key, the YAML parser's text)
// that an error of Parse quotes: a reason is stored and shown, and a file may hold an id of
// megabytes. Cut marks what it drops.
const quotedRunes = 200

// The caps of what one template says, four times what was measured on 2026-12-14 in the real
// archives (official 129694c, WordPress 31913f9; nuclei-final/logs/measure-*.log). Variables so
// a test can lower them.
var (
	// maxIDBytes: the longest id is 126 bytes (WordPress,
	// 2024/CVE-2024-29798-gratisfaction_…-1f2135ab-ef76-4539-81ad-51abc4e051ce.yaml; official's
	// longest is 57). A key of the tables' indexes holds at most 2,704 bytes: a longer id failed
	// the whole import.
	maxIDBytes = 4 * 126
	// maxHelperNames is the most helper paths one template may name: the most of a real template
	// is 2 (official, http/fuzzing/header-command-injection.yaml; 263 of official's 14,754 name one
	// or two, none of WordPress's 95,454 names any). An import's fingerprints join every name with
	// every staged helper file, while the import holds its source's lock and the staging tables'.
	maxHelperNames = 4 * 2
)

// Parse reads one file. helperFolders are the source's (each ends "/"). Its error starts with
// path; every value from the file in it is cut to quotedRunes.
func Parse(path string, data []byte, helperFolders []string) (Template, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc any
	if err := dec.Decode(&doc); err != nil {
		if errors.Is(err, io.EOF) {
			return Template{}, ErrNotATemplate
		}
		return Template{}, fmt.Errorf("%s: %s", path, Cut(err.Error(), quotedRunes))
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return Template{}, fmt.Errorf("%s: more than one YAML document", path)
		}
		return Template{}, fmt.Errorf("%s: %s", path, Cut(err.Error(), quotedRunes))
	}
	top, ok := doc.(map[string]any)
	if !ok {
		if _, isAny := doc.(map[any]any); isAny {
			return Template{}, fmt.Errorf("%s: a map key is not a string", path)
		}
		return Template{}, ErrNotATemplate
	}
	idValue, hasID := top["id"]
	info, infoIsMap := top["info"].(map[string]any)
	if !hasID || idValue == nil || top["info"] == nil || (!infoIsMap && !isAnyMap(top["info"])) {
		return Template{}, ErrNotATemplate
	}

	// Every value must be one JSON can hold; the walk also finds the helpers and U+0000.
	t := Template{Path: path, Content: data}
	w := walker{folders: helperFolders, helpers: map[string]bool{}}
	for k, v := range top {
		w.nul = w.nul || strings.ContainsRune(k, 0) // a top-level key lands in UnknownKeys
		if err := w.walk(v, k == "info"); err != nil {
			return Template{}, fmt.Errorf("%s: %s: %w", path, Cut(k, quotedRunes), err)
		}
	}
	if !infoIsMap {
		return Template{}, fmt.Errorf("%s: info: a map key is not a string", path)
	}
	if w.nul {
		return Template{}, fmt.Errorf("%s: U+0000 in info or a kept text", path)
	}

	id, isString := idValue.(string)
	if !isString || !idPattern.MatchString(id) {
		return Template{}, fmt.Errorf("%s: bad template id %q", path, Cut(fmt.Sprint(idValue), quotedRunes))
	}
	if len(id) > maxIDBytes {
		return Template{}, fmt.Errorf("%s: the template id is %d bytes, over the cap of %d", path, len(id), maxIDBytes)
	}
	t.ID = id
	if len(w.helpers) > maxHelperNames {
		return Template{}, fmt.Errorf("%s: it names %d helper paths, over the cap of %d", path, len(w.helpers), maxHelperNames)
	}

	infoJSON, err := json.Marshal(info)
	if err != nil {
		return Template{}, fmt.Errorf("%s: info: %s", path, Cut(err.Error(), quotedRunes))
	}
	t.Info = infoJSON

	bodyMap := make(map[string]any, len(top))
	for k, v := range top {
		if k != "info" {
			bodyMap[k] = v
		}
	}
	body, err := json.Marshal(bodyMap)
	if err != nil {
		return Template{}, fmt.Errorf("%s: %s", path, Cut(err.Error(), quotedRunes))
	}
	t.Body = hexSHA(body)
	t.SHA256 = hexSHA(data)

	runs := map[string]bool{}
	for k := range top {
		switch name, runs1 := runNames[k]; {
		case runs1:
			runs[name] = true
		case !otherKnownKeys[k]:
			t.UnknownKeys = append(t.UnknownKeys, k)
		}
	}
	t.Runs = sortedKeys(runs)
	sort.Strings(t.UnknownKeys)
	t.Workflow = runs["workflows"]
	t.SignatureLine = hasSignatureLine(data)
	t.Helpers = sortedKeys(w.helpers)

	t.Name, _ = info["name"].(string)
	t.Authors = textOrList(info["author"])
	t.Tags = textOrList(info["tags"])
	if s, ok := info["severity"].(string); ok && s != "" {
		t.Severity = strings.ToLower(s)
		if !severities[t.Severity] {
			t.Severity = "unknown"
		}
	}
	if md, ok := info["metadata"].(map[string]any); ok {
		t.Verified, _ = md["verified"].(bool)
	}
	if cl, ok := info["classification"].(map[string]any); ok {
		t.CVEs = cveIDs(cl["cve-id"])
	}
	return t, nil
}

func isAnyMap(v any) bool { _, ok := v.(map[any]any); return ok }

type walker struct {
	folders []string
	helpers map[string]bool
	nul     bool // U+0000 inside info or a helper path
}

// walk checks that v holds only what JSON can (string keys, finite numbers), notes U+0000 in
// info, and collects helper paths from strings outside info.
func (w *walker) walk(v any, inInfo bool) error {
	switch v := v.(type) {
	case string:
		if inInfo {
			w.nul = w.nul || strings.ContainsRune(v, 0)
			return nil
		}
		for _, f := range w.folders {
			if strings.HasPrefix(v, f) {
				w.nul = w.nul || strings.ContainsRune(v, 0)
				w.helpers[v] = true
				break
			}
		}
	case map[string]any:
		for k, x := range v {
			if inInfo {
				w.nul = w.nul || strings.ContainsRune(k, 0)
			}
			if err := w.walk(x, inInfo); err != nil {
				return err
			}
		}
	case map[any]any:
		return errors.New("a map key is not a string")
	case []any:
		for _, x := range v {
			if err := w.walk(x, inInfo); err != nil {
				return err
			}
		}
	}
	return nil
}

func hexSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func hasSignatureLine(data []byte) bool {
	for line := range bytes.SplitSeq(data, []byte("\n")) {
		if bytes.HasPrefix(line, []byte("# digest: ")) {
			return true
		}
	}
	return false
}

// textOrList reads a comma-separated string or a list of strings; empty items are dropped.
func textOrList(v any) []string {
	var parts []string
	switch v := v.(type) {
	case string:
		parts = strings.Split(v, ",")
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				parts = append(parts, strings.Split(s, ",")...)
			}
		}
	}
	var out []string
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// cveIDs keeps the values of a classification.cve-id that are CVE ids: upper-cased, distinct, sorted.
func cveIDs(v any) []string {
	seen := map[string]bool{}
	for _, s := range textOrList(v) {
		if s = strings.ToUpper(s); cvePattern.MatchString(s) {
			seen[s] = true
		}
	}
	return sortedKeys(seen)
}
