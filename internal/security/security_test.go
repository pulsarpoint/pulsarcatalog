package security_test

import (
	"bytes"
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/pulsarpoint/pulsarcatalog/internal/security"
)

// U+0000 anywhere in a text of a value is found, in nested structs and slices too.
func TestHasNUL(t *testing.T) {
	clean := security.CVE{ID: "CVE-2024-1", Title: "a", CWEs: []string{"CWE-1"},
		Affected: []security.NameAffected{{Vendor: "v"}}, CPEs: []security.CPEMatch{{Vendor: "x"}}}
	if security.HasNUL(clean) || security.HasNUL(&clean) || security.HasNUL("text") {
		t.Fatal("a clean value has U+0000")
	}
	for name, edit := range map[string]func(c *security.CVE){
		"title":    func(c *security.CVE) { c.Title = "a\x00b" },
		"cwe":      func(c *security.CVE) { c.CWEs = []string{"\x00"} },
		"vector":   func(c *security.CVE) { c.CVSS.Vector = "\x00" },
		"affected": func(c *security.CVE) { c.Affected[0].Product = "p\x00" },
		"cpe":      func(c *security.CVE) { c.CPEs[0].Rest = "\x00" },
	} {
		c := clean
		c.CWEs = slices.Clone(clean.CWEs)
		c.Affected = slices.Clone(clean.Affected)
		c.CPEs = slices.Clone(clean.CPEs)
		edit(&c)
		if !security.HasNUL(c) {
			t.Errorf("%s: U+0000 not found", name)
		}
	}
	if !security.HasNUL(security.NVDItem{ID: "CVE-2024-1", Status: "\x00"}) {
		t.Error("an NVD item's status: U+0000 not found")
	}
}

func TestReadCPEMatch(t *testing.T) {
	cases := []struct {
		name     string
		source   string
		criteria string
		bounds   [4]string
		want     security.CPEMatch
	}{
		{"ranges and wildcards", "nvd", `cpe:2.3:a:OpenBSD:OpenSSH:*:*:*:*:*:*:*:*`, [4]string{"8.5", "", "", "9.8"},
			security.CPEMatch{Source: "nvd", Part: "a", Vendor: "openbsd", Product: "openssh", StartIncluding: "8.5", EndExcluding: "9.8"}},
		{"escaped colon, update and rest", "nvd", `cpe:2.3:a:example:foo\:bar:1.2:p1:*:*:*:wordpress:*:*`, [4]string{},
			security.CPEMatch{Source: "nvd", Part: "a", Vendor: "example", Product: "foo:bar", Version: "1.2", Update: "p1", Rest: "*:*:*:wordpress:*:*"}},
		{"uri form, NA version", "cna", `cpe:/o:linux:linux_kernel:-`, [4]string{},
			security.CPEMatch{Source: "cna", Part: "o", Vendor: "linux", Product: "linux_kernel", Version: "-"}},
		{"literal hyphen is not NA", "nvd", `cpe:2.3:a:example:tool:\-:*:*:*:*:*:*:*`, [4]string{},
			security.CPEMatch{Source: "nvd", Part: "a", Vendor: "example", Product: "tool", Version: `\-`}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := security.ReadCPEMatch(c.source, c.criteria, c.bounds[0], c.bounds[1], c.bounds[2], c.bounds[3])
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Fatalf("got %+v, want %+v", got, c.want)
			}
		})
	}
	for _, bad := range []string{`cpe:2.3:a:*:openssh:*:*:*:*:*:*:*:*`, `cpe:2.3:a:openbsd:open*:*:*:*:*:*:*:*:*`, `cpe:2.3:x:a:b:*:*:*:*:*:*:*:*`, `not a cpe`} {
		if m, err := security.ReadCPEMatch("nvd", bad, "", "", "", ""); err == nil {
			t.Errorf("%q: want an error, got %+v", bad, m)
		}
	}
}

func TestNormalCVE(t *testing.T) {
	if id, ok := security.NormalCVE(" cve-2024-3400 "); !ok || id != "CVE-2024-3400" {
		t.Fatalf("got %q %v", id, ok)
	}
	if id, ok := security.NormalCVE("CVE-2021-1234567"); !ok || id != "CVE-2021-1234567" {
		t.Fatalf("a long number: got %q %v", id, ok)
	}
	for _, bad := range []string{"CVE-2024-123", "OSVDB-58726", "CVE-2024-3400;x", "CVE-24-3400", "", "  "} {
		if id, ok := security.NormalCVE(bad); ok {
			t.Errorf("%q: accepted as %q", bad, id)
		}
	}
}

// U+0000 is found in an exploit's texts and anywhere inside its decoded details; the six
// characters of an escaped backslash followed by u0000 are not U+0000.
func TestExploitHasNUL(t *testing.T) {
	plain := security.Exploit{CVE: "CVE-2024-3400", SourceID: "51234", Title: "t", URL: "https://www.exploit-db.com/exploits/51234",
		Published: "2024-04-17", Level: security.LevelPoC, Details: json.RawMessage(`{"id":51234,"codes":["CVE-2024-3400"]}`)}
	with := func(edit func(e *security.Exploit)) security.Exploit {
		e := plain
		edit(&e)
		return e
	}
	details := func(s string) security.Exploit {
		return with(func(e *security.Exploit) { e.Details = json.RawMessage(s) })
	}
	for name, e := range map[string]security.Exploit{
		"title":                    with(func(e *security.Exploit) { e.Title = "a\x00b" }),
		"source id":                with(func(e *security.Exploit) { e.SourceID = "\x00" }),
		"url":                      with(func(e *security.Exploit) { e.URL = "https://x/\x00" }),
		"escaped in a text":        details(`{"d":"a\u0000b"}`),
		"deep in a list":           details(`{"n":{"l":["a\u0000"]}}`),
		"in a key":                 details(`{"a\u0000":1}`),
		"details that are no JSON": details(`not json`),
	} {
		if !security.ExploitHasNUL(e) {
			t.Errorf("%s: U+0000 not found", name)
		}
	}
	for name, e := range map[string]security.Exploit{
		"an escaped backslash": details(`{"d":"a\\u0000b"}`),
		"empty details":        details(`{}`),
		"a plain entry":        plain,
	} {
		if security.ExploitHasNUL(e) {
			t.Errorf("%s: U+0000 found", name)
		}
	}
}

func TestCleanDetails(t *testing.T) {
	got, ok := security.CleanDetails(json.RawMessage(`{"b":"<x>&","a":12345678901234567890,"n":{"l":[1.50,null]}}`))
	if !ok {
		t.Fatal("an object was refused")
	}
	if string(got) != `{"a":12345678901234567890,"b":"<x>&","n":{"l":[1.50,null]}}` {
		t.Fatalf("got %s", got)
	}

	got, ok = security.CleanDetails(json.RawMessage(`{"a":"x\ud800y"}`))
	if !ok || !utf8.Valid(got) || bytes.Contains(got, []byte(`\ud800`)) {
		t.Fatalf("lone surrogate: ok %v, %q", ok, got)
	}
	got, ok = security.CleanDetails(json.RawMessage("{\"a\":\"x\xffy\"}"))
	if !ok || !utf8.Valid(got) {
		t.Fatalf("invalid UTF-8: ok %v, %q", ok, got)
	}

	for _, raw := range []string{`{"n":12345678901234567890}`, `{"n":1.50}`} {
		if got, ok := security.CleanDetails(json.RawMessage(raw)); !ok || string(got) != raw {
			t.Errorf("%s: got %s, %v", raw, got, ok)
		}
	}

	for name, raw := range map[string]string{
		"null":                 `null`,
		"a list":               `[]`,
		"a text":               `"text"`,
		"two values":           `{"a":1} {"b":2}`,
		"no JSON":              `not json`,
		"empty":                ``,
		"a NUL":                `{"d":"a\u0000b"}`,
		"a NUL key":            `{"d\u0000":1}`,
		"a huge number":        `{"n":1e999999}`,
		"a huge negative deep": `{"a":[{"n":-1e999999}]}`,
	} {
		if _, ok := security.CleanDetails(json.RawMessage(raw)); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Postgres stores a JSON number as numeric (131,072 digits before the point, 16,383 after):
// float64's range alone lets 1e-20000 through (it reads as 0), so the exponent and the length of
// a number are bounded too, at 1,000.
func TestCleanDetailsRefusesANumberNumericCannotHold(t *testing.T) {
	atBound := "1." + strings.Repeat("1", 992) + "e-1000" // 1,000 characters
	if len(atBound) != 1000 {
		t.Fatalf("%d characters", len(atBound))
	}
	for _, n := range []string{atBound, "1e-1000", "1E+300", "0e1000", "-0.5e-1000", strings.Repeat("9", 300)} {
		if _, ok := security.CleanDetails(json.RawMessage(`{"n":` + n + `}`)); !ok {
			t.Errorf("%.40s: refused", n)
		}
	}
	for name, n := range map[string]string{
		"an underflow":           "1e-20000",
		"zero with a far scale":  "0e-999999",
		"an exponent past 1,000": "1e-1001",
		"zero past 1,000":        "0E+1001",
		"an exponent overflow":   "1e-99999999999999999999",
		"1,001 characters":       "0." + strings.Repeat("1", 999),
	} {
		if _, ok := security.CleanDetails(json.RawMessage(`{"a":[{"n":` + n + `}]}`)); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TidyExploits leaves out what Postgres would refuse and what would fail the replace's key, so
// one such entry never fails a whole replace.
func TestTidyExploits(t *testing.T) {
	long := strings.Repeat("é", 256) // 512 bytes
	rows := []security.Exploit{
		{CVE: "CVE-2024-0001", SourceID: "a", Title: "first", Published: "2024-01-02"},
		{CVE: "CVE-2024-0001", SourceID: "a", Title: "second"},                         // the same key: dropped
		{CVE: "CVE-2024-0002", SourceID: "a", Published: "0000-01-01"},                 // year 0: no date
		{CVE: "CVE-2024-0003", SourceID: "b", Published: "0001-01-01"},                 // year 1: kept
		{CVE: "CVE-2024-0003", SourceID: "c", Published: "2024-02-30"},                 // no such day
		{CVE: "CVE-2024-0003", SourceID: "d", Published: "2024-1-2"},                   // not YYYY-MM-DD
		{CVE: "CVE-2024-0003", SourceID: long, Published: "9999-12-31"},                // 512 bytes: kept
		{CVE: "CVE-2024-0004", SourceID: long + "x"},                                   // 513 bytes: dropped
		{CVE: "CVE-2024-0001", SourceID: "a", Title: "third", Published: "2024-03-04"}, // dropped
	}
	got, stats := security.TidyExploits(rows, security.ExploitStats{Entries: 9, WithoutCVE: 2, Skipped: 1})
	want := []security.Exploit{
		{CVE: "CVE-2024-0001", SourceID: "a", Title: "first", Published: "2024-01-02"},
		{CVE: "CVE-2024-0002", SourceID: "a"},
		{CVE: "CVE-2024-0003", SourceID: "b", Published: "0001-01-01"},
		{CVE: "CVE-2024-0003", SourceID: "c"},
		{CVE: "CVE-2024-0003", SourceID: "d"},
		{CVE: "CVE-2024-0003", SourceID: long, Published: "9999-12-31"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v", got)
	}
	if stats != (security.ExploitStats{Entries: 9, WithoutCVE: 2, Skipped: 4}) {
		t.Fatalf("stats %+v", stats)
	}
	if rows[2].Published != "0000-01-01" {
		t.Error("the caller's rows were changed")
	}
}
