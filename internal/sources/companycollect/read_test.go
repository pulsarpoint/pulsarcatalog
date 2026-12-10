package companycollect

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

func keys(b source.Batch, kind string) []string {
	var out []string
	for _, r := range b.Records {
		if r.Kind == kind {
			out = append(out, r.Key)
		}
	}
	return out
}

func copyTree(t *testing.T) string {
	t.Helper()
	dst := t.TempDir()
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join(testdata.Path("companycollect"), f))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dst, f)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	logos, err := os.ReadDir(filepath.Join(testdata.Path("companycollect"), LogosDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range logos {
		b, err := os.ReadFile(filepath.Join(testdata.Path("companycollect"), LogosDir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		writeLogo(t, dst, e.Name(), string(b))
	}
	return dst
}

func writeLogo(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, LogosDir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestReadFixture(t *testing.T) {
	b, warnings, err := Read(os.DirFS(testdata.Path("companycollect")))
	if err != nil || len(warnings) != 0 {
		t.Fatal(err, warnings)
	}
	if b.Source != source.CompanyCollect {
		t.Fatalf("source %q", b.Source)
	}
	for kind, n := range map[string]int{"technology": 3, "category": 2, "vendor": 2, "technology_vendor": 3, "technology_alias": 0, "dns_signal": 4} {
		if got := len(keys(b, kind)); got != n {
			t.Errorf("%s: %d records, want %d", kind, got, n)
		}
	}
	if got := keys(b, "category"); got[0] != "900" || got[1] != "901" {
		t.Errorf("category keys %v", got)
	}
	// sorted by kind, then key
	for i := 1; i < len(b.Records); i++ {
		p, c := b.Records[i-1], b.Records[i]
		if p.Kind > c.Kind || (p.Kind == c.Kind && p.Key >= c.Key) {
			t.Fatalf("records out of order at %d: %s/%s then %s/%s", i, p.Kind, p.Key, c.Kind, c.Key)
		}
	}
	for _, r := range b.Records {
		switch r.Kind {
		case "technology":
			tech, err := DecodeTechnology(r.Document)
			if err != nil {
				t.Fatal(err)
			}
			switch r.Key {
			case "Apple Business Manager":
				if tech.SaaS == nil || !*tech.SaaS || len(tech.DNS["TXT"]) != 1 || tech.Cats[0] != 901 {
					t.Errorf("apple: %+v", tech)
				}
			case "Azure API Management":
				if tech.Vendor != "microsoft" || tech.SaaS != nil || len(tech.Cats) != 2 {
					t.Errorf("azure: %+v", tech)
				}
			}
		case "vendor":
			v, err := DecodeVendor(r.Document)
			if err != nil {
				t.Fatal(err)
			}
			if r.Key != v.Vendor {
				t.Errorf("vendor key %q, document %q", r.Key, v.Vendor)
			}
			if r.Key == "microsoft" && (len(v.CPEVendors) != 1 || len(v.Aliases) != 2 || v.Country != "US" || v.Icon != "microsoft.svg") {
				t.Errorf("microsoft: %+v", v)
			}
		case "technology_vendor":
			k, err := DecodeTechnologyVendor(r.Document)
			if err != nil {
				t.Fatal(err)
			}
			if r.Key == "Microsoft Exchange" && k != "microsoft" {
				t.Errorf("vendor key %q", k)
			}
		case "category":
			name, prio, err := DecodeCategory(r.Document)
			if err != nil {
				t.Fatal(err)
			}
			if r.Key == "901" && (name != "Collaboration" || prio != 2) {
				t.Errorf("category 901: %q %d", name, prio)
			}
		}
	}
}

func TestSignalKeys(t *testing.T) {
	b1, _, err := Read(os.DirFS(testdata.Path("companycollect")))
	if err != nil {
		t.Fatal(err)
	}
	b2, _, err := Read(os.DirFS(testdata.Path("companycollect")))
	if err != nil {
		t.Fatal(err)
	}
	k1, k2 := keys(b1, "dns_signal"), keys(b2, "dns_signal")
	if strings.Join(k1, "|") != strings.Join(k2, "|") {
		t.Fatalf("keys differ between reads: %v %v", k1, k2)
	}
	var exch []string
	for _, k := range k1 {
		if strings.HasPrefix(k, "Microsoft Exchange#") {
			exch = append(exch, k)
			if len(k)-len("Microsoft Exchange#") != 12 {
				t.Errorf("key %q: want 12 hex chars", k)
			}
		}
	}
	if len(exch) != 2 || exch[0] == exch[1] {
		t.Fatalf("two signals of one technology need two keys: %v", exch)
	}
	for _, r := range b1.Records {
		if r.Kind != "dns_signal" {
			continue
		}
		s, err := DecodeSignal(r.Document)
		if err != nil {
			t.Fatal(err)
		}
		if s.Technology == "Microsoft Exchange" && s.ServiceType == "email" {
			if len(s.Targets) != 2 || len(s.TargetHosts) != 0 || s.Confidence != 0.8 {
				t.Errorf("signal: %+v", s)
			}
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(r.Document, &m); err != nil {
			t.Fatal(err)
		}
		if len(m) != 7 || string(m["targets"]) == "null" || string(m["labels"]) == "null" {
			t.Errorf("document %s: want 7 keys, lists never null", r.Document)
		}
	}
}

func TestVersion(t *testing.T) {
	dir := copyTree(t)
	a, _, err := Read(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := Read(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	if a.Version == "" || a.Version != b.Version {
		t.Fatalf("versions %q %q", a.Version, b.Version)
	}
	p := filepath.Join(dir, CustomDir, "categories.json")
	raw, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte(strings.Replace(string(raw), "Collaboration", "Collaboratiom", 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	c, _, err := Read(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	if c.Version == a.Version {
		t.Fatal("version did not change with one byte")
	}
}

func TestMissingFiles(t *testing.T) {
	dir := copyTree(t)
	if err := os.Remove(filepath.Join(dir, CustomDir, "vendors.json")); err != nil {
		t.Fatal(err)
	}
	_, _, err := Read(os.DirFS(dir))
	if err == nil || !strings.Contains(err.Error(), CustomDir+"/vendors.json") {
		t.Fatalf("error %v", err)
	}
	if strings.Contains(err.Error(), dir) {
		t.Fatalf("error names the absolute path: %v", err)
	}
	_, _, err = Read(os.DirFS(t.TempDir()))
	if err == nil || !strings.Contains(err.Error(), files[0]) {
		t.Fatalf("empty dir: error %v, want it to name %s", err, files[0])
	}
}

func TestBadShape(t *testing.T) {
	dir := copyTree(t)
	p := filepath.Join(dir, CustomDir, "vendors.json")
	if err := os.WriteFile(p, []byte(`[1,2]`), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := Read(os.DirFS(dir))
	if err == nil || !strings.Contains(err.Error(), CustomDir+"/vendors.json") {
		t.Fatalf("error %v", err)
	}
	dir = copyTree(t)
	if err := os.WriteFile(filepath.Join(dir, SignalsFile), []byte("signals: [unclosed"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Read(os.DirFS(dir)); err == nil || !strings.Contains(err.Error(), SignalsFile) {
		t.Fatalf("yaml error %v", err)
	}
}

func readWith(t *testing.T, rel, content string) (source.Batch, error) {
	t.Helper()
	dir := copyTree(t)
	if err := os.WriteFile(filepath.Join(dir, rel), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	b, _, err := Read(os.DirFS(dir))
	return b, err
}

func TestInvalidDocuments(t *testing.T) {
	tech := files[0]
	cases := []struct{ name, rel, content, want string }{
		{"dns is a string", tech, `{"X": {"cats": [1], "dns": "TXT"}}`, `technology "X"`},
		{"technology is a string", tech, `{"X": "nope"}`, `technology "X"`},
		{"technology is null", tech, `{"X": null}`, `technology "X"`},
		{"technologies null", tech, `null`, tech},
		{"technologies list", tech, `[]`, tech},
		{"technologies empty", tech, `{}`, tech},
		{"category without name", files[1], `{"900": {"priority": 1}}`, `category "900"`},
		{"category is a string", files[1], `{"900": "x"}`, `category "900"`},
		{"categories null", files[1], `null`, files[1]},
		{"signals missing", files[5], "other: 1\n", files[5]},
		{"signals null", files[5], "signals:\n", files[5]},
		{"duplicate vendor", files[2], `{"vendors": [{"vendor": "a"}, {"vendor": "a"}]}`, `"a"`},
		{"duplicate alias", files[4], `{"aliases": [{"alias": "z"}, {"alias": "z"}]}`, `"z"`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := readWith(t, c.rel, c.content)
			if err == nil || !strings.Contains(err.Error(), c.rel) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want it to name %s and %s", err, c.rel, c.want)
			}
		})
	}
}

func TestDuplicateSignalKeptOnce(t *testing.T) {
	sig := "  - technology: T\n    record_types: [TXT]\n    labels: [\"@\"]\n    confidence: 0.5\n"
	b, err := readWith(t, files[5], "signals:\n"+sig+sig)
	if err != nil {
		t.Fatal(err)
	}
	if got := keys(b, "dns_signal"); len(got) != 1 {
		t.Fatalf("signal keys %v, want one", got)
	}
}

// The import keeps the logo of every vendor that names one (once per file, with its bytes),
// from custom/icons/vendors/; a named file that is missing, not SVG or PNG, or named with a
// path is left out and named in a warning; a file no vendor names is not kept.
func TestReadKeepsTheNamedLogos(t *testing.T) {
	dir := copyTree(t)
	if err := os.WriteFile(filepath.Join(dir, files[2]), []byte(`{"vendors": [
		{"vendor": "microsoft", "name": "Microsoft", "icon": "microsoft.svg"},
		{"vendor": "a", "name": "A", "icon": "shared.png"}, {"vendor": "b", "name": "B", "icon": "shared.png"},
		{"vendor": "c", "name": "C", "icon": "missing.svg"}, {"vendor": "d", "name": "D", "icon": "bad.svg"},
		{"vendor": "e", "name": "E", "icon": "../up.svg"}, {"vendor": "f", "name": "F"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	png := "\x89PNG\r\n\x1a\nrest"
	writeLogo(t, dir, "shared.png", png)
	writeLogo(t, dir, "bad.svg", "GIF89a")
	writeLogo(t, dir, "unused.svg", "<svg/>")
	b, warnings, err := Read(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	ms, err := os.ReadFile(filepath.Join(testdata.Path("companycollect"), LogosDir, "microsoft.svg"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ic := range b.Icons {
		got = append(got, ic.Kind+" "+ic.Name+" "+string(ic.Data))
	}
	if want := []string{"vendor microsoft.svg " + string(ms), "vendor shared.png " + png}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("kept %q", got)
	}
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{`logo "missing.svg"`, `logo "bad.svg"`, `logo "../up.svg"`} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %q in %q", want, warnings)
		}
	}
	if len(warnings) != 3 || strings.Contains(joined, "unused") || strings.Contains(joined, dir) {
		t.Fatalf("%q", warnings)
	}
}

// A logo changed alone gives a new version: the fingerprint covers the logos' bytes.
func TestALogoChangedAloneChangesTheFingerprint(t *testing.T) {
	dir := copyTree(t)
	a, err := Fingerprint(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := Read(os.DirFS(dir))
	if err != nil || b.Version != a {
		t.Fatalf("%q %q %v", b.Version, a, err)
	}
	writeLogo(t, dir, "microsoft.svg", "<svg><!-- another --></svg>")
	c, err := Fingerprint(os.DirFS(dir))
	if err != nil || c == a {
		t.Fatalf("the fingerprint did not change with the logo: %q %v", c, err)
	}
	writeLogo(t, dir, "new.svg", "<svg/>")
	if d, err := Fingerprint(os.DirFS(dir)); err != nil || d == c {
		t.Fatalf("the fingerprint did not change with a new logo: %q %v", d, err)
	}
}
