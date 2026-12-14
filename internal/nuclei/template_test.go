package nuclei

import (
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func read(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func parse(t *testing.T, src string) Template {
	t.Helper()
	tpl, err := Parse("t.yaml", []byte(src), []string{"helpers/"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return tpl
}

func same(t *testing.T, what string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %#v, want %#v", what, got, want)
	}
}

func TestAnHTTPTemplate(t *testing.T) {
	src := read(t, "http.yaml")
	tpl, err := Parse("a/http.yaml", []byte(src), []string{"helpers/"})
	if err != nil {
		t.Fatal(err)
	}
	same(t, "Path", tpl.Path, "a/http.yaml")
	same(t, "ID", tpl.ID, "CVE-2024-3400")
	same(t, "Name", tpl.Name, "Example HTTP check")
	same(t, "Severity", tpl.Severity, "high")
	same(t, "Authors", tpl.Authors, []string{"alice", "bob"})
	same(t, "Tags", tpl.Tags, []string{"cve", "cve2024", "rce"})
	same(t, "CVEs", tpl.CVEs, []string{"CVE-2024-3400"})
	same(t, "Verified", tpl.Verified, true)
	same(t, "Runs", tpl.Runs, []string{"http"})
	same(t, "UnknownKeys", tpl.UnknownKeys, []string(nil))
	same(t, "Workflow", tpl.Workflow, false)
	same(t, "SignatureLine", tpl.SignatureLine, false)
	same(t, "Content", string(tpl.Content), src)
	if len(tpl.SHA256) != 64 || len(tpl.Body) != 64 || tpl.SHA256 == tpl.Body {
		t.Errorf("SHA256 %q Body %q", tpl.SHA256, tpl.Body)
	}
	same(t, "Helpers", tpl.Helpers, []string(nil))
	if !strings.Contains(string(tpl.Info), `"epss-score":0.5`) {
		t.Errorf("Info = %s", tpl.Info)
	}
}

func TestACodeTemplateWithASignatureLine(t *testing.T) {
	tpl := parse(t, read(t, "code.yaml"))
	same(t, "Runs", tpl.Runs, []string{"code"})
	same(t, "SignatureLine", tpl.SignatureLine, true)
}

func TestOldNamesAreStoredAsNew(t *testing.T) {
	tpl := parse(t, read(t, "old-names.yaml"))
	same(t, "Runs", tpl.Runs, []string{"http", "tcp"})
	same(t, "UnknownKeys", tpl.UnknownKeys, []string(nil))
}

func TestAnUnknownKey(t *testing.T) {
	tpl := parse(t, read(t, "http.yaml")+"quantum: 1\n")
	same(t, "UnknownKeys", tpl.UnknownKeys, []string{"quantum"})
	same(t, "Runs", tpl.Runs, []string{"http"})
}

func TestTheBodyIgnoresInfoCommentsAndTheSignature(t *testing.T) {
	a := parse(t, read(t, "http.yaml")+"# digest: aaa\n")
	src := strings.Replace(read(t, "http.yaml"), "epss-score: 0.5", "epss-score: 0.9", 1)
	src = strings.Replace(src, "# a comment", "# another comment", 1) + "# digest: bbb\n"
	b := parse(t, src)
	if a.Body != b.Body {
		t.Errorf("Body differs")
	}
	if a.SHA256 == b.SHA256 {
		t.Errorf("SHA256 equal")
	}
}

func TestTheBodyFollowsTheCheck(t *testing.T) {
	a := parse(t, read(t, "http.yaml"))
	b := parse(t, strings.Replace(read(t, "http.yaml"), "vulnerable", "other", 1))
	if a.Body == b.Body {
		t.Errorf("Body equal")
	}
}

func TestHelpersNamed(t *testing.T) {
	tpl := parse(t, read(t, "helper.yaml"))
	same(t, "Helpers", tpl.Helpers, []string{"helpers/payloads/a.txt"})
	tpl = parse(t, strings.Replace(read(t, "helper.yaml"), "      p: helpers/payloads/a.txt\n", "", 1))
	same(t, "Helpers without the payload", tpl.Helpers, []string(nil))
}

func TestTagsAndAuthorsAsTextOrList(t *testing.T) {
	text := parse(t, "id: x\ninfo:\n  author: a, b\n  tags: t1,t2\n")
	list := parse(t, "id: x\ninfo:\n  author: [a, b]\n  tags: [t1, t2]\n")
	same(t, "Authors", text.Authors, []string{"a", "b"})
	same(t, "Tags", text.Tags, []string{"t1", "t2"})
	same(t, "Authors list", list.Authors, text.Authors)
	same(t, "Tags list", list.Tags, text.Tags)
}

func TestCVEIds(t *testing.T) {
	cases := []struct {
		name, classification string
		want                 []string
	}{
		{"lower", "cve-id: cve-2024-3400", []string{"CVE-2024-3400"}},
		{"empty", "cve-id: ", nil},
		{"short year", "cve-id: CVE-24-1", nil},
		{"list", "cve-id: [CVE-2024-3400, cve-2024-3400, CVE-2023-12345, nope]", []string{"CVE-2023-12345", "CVE-2024-3400"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tpl := parse(t, "id: x\ninfo:\n  classification:\n    "+c.classification+"\n")
			same(t, "CVEs", tpl.CVEs, c.want)
		})
	}
}

func TestNotATemplate(t *testing.T) {
	for _, src := range []string{"info:\n  name: x\n", "id: x\n", "- a\n- b\n", "", "just text\n"} {
		if _, err := Parse("t.yaml", []byte(src), nil); !errors.Is(err, ErrNotATemplate) {
			t.Errorf("%q: err = %v", src, err)
		}
	}
}

func TestABadIdIsRefused(t *testing.T) {
	for _, id := range []string{`a/b`, `"a b"`} {
		_, err := Parse("t.yaml", []byte("id: "+id+"\ninfo:\n  name: x\n"), nil)
		if err == nil || errors.Is(err, ErrNotATemplate) || !strings.Contains(err.Error(), strings.Trim(id, `"`)) {
			t.Errorf("id %s: err = %v", id, err)
		}
	}
}

func TestTwoDocumentsAreRefused(t *testing.T) {
	_, err := Parse("t.yaml", []byte("id: x\ninfo:\n  name: x\n---\nid: y\ninfo:\n  name: y\n"), nil)
	if err == nil {
		t.Error("no error")
	}
}

func TestNULInInfoIsRefused(t *testing.T) {
	for name, src := range map[string]string{
		"character": "id: x\ninfo:\n  name: \"a\\u0000b\"\n",
		"in a list": "id: x\ninfo:\n  tags: [\"a\\0\"]\n",
		"in a key":  "id: x\ninfo:\n  \"a\\0\": b\n",
	} {
		if _, err := Parse("t.yaml", []byte(src), nil); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// the six characters backslash u 0 0 0 0 are not U+0000
	if _, err := Parse("t.yaml", []byte("id: x\ninfo:\n  name: 'a\\u0000b'\n"), nil); err != nil {
		t.Errorf("escaped backslash: %v", err)
	}
}

func TestAValueJSONCannotHoldIsAnError(t *testing.T) {
	if _, err := Parse("t.yaml", []byte("id: x\ninfo:\n  score: .nan\n"), nil); err == nil {
		t.Error("NaN in info: no error")
	}
	if _, err := Parse("t.yaml", []byte("id: x\ninfo:\n  name: x\nhttp:\n  - 1: a\n"), nil); err == nil {
		t.Error("non-string key: no error")
	}
	if _, err := Parse("t.yaml", []byte("id: x\ninfo:\n  name: x\nhttp:\n  - n: .inf\n"), nil); err == nil {
		t.Error("Inf in body: no error")
	}
}

func TestAnAliasBombIsAParseError(t *testing.T) {
	var b strings.Builder
	b.WriteString("id: x\ninfo:\n  name: x\na0: &a0 [x, x, x, x, x, x, x, x, x, x]\n")
	prev := "a0"
	for i := 1; i < 12; i++ {
		cur := "a" + string(rune('a'+i))
		b.WriteString(cur + ": &" + cur + " [")
		for j := 0; j < 10; j++ {
			if j > 0 {
				b.WriteString(", ")
			}
			b.WriteString("*" + prev)
		}
		b.WriteString("]\n")
		prev = cur
	}
	if _, err := Parse("t.yaml", []byte(b.String()), nil); err == nil {
		t.Error("no error")
	}
}

func TestAWorkflow(t *testing.T) {
	tpl := parse(t, read(t, "workflow.yaml"))
	same(t, "Workflow", tpl.Workflow, true)
	same(t, "SignatureLine", tpl.SignatureLine, false)
	same(t, "Runs", tpl.Runs, []string{"workflows"})
	same(t, "Severity", tpl.Severity, "info")
}

func TestAMalformedSignatureLineIsOnlyPresent(t *testing.T) {
	tpl := parse(t, read(t, "http.yaml")+"# digest: not-a-signature\n")
	same(t, "SignatureLine", tpl.SignatureLine, true)
}

func TestSeverity(t *testing.T) {
	for in, want := range map[string]string{"": "", "Critical": "critical", "bogus": "unknown", "INFO": "info"} {
		src := "id: x\ninfo:\n  name: x\n"
		if in != "" {
			src += "  severity: " + in + "\n"
		}
		same(t, "severity "+in, parse(t, src).Severity, want)
	}
}

func TestNULInATopLevelKeyIsRefused(t *testing.T) {
	if _, err := Parse("t.yaml", []byte("id: x\ninfo:\n  name: x\n\"a\\0b\": 1\n"), nil); err == nil {
		t.Error("U+0000 in a top-level key: no error")
	}
	if _, err := Parse("t.yaml", []byte("id: x\ninfo:\n  name: x\n\"a b\": 1\n"), nil); err != nil {
		t.Errorf("an odd key: %v", err)
	}
}

// An id longer than maxIDBytes is refused: the index of the ids holds a few kilobytes, and a
// longer one failed the whole import (M9 of the final review).
func TestAnIDOverTheCapIsRefused(t *testing.T) {
	ok := strings.Repeat("a", maxIDBytes)
	if _, err := Parse("t.yaml", []byte("id: "+ok+"\ninfo:\n  name: x\n"), nil); err != nil {
		t.Fatalf("an id of %d bytes: %v", len(ok), err)
	}
	_, err := Parse("t.yaml", []byte("id: "+ok+"a\ninfo:\n  name: x\n"), nil)
	if err == nil || errors.Is(err, ErrNotATemplate) || !strings.Contains(err.Error(), "over the cap") {
		t.Fatalf("an id of %d bytes: %v", len(ok)+1, err)
	}
	if len(err.Error()) > 300 {
		t.Errorf("the error quotes the id whole: %d bytes", len(err.Error()))
	}
}

// A template that names more helper paths than maxHelperNames is refused: the fingerprints of
// an import join every name with every staged helper file (F7 of the final review).
func TestHelperNamesOverTheCapAreRefused(t *testing.T) {
	names := func(n int) string {
		var b strings.Builder
		b.WriteString("id: t\ninfo:\n  name: x\nhttp:\n  - payloads:\n      p:\n")
		for i := range n {
			b.WriteString("        - helpers/f" + strings.Repeat("x", i) + ".txt\n")
		}
		return b.String()
	}
	tpl, err := Parse("t.yaml", []byte(names(maxHelperNames)), []string{"helpers/"})
	if err != nil || len(tpl.Helpers) != maxHelperNames {
		t.Fatalf("%d names: %v %v", maxHelperNames, tpl.Helpers, err)
	}
	_, err = Parse("t.yaml", []byte(names(maxHelperNames+1)), []string{"helpers/"})
	if err == nil || !strings.Contains(err.Error(), "over the cap") {
		t.Fatalf("%d names: %v", maxHelperNames+1, err)
	}
}
