package wappalyzer_test

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

const commit = "0123456789abcdef0123456789abcdef01234567"

func TestReadTheFixture(t *testing.T) {
	b, warnings, err := wappalyzer.Read(os.DirFS(testdata.Path("fork-mini", "src")), commit)
	if err != nil || len(warnings) != 0 {
		t.Fatal(err, warnings)
	}
	if b.Source != source.Wappalyzer || b.Version != commit {
		t.Fatalf("%q %q", b.Source, b.Version)
	}
	count := map[string]int{}
	docs := map[string]json.RawMessage{}
	for _, r := range b.Records {
		count[r.Kind]++
		docs[r.Kind+"/"+r.Key] = r.Document
	}
	if count["technology"] != 7 || count["category"] != 2 || count["group"] != 2 {
		t.Fatalf("%v", count)
	}
	var odd struct{ Headers map[string]string }
	if err := json.Unmarshal(docs["technology/Odd"], &odd); err != nil || odd.Headers["Server"] != "odd" {
		t.Fatalf("%s %v", docs["technology/Odd"], err)
	}
	if !strings.Contains(string(docs["category/22"]), "Web servers") || !strings.Contains(string(docs["group/3"]), "Servers") {
		t.Fatalf("%s %s", docs["category/22"], docs["group/3"])
	}
}

func TestReadEveryTechnologyOfTheFixtureParses(t *testing.T) {
	b, _, err := wappalyzer.Read(os.DirFS(testdata.Path("fork-mini", "src")), commit)
	if err != nil {
		t.Fatal(err)
	}
	methods := map[string]bool{}
	for _, r := range b.Records {
		if r.Kind != "technology" {
			continue
		}
		tech, odd, err := wappalyzer.Parse(r.Key, r.Document)
		if err != nil {
			t.Fatal(r.Key, err)
		}
		if (r.Key == "Odd") != (len(odd) == 1) {
			t.Fatalf("%s: odd %v", r.Key, odd)
		}
		for _, rule := range tech.Rules {
			methods[rule.Method] = true
		}
	}
	for m := range wappalyzer.Evaluated {
		if !methods[m] {
			t.Errorf("the fixture has no rule of kind %q", m)
		}
	}
}

func TestReadWarnsOfADuplicateNameAndOfADocumentThatIsNoObject(t *testing.T) {
	fsys := fstest.MapFS{
		"categories.json": {Data: []byte(`{}`)}, "groups.json": {Data: []byte(`{}`)},
		"technologies/a.json": {Data: []byte(`{"X":{"cats":[1]},"Bad":[1]}`)},
		"technologies/b.json": {Data: []byte(`{"X":{"cats":[2]}}`)},
		"technologies/_.json": {Data: []byte(`{}`)},
	}
	b, warnings, err := wappalyzer.Read(fsys, commit)
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 2 {
		t.Fatalf("%v", warnings)
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, `"X"`) || !strings.Contains(joined, "b.json") || !strings.Contains(joined, `"Bad"`) {
		t.Fatalf("%v", warnings)
	}
	var kept int
	for _, r := range b.Records {
		if r.Kind == "technology" {
			kept++
			if r.Key == "X" && !strings.Contains(string(r.Document), "1") {
				t.Fatalf("the later duplicate was kept: %s", r.Document)
			}
		}
	}
	if kept != 1 { // X (first); Bad is dropped with its warning
		t.Fatalf("%d technology records", kept)
	}
}

func TestReadDropsATechnologyTheMergeCannotReadWithAWarning(t *testing.T) {
	fsys := fstest.MapFS{
		"categories.json":     {Data: []byte(`{"1":{"name":"One","priority":1,"groups":[]},"x":{"name":"Bad"}}`)},
		"groups.json":         {Data: []byte(`{}`)},
		"technologies/p.json": {Data: []byte(`{"Priced":{"pricing":"low-secret-text"},"Catted":{"cats":["web-secret"]},"Good":{"cats":[1]}}`)},
	}
	b, warnings, err := wappalyzer.Read(fsys, commit)
	if err != nil {
		t.Fatal(err)
	}
	var kept []string
	for _, r := range b.Records {
		kept = append(kept, r.Kind+"/"+r.Key)
	}
	if !slices.Equal(kept, []string{"category/1", "technology/Good"}) {
		t.Fatalf("kept %v", kept)
	}
	if len(warnings) != 3 {
		t.Fatalf("%q", warnings)
	}
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{`technology "Priced" in technologies/p.json`, `technology "Catted" in technologies/p.json`, `category "x" in categories.json`, "dropped"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no %q in %q", want, warnings)
		}
	}
	if strings.Contains(joined, "secret") {
		t.Errorf("a warning carries a value of the document: %q", warnings)
	}
}

func TestReadNamesAFileThatIsNotJSON(t *testing.T) {
	fsys := fstest.MapFS{"categories.json": {Data: []byte(`{}`)}, "groups.json": {Data: []byte(`{}`)}, "technologies/z.json": {Data: []byte(`{"a":`)}}
	_, _, err := wappalyzer.Read(fsys, commit)
	if err == nil || !strings.Contains(err.Error(), "technologies/z.json") {
		t.Fatalf("%v", err)
	}
}

func TestReadRefusesACommitThatIsNotFortyHex(t *testing.T) {
	for _, c := range []string{"", "main", strings.Repeat("A", 40), strings.Repeat("a", 39)} {
		if _, _, err := wappalyzer.Read(fstest.MapFS{}, c); err == nil {
			t.Errorf("commit %q accepted", c)
		}
	}
}
