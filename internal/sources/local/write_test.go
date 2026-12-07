package local_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

func TestWriteFolderMergesMarks(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pulled.json"), []byte(`{"exim":["m0"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	e := local.LocalExport{
		Definitions: map[string]json.RawMessage{
			"exim":  json.RawMessage(`{"website":"https://exim.org","name":"Exim","zeta":1,"banner_patterns":["^220 .* Exim"],"categories":[1,2]}`),
			"nginx": json.RawMessage(`{"name":"nginx"}`),
		},
		Protocols: []string{"SMTP", "IMAP"},
		Marks:     map[string]string{"exim": "m1", "nginx": "n1"},
	}
	if err := local.WriteFolder(dir, e); err != nil {
		t.Fatal(err)
	}
	// writing again changes nothing
	if err := local.WriteFolder(dir, e); err != nil {
		t.Fatal(err)
	}
	pulled, err := local.ReadPulled(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(pulled["exim"], []string{"m0", "m1"}) || !slices.Equal(pulled["nginx"], []string{"n1"}) {
		t.Fatalf("pulled: %v", pulled)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "products", "exim.json"))
	s := string(raw)
	if !strings.HasSuffix(s, "}\n") || !strings.HasPrefix(s, "{\n  \"name\": \"Exim\",\n  \"website\"") ||
		strings.Index(s, "banner_patterns") > strings.Index(s, "zeta") || strings.Index(s, "categories") > strings.Index(s, "banner_patterns") {
		t.Fatalf("file:\n%s", s)
	}
	b, err := local.Read(os.DirFS(dir))
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	var marks []string
	for _, r := range b.Records {
		if r.Kind == local.KindProduct {
			got[r.Key] = string(r.Document)
		} else {
			marks = append(marks, r.Key)
		}
	}
	for key, doc := range e.Definitions {
		var want, have any
		_ = json.Unmarshal(doc, &want)
		if err := json.Unmarshal([]byte(got[key]), &have); err != nil || !jsonEqual(want, have) {
			t.Fatalf("%s: %s vs %s", key, doc, got[key])
		}
	}
	if !slices.Equal(marks, []string{"IMAP", "SMTP"}) {
		t.Fatalf("protocols: %v", marks)
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func TestGuardNamesUnpulledMarks(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "pulled.json"), []byte(`{"exim":["m0"],"nginx":["n1"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	e := local.LocalExport{Marks: map[string]string{"exim": "m1", "nginx": "n1", "caddy": "c1"}}
	if got := local.Guard(os.DirFS(dir), e); !slices.Equal(got, []string{"caddy", "exim"}) {
		t.Fatalf("guard: %v", got)
	}
	if got := local.Guard(os.DirFS(t.TempDir()), local.LocalExport{}); len(got) != 0 {
		t.Fatalf("guard on nothing: %v", got)
	}
}
