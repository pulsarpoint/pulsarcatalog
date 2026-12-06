package testdata_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

func TestPath(t *testing.T) {
	root := testdata.Path()
	if !filepath.IsAbs(root) || filepath.Base(root) != "testdata" {
		t.Fatalf("Path() = %q", root)
	}
	if _, err := os.Stat(filepath.Join(root, "testdata.go")); err != nil {
		t.Errorf("Path() is not this directory: %v", err)
	}
	if got, want := testdata.Path("fork-mini", "a.json"), filepath.Join(root, "fork-mini", "a.json"); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}
