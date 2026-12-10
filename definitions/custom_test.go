package definitions_test

import (
	"errors"
	"io/fs"
	"os"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/custom"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

// The built-in files hold the six files the reader needs and every logo vendors.json names:
// the reader warns about a named logo that is missing or not SVG or PNG.
func TestTheBuiltInCustomFilesAreComplete(t *testing.T) {
	b, warnings, err := custom.Read(definitions.Custom())
	if err != nil {
		t.Fatal(err)
	}
	if len(warnings) != 0 {
		t.Fatalf("warnings: %v", warnings)
	}
	kinds := map[string]int{}
	named := map[string]bool{}
	for _, r := range b.Records {
		kinds[r.Kind]++
		if r.Kind == custom.KindVendor {
			v, err := custom.DecodeVendor(r.Document)
			if err != nil {
				t.Fatal(err)
			}
			if v.Icon != "" {
				named[v.Icon] = true
			}
		}
	}
	// technology_aliases.json is read (Read fails without it) and holds no alias today
	for _, k := range []string{custom.KindTechnology, custom.KindCategory, custom.KindVendor,
		custom.KindTechnologyVendor, custom.KindDNSSignal} {
		if kinds[k] == 0 {
			t.Errorf("no %s records", k)
		}
	}
	icons := map[string]bool{}
	for _, i := range b.Icons {
		if i.Kind == source.IconVendor {
			icons[i.Name] = true
		}
	}
	if len(named) == 0 {
		t.Fatal("vendors.json names no logo")
	}
	for name := range named {
		if !icons[name] {
			t.Errorf("logo %s is named and not built in", name)
		}
	}
}

// What is built in is the folder as git has it: the same fingerprint as the files on disk.
func TestTheBuiltInCustomFilesAreTheFolder(t *testing.T) {
	built, err := custom.Fingerprint(definitions.Custom())
	if err != nil {
		t.Fatal(err)
	}
	disk, err := custom.Fingerprint(os.DirFS("custom"))
	if err != nil {
		t.Fatal(err)
	}
	if built != disk {
		t.Fatalf("built in %s, folder %s", built, disk)
	}
}

// The local definitions are not changed by the custom files beside them: their fingerprint
// walks FS, which does not hold them.
func TestTheLocalDefinitionsDoNotHoldTheCustomFiles(t *testing.T) {
	if _, err := fs.Stat(definitions.FS(), "custom"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("FS holds custom: %v", err)
	}
	if _, err := local.Read(definitions.FS()); err != nil {
		t.Fatal(err)
	}
}
