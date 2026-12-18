package definitions_test

import (
	"io/fs"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/definitions"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/local"
)

// productNames returns each product file's CPE names as "part:vendor:product", by the file's key.
func productNames(t *testing.T) map[string][]string {
	t.Helper()
	fsys := definitions.FS()
	if _, err := local.Read(fsys); err != nil {
		t.Fatalf("local.Read: %v", err)
	}
	files, err := fs.Glob(fsys, local.ProductsDir+"/*.json")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for _, f := range files {
		data, err := fs.ReadFile(fsys, f)
		if err != nil {
			t.Fatal(err)
		}
		p, err := local.DecodeProduct(data)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		keys, err := local.ProductCPEKeys(p)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		key := strings.TrimSuffix(path.Base(f), ".json")
		for _, k := range keys {
			out[key] = append(out[key], k.Part()+":"+k.Vendor()+":"+k.Product())
		}
		sort.Strings(out[key])
	}
	return out
}

func TestOperatingSystemProducts(t *testing.T) {
	names := productNames(t)

	osProducts := 0
	owner := map[string]string{}
	for key, list := range names {
		hasOS := false
		for _, n := range list {
			if !strings.HasPrefix(n, "o:") {
				continue
			}
			hasOS = true
			if prev, ok := owner[n]; ok {
				t.Errorf("name %q is claimed by %q and %q", n, prev, key)
			}
			owner[n] = key
		}
		if hasOS {
			osProducts++
		}
	}
	if osProducts != 73 {
		t.Errorf("products with an operating-system name = %d, want 73", osProducts)
	}

	want := map[string][]string{
		"linux-kernel": {"o:linux:linux_kernel"},
		"macos":        {"o:apple:macos", "o:apple:mac_os_x", "o:apple:mac_os"},
		"hp-ux":        {"o:hp:hp-ux"},
		"sunos":        {"o:sun:sunos"},
		"nginx":        {"a:f5:nginx"},
	}
	for key, w := range want {
		got := map[string]bool{}
		for _, n := range names[key] {
			if strings.HasPrefix(n, "a:") && key == "nginx" && n != "a:f5:nginx" {
				continue // nginx's other application aliases are not under test
			}
			got[n] = true
		}
		for _, n := range w {
			if !got[n] {
				t.Errorf("%s: missing %q (has %v)", key, n, names[key])
			}
			delete(got, n)
		}
		if key != "nginx" && len(got) > 0 {
			t.Errorf("%s: unexpected names %v", key, got)
		}
	}
}
