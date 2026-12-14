package nuclei_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
)

func unpack(t *testing.T, data []byte) (names []string, files map[string][]byte, hdrs map[string]*tar.Header) {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if zr.Name != "" || !zr.ModTime.IsZero() || zr.Comment != "" {
		t.Errorf("gzip header %q %v %q", zr.Name, zr.ModTime, zr.Comment)
	}
	files, hdrs = map[string][]byte{}, map[string]*tar.Header{}
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return names, files, hdrs
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		names, files[h.Name], hdrs[h.Name] = append(names, h.Name), b, h
	}
}

func TestPackIsStable(t *testing.T) {
	long := strings.Repeat("d/", 80) + "x.yaml" // a name over 100 bytes
	a := []nuclei.Entry{{Path: "b/two.yaml", Content: []byte("two\n")}, {Path: "a.yaml", Content: []byte("one")},
		{Path: long, Content: []byte("long")}, {Path: "helpers/Z.txt", Content: []byte{0, 1, 2, 0xff}}, {Path: "empty.txt", Content: nil}}
	b := []nuclei.Entry{a[3], a[4], a[0], a[2], a[1]}
	first, err := nuclei.Pack(a)
	if err != nil {
		t.Fatal(err)
	}
	second, err := nuclei.Pack(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, second) {
		t.Error("another order gives other bytes")
	}
	if a[0].Path != "b/two.yaml" {
		t.Error("Pack reordered the caller's slice")
	}
	names, files, hdrs := unpack(t, first)
	want := []string{"a.yaml", "b/two.yaml", long, "empty.txt", "helpers/Z.txt"}
	if !slices.Equal(names, want) {
		t.Errorf("order %q, want %q", names, want)
	}
	for _, e := range a {
		if !bytes.Equal(files[e.Path], e.Content) {
			t.Errorf("%s: %q", e.Path, files[e.Path])
		}
		h := hdrs[e.Path]
		if h.Typeflag != tar.TypeReg || h.Mode != 0o644 || !h.ModTime.IsZero() && h.ModTime.Unix() != 0 || h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
			t.Errorf("%s: header %+v", e.Path, h)
		}
	}
}

func TestPackRefusesAnUnsafeOrRepeatedPath(t *testing.T) {
	for name, p := range map[string]string{
		"empty": "", "absolute": "/etc/x.yaml", "dot": ".", "dot segment": "a/./b.yaml", "double slash": "a//b.yaml",
		"trailing slash": "a/b/", "dot-dot": "../x.yaml", "dot-dot inside": "a/../b.yaml", "dot-dot alone": "..",
		"backslash": `a\b.yaml`, "nul": "a\x00b.yaml",
	} {
		out, err := nuclei.Pack([]nuclei.Entry{{Path: "ok.yaml", Content: []byte("x")}, {Path: p, Content: []byte("y")}})
		if err == nil || out != nil {
			t.Errorf("%s: %v, %d bytes", name, err, len(out))
		}
	}
	out, err := nuclei.Pack([]nuclei.Entry{{Path: "a.yaml"}, {Path: "b.yaml"}, {Path: "a.yaml"}})
	if err == nil || out != nil {
		t.Errorf("a repeated path: %v, %d bytes", err, len(out))
	}
	if _, err := nuclei.Pack([]nuclei.Entry{{Path: "a..b.yaml"}, {Path: "..a/b"}, {Path: "a/b..c"}}); err != nil {
		t.Errorf("names that only hold dots: %v", err)
	}
}
