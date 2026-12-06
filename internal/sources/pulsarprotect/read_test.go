package pulsarprotect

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

func doc(t *testing.T, b source.Batch, kind, key string) json.RawMessage {
	t.Helper()
	for _, r := range b.Records {
		if r.Kind == kind && r.Key == key {
			return r.Document
		}
	}
	t.Fatalf("no %s record %q", kind, key)
	return nil
}

func copyTree(t *testing.T) string {
	t.Helper()
	src := testdata.Path("pulsarprotect")
	dst := t.TempDir()
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		out := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(out), 0o755); err != nil {
			return err
		}
		return os.WriteFile(out, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dst
}

func TestReadFixture(t *testing.T) {
	b, err := Read(testdata.Path("pulsarprotect"))
	if err != nil {
		t.Fatal(err)
	}
	if b.Source != source.PulsarProtect {
		t.Fatalf("source %q", b.Source)
	}
	if got := strings.Join(keys(b, "product"), ","); got != "apache-http-server,postfix" {
		t.Errorf("product keys %s", got)
	}
	if got := strings.Join(keys(b, "html_pattern"), ","); got != "Apache Tomcat" {
		t.Errorf("html_pattern keys %s", got)
	}
	if got := strings.Join(keys(b, "protocol_mark"), ","); got != "DMARC,IMAP" {
		t.Errorf("protocol_mark keys %s", got)
	}
	if len(b.Records) != 5 {
		t.Errorf("%d records", len(b.Records))
	}
	for i := 1; i < len(b.Records); i++ {
		p, c := b.Records[i-1], b.Records[i]
		if p.Kind > c.Kind || (p.Kind == c.Kind && p.Key >= c.Key) {
			t.Errorf("not sorted at %d", i)
		}
	}
	if string(doc(t, b, "protocol_mark", "IMAP")) != "{}" {
		t.Errorf("mark document %s", doc(t, b, "protocol_mark", "IMAP"))
	}
	p, err := DecodePatterns(doc(t, b, "html_pattern", "Apache Tomcat"))
	if err != nil || len(p) != 1 || !strings.HasSuffix(p[0], `\;version:\1`) {
		t.Errorf("patterns %v %v", p, err)
	}
}

func TestDecodeProduct(t *testing.T) {
	b, err := Read(testdata.Path("pulsarprotect"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := DecodeProduct(doc(t, b, "product", "postfix"))
	if err != nil {
		t.Fatal(err)
	}
	if p.Name != "Postfix" || p.Website == nil || *p.Website != "https://www.postfix.org" ||
		len(p.BannerPatterns) != 1 || len(p.Aliases) != 1 || p.UpstreamFallback {
		t.Errorf("postfix %+v", p)
	}
	if p.Description != nil || p.SaaS != nil || p.OSS != nil || p.CPEVendor != nil {
		t.Errorf("unset fields not nil: %+v", p)
	}
	// the record keeps fields Product does not decode
	if !strings.Contains(string(doc(t, b, "product", "postfix")), `"layer"`) {
		t.Errorf("layer lost: %s", doc(t, b, "product", "postfix"))
	}
	a, err := DecodeProduct(doc(t, b, "product", "apache-http-server"))
	if err != nil || !a.UpstreamFallback || len(a.Aliases) != 2 {
		t.Errorf("apache %+v %v", a, err)
	}
}

func TestVersionStable(t *testing.T) {
	a, _ := Read(testdata.Path("pulsarprotect"))
	b, _ := Read(testdata.Path("pulsarprotect"))
	if a.Version == "" || a.Version != b.Version {
		t.Fatalf("versions %q %q", a.Version, b.Version)
	}
	dir := copyTree(t)
	p := filepath.Join(dir, "catalogue/products/postfix.json")
	if err := os.WriteFile(p, []byte(`{"name":"Postfix"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Read(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c.Version == a.Version {
		t.Error("version did not change with a file")
	}
}

func TestReadErrors(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(dir string)
		want   string
	}{
		{"no products dir", func(d string) { os.RemoveAll(filepath.Join(d, "catalogue")) }, "catalogue/products"},
		{"no json files", func(d string) {
			m, _ := filepath.Glob(filepath.Join(d, "catalogue/products/*.json"))
			for _, f := range m {
				os.Remove(f)
			}
		}, "catalogue/products"},
		{"missing patterns", func(d string) { os.Remove(filepath.Join(d, "browser/extension/local-html-patterns.json")) }, "browser/extension/local-html-patterns.json"},
		{"missing signals", func(d string) { os.Remove(filepath.Join(d, "internal/provrecon/signals/dns_signals.yaml")) }, "dns_signals.yaml"},
		{"not an object", func(d string) {
			os.WriteFile(filepath.Join(d, "catalogue/products/postfix.json"), []byte(`[1]`), 0o644)
		}, "postfix.json"},
		{"empty name", func(d string) {
			os.WriteFile(filepath.Join(d, "catalogue/products/postfix.json"), []byte(`{"name":""}`), 0o644)
		}, "postfix.json"},
		{"bad patterns", func(d string) {
			os.WriteFile(filepath.Join(d, "browser/extension/local-html-patterns.json"), []byte(`{"A":1}`), 0o644)
		}, "local-html-patterns.json"},
		{"bad yaml", func(d string) {
			os.WriteFile(filepath.Join(d, "internal/provrecon/signals/dns_signals.yaml"), []byte("signals: [\n"), 0o644)
		}, "dns_signals.yaml"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := copyTree(t)
			c.mutate(dir)
			_, err := Read(dir)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("error %v, want it to name %q", err, c.want)
			}
			if strings.Contains(err.Error(), dir) {
				t.Errorf("error holds the absolute path: %v", err)
			}
		})
	}
}
