package registry_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gocloud.dev/blob"
	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

func TestReadFileGivesOneRecordPerProvider(t *testing.T) {
	b, err := registry.ReadFile(testdata.Path("registry", "snapshot.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	services := 0
	for _, r := range b.Records {
		p, err := registry.Decode(r.Document)
		if err != nil || r.Kind != "provider" || r.Key != p.Document.Slug {
			t.Fatalf("%s: %v", r.Key, err)
		}
		services += len(p.Document.Services)
	}
	if b.Source != source.Registry || b.Version == "" || len(b.Records) != 185 || services != 274 {
		t.Fatalf("version %q, %d providers, %d services; want 185 and 274", b.Version, len(b.Records), services)
	}
}

func TestReadFileSummarisesRangesAndDropsThem(t *testing.T) {
	b, err := registry.ReadFile(testdata.Path("registry", "small.json"))
	if err != nil {
		t.Fatal(err)
	}
	if b.Version != "run-7 2026-12-01T03:00:00Z" || len(b.Records) != 2 || b.Records[0].Key != "acme" || b.Records[1].Key != "beta" {
		t.Fatalf("%q %+v", b.Version, b.Records)
	}
	p, err := registry.Decode(b.Records[0].Document)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]registry.RangeSummary{"acme.cloud": {Active: 3, Feeds: []string{"azure", "bgp", "ripe"}}}
	if !reflect.DeepEqual(p.Ranges, want) {
		t.Fatalf("ranges %+v, want %+v", p.Ranges, want)
	}
	for _, s := range p.Document.Services {
		if len(s.Evidence.IPRanges) != 0 {
			t.Fatalf("%s keeps %d ranges", s.Key, len(s.Evidence.IPRanges))
		}
	}
	if strings.Contains(string(b.Records[0].Document), "10.0.0.0") {
		t.Fatal("a range is in the stored document")
	}
}

func put(t *testing.T, bk *blob.Bucket, key, body string) {
	t.Helper()
	if err := bk.WriteAll(context.Background(), key, []byte(body), nil); err != nil {
		t.Fatal(err)
	}
}

func doc(slug, version string) string {
	return `{"version":"` + version + `","slug":"` + slug + `","display_name":"` + slug + `","category":"x","aliases":[],"provider_keys":[],"services":[],"candidates":[]}`
}

func TestReadBucket(t *testing.T) {
	ctx := context.Background()
	bk := memblob.OpenBucket(nil)
	defer bk.Close()
	put(t, bk, "changes/index.json", `{"runs":[{"run_id":"r2","published_at":"2026-12-02T00:00:00Z"},{"run_id":"r1","published_at":"2026-12-01T00:00:00Z"}],"providers":["zed","acme"]}`)
	put(t, bk, "providers/acme/latest.json", doc("acme", "provider-recon/v1"))
	put(t, bk, "providers/zed/latest.json", doc("zed", "provider-recon/v1"))
	b, err := registry.ReadBucket(ctx, bk)
	if err != nil {
		t.Fatal(err)
	}
	if b.Source != source.Registry || b.Version != "r2 2026-12-02T00:00:00Z" || len(b.Records) != 2 || b.Records[0].Key != "acme" || b.Records[1].Key != "zed" {
		t.Fatalf("%+v", b)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(b.Records[0].Document, &m); err != nil || m["document"] == nil {
		t.Fatalf("%v %s", err, b.Records[0].Document)
	}
}

func TestReadBucketRefusals(t *testing.T) {
	ctx := context.Background()
	cases := map[string]struct {
		index string
		docs  map[string]string
		want  string
	}{
		"missing document": {`{"runs":[{"run_id":"r","published_at":"2026-12-01T00:00:00Z"}],"providers":["acme","gone"]}`, map[string]string{"acme": doc("acme", "provider-recon/v1")}, "gone"},
		"not a plain name": {`{"runs":[{"run_id":"r","published_at":"2026-12-01T00:00:00Z"}],"providers":["../x"]}`, nil, "../x"},
		"other version":    {`{"runs":[{"run_id":"r","published_at":"2026-12-01T00:00:00Z"}],"providers":["old"]}`, map[string]string{"old": doc("old", "provider-recon/v0")}, "old"},
		"no provider":      {`{"runs":[{"run_id":"r","published_at":"2026-12-01T00:00:00Z"}],"providers":[]}`, nil, "registry bucket: changes/index.json lists no provider"},
		"no run":           {`{"runs":[],"providers":["a"]}`, map[string]string{"a": doc("a", "provider-recon/v1")}, "registry bucket: changes/index.json names no run"},
		"run without id":   {`{"runs":[{"run_id":"","published_at":"2026-12-01T00:00:00Z"}],"providers":["a"]}`, map[string]string{"a": doc("a", "provider-recon/v1")}, "names no run"},
		"other slug":       {`{"runs":[{"run_id":"r","published_at":"2026-12-01T00:00:00Z"}],"providers":["a"]}`, map[string]string{"a": doc("b", "provider-recon/v1")}, "a"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			bk := memblob.OpenBucket(nil)
			defer bk.Close()
			put(t, bk, "changes/index.json", c.index)
			for slug, d := range c.docs {
				put(t, bk, "providers/"+slug+"/latest.json", d)
			}
			b, err := registry.ReadBucket(ctx, bk)
			if err == nil || !strings.Contains(err.Error(), c.want) || len(b.Records) != 0 {
				t.Fatalf("err %v, %d records", err, len(b.Records))
			}
		})
	}
}

func TestBucketErrorsLeakNothing(t *testing.T) {
	// An unreachable endpoint and a made-up bucket: the read fails, the error names neither.
	cfg := config.RegistryS3{Endpoint: "http://127.0.0.1:1/secret-endpoint", Region: "auto", Bucket: "secret-bucket-name", AccessKey: "AK", SecretKey: "SK"}
	bk, err := registry.OpenBucket(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer bk.Close()
	_, err = registry.ReadBucket(context.Background(), bk)
	if err == nil {
		t.Fatal("want an error")
	}
	for _, s := range []string{"secret-endpoint", "secret-bucket-name", "127.0.0.1", "AK", "SK"} {
		if strings.Contains(err.Error(), s) {
			t.Fatalf("error %q contains %q", err, s)
		}
	}
	if !strings.HasPrefix(err.Error(), "registry bucket: read changes/index.json: ") {
		t.Fatalf("error %q", err)
	}
}

func TestOpenBucketNotConfigured(t *testing.T) {
	_, err := registry.OpenBucket(config.RegistryS3{Bucket: "b"})
	if err == nil || err.Error() != "registry bucket: not configured (PC_REGISTRY_S3_*)" {
		t.Fatalf("%v", err)
	}
}

func TestReadBucketNewestRunIsNotTheFirst(t *testing.T) {
	bk := memblob.OpenBucket(nil)
	defer bk.Close()
	put(t, bk, "changes/index.json", `{"runs":[{"run_id":"old","published_at":"2026-11-01T00:00:00Z"},{"run_id":"new","published_at":"2026-12-05T10:00:00+01:00"},{"run_id":"mid","published_at":"2026-12-01T00:00:00Z"}],"providers":["a"]}`)
	put(t, bk, "providers/a/latest.json", doc("a", "provider-recon/v1"))
	b, err := registry.ReadBucket(context.Background(), bk)
	if err != nil || b.Version != "new 2026-12-05T10:00:00+01:00" {
		t.Fatalf("%q %v", b.Version, err)
	}
}

func TestReadFileRefusals(t *testing.T) {
	cases := map[string]string{
		"no documents": `{"format":"provider-recon-baseline/v1","run_id":"r","published_at":"2026-12-01T00:00:00Z","documents":[]}`,
		"no run id":    `{"format":"provider-recon-baseline/v1","run_id":"","published_at":"2026-12-01T00:00:00Z","documents":[` + doc("a", "provider-recon/v1") + `]}`,
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "snap.json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			b, err := registry.ReadFile(path)
			if err == nil || !strings.Contains(err.Error(), path) || len(b.Records) != 0 {
				t.Fatalf("err %v", err)
			}
		})
	}
}
