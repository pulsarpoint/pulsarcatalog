package registry_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"reflect"
	"testing"

	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
	"github.com/pulsarpoint/pulsarcatalog/testdata"
)

// The batch keeps every address range of the document beside the records, with every field
// as written and the key of its service; a provider without ranges has an empty list.
func TestReadFileKeepsTheRangesBesideTheRecords(t *testing.T) {
	b, err := registry.ReadFile(testdata.Path("registry", "small.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := []source.Range{
		{Service: "acme.cloud", CIDR: "10.0.0.0/24", Confidence: 1, Source: "official_feed", Collector: "azure", Status: "active",
			FirstSeen: "2026-01-01", LastSeen: "2026-12-01"},
		{Service: "acme.cloud", CIDR: "10.0.1.0/24", Confidence: 1, Source: "official_feed", Collector: "azure", Status: "removed",
			FirstSeen: "2026-01-01", LastSeen: "2026-06-01", RemovedAt: "2026-07-01"},
		{Service: "acme.cloud", CIDR: "10.0.2.0/24", Confidence: 0.5, Source: "bgp", Collector: "bgp", Status: "active",
			FirstSeen: "2026-01-01", LastSeen: "2026-12-01"},
		{Service: "acme.cloud", CIDR: "10.0.3.0/24", Confidence: 0.5, Source: "official_feed", Collector: "ripe", Status: "missing",
			FirstSeen: "2026-01-01", LastSeen: "2026-11-20", MissingSince: "2026-11-21"},
	}
	if !reflect.DeepEqual(b.Ranges["acme"], want) {
		t.Fatalf("acme's ranges %+v\nwant %+v", b.Ranges["acme"], want)
	}
	if r, ok := b.Ranges["beta"]; !ok || len(r) != 0 {
		t.Fatalf("beta: %v %v", r, ok)
	}
	if len(b.Ranges) != len(b.Records) {
		t.Fatalf("%d range lists for %d providers", len(b.Ranges), len(b.Records))
	}
}

// Every field of a range reaches the batch, the optional ones included.
func TestReadBucketKeepsEveryFieldOfARange(t *testing.T) {
	bk := memblob.OpenBucket(nil)
	defer bk.Close()
	put(t, bk, "changes/index.json", `{"runs":[{"run_id":"r","published_at":"2026-12-01T00:00:00Z"}],"providers":["acme"]}`)
	put(t, bk, "providers/acme/latest.json", `{"version":"provider-recon/v1","slug":"acme","display_name":"Acme","category":"cloud",
		"aliases":[],"provider_keys":[],"candidates":[],"services":[
		{"service_key":"acme.a","display_name":"A","service_types":[],"traits":[],"evidence":{"ip_ranges":[
		  {"cidr":"2001:db8::/32","region":"eu-west-1","feed_tag":"EC2","confidence":0.9,"note":"n","source":"official_feed",
		   "collector":"aws","source_url":"https://ip-ranges.example/ip-ranges.json","source_version":"2026-12-01-01",
		   "status":"removed","first_seen":"2026-01-01","last_seen":"2026-05-01","missing_since":"2026-05-02",
		   "removed_at":"2026-06-01","removal_action":"grace_expired","restored_at":"2026-06-03"}]}},
		{"service_key":"acme.b","display_name":"B","service_types":[],"traits":[],"evidence":{"ip_ranges":[
		  {"cidr":"192.0.2.0/24","confidence":1,"source":"curated","status":"active","first_seen":"2026-02-01","last_seen":"2026-12-01"}]}}]}`)
	b, err := registry.ReadBucket(context.Background(), bk)
	if err != nil {
		t.Fatal(err)
	}
	want := []source.Range{
		{Service: "acme.a", CIDR: "2001:db8::/32", Region: "eu-west-1", FeedTag: "EC2", Confidence: 0.9, Note: "n", Source: "official_feed",
			Collector: "aws", SourceURL: "https://ip-ranges.example/ip-ranges.json", SourceVersion: "2026-12-01-01", Status: "removed",
			FirstSeen: "2026-01-01", LastSeen: "2026-05-01", MissingSince: "2026-05-02", RemovedAt: "2026-06-01",
			RemovalAction: "grace_expired", RestoredAt: "2026-06-03"},
		{Service: "acme.b", CIDR: "192.0.2.0/24", Confidence: 1, Source: "curated", Status: "active", FirstSeen: "2026-02-01", LastSeen: "2026-12-01"},
	}
	if !reflect.DeepEqual(b.Ranges["acme"], want) {
		t.Fatalf("%+v\nwant %+v", b.Ranges["acme"], want)
	}
}

// recordsDigest is the SHA-256 of the record documents ReadFile gives for small.json and the
// real snapshot, taken at ea840c7 (before the ranges were kept): keeping the ranges changes no
// byte of a record, so no content hash, no merge and no published file changes.
const recordsDigest = "457ba8d11042836f040dae4be61adb25c2c18c4ee2ff3f3e6af9386acab18dca"

func TestTheRecordsAreTheBytesTheyWereBeforeTheRangesWereKept(t *testing.T) {
	h := sha256.New()
	for _, f := range []string{"small.json", "snapshot.json.gz"} {
		b, err := registry.ReadFile(testdata.Path("registry", f))
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range b.Records {
			h.Write([]byte(r.Kind + "\x00" + r.Key + "\x00"))
			h.Write(r.Document)
			h.Write([]byte{0})
		}
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != recordsDigest {
		t.Fatalf("the records' digest is %s, was %s", got, recordsDigest)
	}
}
