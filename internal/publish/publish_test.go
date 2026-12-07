package publish_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"maps"
	"slices"
	"testing"

	"gocloud.dev/blob/memblob"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
)

func smallSnapshot() publish.Snapshot {
	s := publish.Snapshot{Format: publish.Format, Version: 7, CreatedAt: "2026-12-07T10:00:00.123Z",
		Sources: map[string]string{"wappalyzer": "abc"},
		Vendors: []publish.Vendor{}, Categories: []publish.Category{}, Services: []publish.Service{}, Rules: []publish.Rule{},
		Products:  []publish.Product{{Key: "nginx", Name: "Nginx <web>", Categories: []int{}, Names: []string{"Nginx"}, Aliases: []string{}}},
		PageRules: publish.PageRules{Technologies: map[string]publish.Technology{}, Categories: map[string]publish.PageCategory{}}}
	s.ContentSHA256 = s.ContentHash()
	return s
}

func TestWriteWritesTheSnapshotFileThenThePointer(t *testing.T) {
	ctx := t.Context()
	b := memblob.OpenBucket(nil)
	defer b.Close()
	s := smallSnapshot()
	sum, n, err := publish.Write(ctx, b, s)
	if err != nil {
		t.Fatal(err)
	}

	gz, err := b.ReadAll(ctx, "v1/versions/7.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(gz)
	if sum != hex.EncodeToString(h[:]) || n != int64(len(gz)) {
		t.Fatalf("Write gave %s %d, the file is %x %d", sum, n, h, len(gz))
	}
	want, err := s.Encode()
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("the file holds\n%s\nwant\n%s", got, want)
	}
	// compressed at the measured level: the same bytes as gzip at GzipLevel gives
	var again bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&again, publish.GzipLevel)
	zw.Write(want)
	zw.Close()
	if !bytes.Equal(again.Bytes(), gz) {
		t.Error("the file is not gzip at GzipLevel")
	}
	if a, err := b.Attributes(ctx, "v1/versions/7.json.gz"); err != nil || a.ContentType != "application/gzip" || a.ContentEncoding != "" {
		t.Errorf("file attributes %+v %v", a, err)
	}

	raw, err := b.ReadAll(ctx, publish.LatestKey)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if keys := slices.Sorted(maps.Keys(fields)); !slices.Equal(keys, []string{"bytes", "created_at", "sha256", "version"}) {
		t.Fatalf("latest.json has %v", keys)
	}
	var p publish.Pointer
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	if p != (publish.Pointer{Version: 7, SHA256: sum, Bytes: n, CreatedAt: "2026-12-07T10:00:00.123Z"}) {
		t.Fatalf("latest.json %+v", p)
	}
	if a, err := b.Attributes(ctx, publish.LatestKey); err != nil || a.ContentType != "application/json" {
		t.Errorf("latest.json attributes %+v %v", a, err)
	}
}

func TestWriteRefusesASnapshotWithoutVersionTimeOrHash(t *testing.T) {
	ctx := t.Context()
	b := memblob.OpenBucket(nil)
	defer b.Close()
	for name, change := range map[string]func(*publish.Snapshot){
		"no version": func(s *publish.Snapshot) { s.Version = 0 },
		"no time":    func(s *publish.Snapshot) { s.CreatedAt = "" },
		"no hash":    func(s *publish.Snapshot) { s.ContentSHA256 = "" },
		"wrong hash": func(s *publish.Snapshot) { s.ContentSHA256 = "00" },
	} {
		s := smallSnapshot()
		change(&s)
		if _, _, err := publish.Write(ctx, b, s); err == nil {
			t.Errorf("%s: written", name)
		}
	}
	if ok, _ := b.Exists(ctx, publish.LatestKey); ok {
		t.Error("a refused snapshot wrote latest.json")
	}
}
