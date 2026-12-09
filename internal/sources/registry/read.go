package registry

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"gocloud.dev/blob"
	"gocloud.dev/blob/s3blob"
	"gocloud.dev/gcerrors"

	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// snapshotFormat is the layout of a snapshot file (provider-recon's baseline bundle).
const snapshotFormat = "provider-recon-baseline/v1"

const (
	indexKey = "changes/index.json"
	kind     = "provider"
)

// Provider is what a record's document holds: the provider document with the address
// ranges taken out, and a summary of those ranges per service.
type Provider struct {
	Document Document                `json:"document"`
	Ranges   map[string]RangeSummary `json:"ranges"`
}

// RangeSummary counts a service's address ranges that are not removed and names the
// collectors that supplied them.
type RangeSummary struct {
	Active int      `json:"active"`
	Feeds  []string `json:"feeds"`
}

// Decode reads a record's document back.
func Decode(doc json.RawMessage) (Provider, error) {
	var p Provider
	if err := json.Unmarshal(doc, &p); err != nil {
		return Provider{}, fmt.Errorf("registry: record document: %w", err)
	}
	return p, nil
}

type snapshot struct {
	Format      string     `json:"format"`
	RunID       string     `json:"run_id"`
	PublishedAt string     `json:"published_at"`
	Documents   []Document `json:"documents"`
}

// ReadFile reads a snapshot file, plain JSON or gzip, into one record per provider and the
// providers' address ranges.
func ReadFile(path string) (source.Batch, error) {
	// No size cap on purpose: no largest real case is measured; the file is the caller's own.
	raw, err := os.ReadFile(path)
	if err != nil {
		return source.Batch{}, fmt.Errorf("registry: read snapshot: %w", err)
	}
	if bytes.HasPrefix(raw, []byte{0x1f, 0x8b}) {
		zr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return source.Batch{}, fmt.Errorf("registry: snapshot %s: %w", path, err)
		}
		defer zr.Close()
		// No size cap on purpose (no measured largest case).
		if raw, err = io.ReadAll(zr); err != nil {
			return source.Batch{}, fmt.Errorf("registry: snapshot %s: %w", path, err)
		}
	}
	var s snapshot
	if err := json.Unmarshal(raw, &s); err != nil {
		return source.Batch{}, fmt.Errorf("registry: snapshot %s: %w", path, err)
	}
	if s.Format != snapshotFormat {
		return source.Batch{}, fmt.Errorf("registry: snapshot %s: format %q, want %q", path, s.Format, snapshotFormat)
	}
	if len(s.Documents) == 0 {
		return source.Batch{}, fmt.Errorf("registry: snapshot %s: no document", path)
	}
	if s.RunID == "" {
		return source.Batch{}, fmt.Errorf("registry: snapshot %s: no run_id", path)
	}
	b := source.Batch{Source: source.Registry, Version: version(s.RunID, s.PublishedAt), Ranges: map[string][]source.Range{}}
	seen := map[string]bool{}
	for _, d := range s.Documents {
		if seen[d.Slug] {
			return source.Batch{}, fmt.Errorf("registry: snapshot %s: provider %q is listed twice", path, d.Slug)
		}
		seen[d.Slug] = true
		r, err := record(d)
		if err != nil {
			return source.Batch{}, err
		}
		b.Records = append(b.Records, r)
		b.Ranges[d.Slug] = ranges(d)
	}
	sortRecords(b.Records)
	return b, nil
}

func version(runID, publishedAt string) string { return runID + " " + publishedAt }

func sortRecords(rs []source.Record) {
	sort.Slice(rs, func(i, j int) bool { return rs[i].Key < rs[j].Key })
}

// ranges are the document's address ranges, every service's in order, with the service's key.
func ranges(d Document) []source.Range {
	out := []source.Range{}
	for _, s := range d.Services {
		for _, r := range s.Evidence.IPRanges {
			out = append(out, source.Range{Service: s.Key, CIDR: r.CIDR, Region: r.Region, FeedTag: r.FeedTag,
				Confidence: r.Confidence, Note: r.Note, Source: string(r.Source), Collector: r.Collector, SourceURL: r.SourceURL,
				SourceVersion: r.SourceVersion, Status: r.Status, FirstSeen: r.FirstSeen, LastSeen: r.LastSeen,
				MissingSince: r.MissingSince, RemovedAt: r.RemovedAt, RemovalAction: r.RemovalAction, RestoredAt: r.RestoredAt})
		}
	}
	return out
}

// record checks a document and turns it into a record: the ranges are summarised and
// emptied (the batch carries them beside the records: ranges).
func record(d Document) (source.Record, error) {
	if d.Version != ContractVersion {
		return source.Record{}, fmt.Errorf("registry: provider %q: version %q, want %q", d.Slug, d.Version, ContractVersion)
	}
	if !plainName(d.Slug) {
		return source.Record{}, fmt.Errorf("registry: provider slug %q is not a plain name", d.Slug)
	}
	p := Provider{Ranges: map[string]RangeSummary{}}
	d.Services = slices.Clone(d.Services)
	for i := range d.Services {
		s := &d.Services[i]
		var sum RangeSummary
		feeds := map[string]bool{}
		for _, r := range s.Evidence.IPRanges {
			if r.Status == Removed {
				continue
			}
			sum.Active++
			if r.Collector != "" {
				feeds[r.Collector] = true
			}
		}
		if len(s.Evidence.IPRanges) > 0 {
			sum.Feeds = make([]string, 0, len(feeds))
			for f := range feeds {
				sum.Feeds = append(sum.Feeds, f)
			}
			sort.Strings(sum.Feeds)
			p.Ranges[s.Key] = sum
		}
		s.Evidence.IPRanges = []IPRange{}
	}
	p.Document = d
	doc, err := json.Marshal(p)
	if err != nil {
		return source.Record{}, fmt.Errorf("registry: provider %q: %w", d.Slug, err)
	}
	return source.Record{Kind: kind, Key: d.Slug, Document: doc}, nil
}

// plainName reports whether slug can be one part of a bucket key: a name, no path, no space.
func plainName(slug string) bool {
	if slug == "" || slug == "." || !fs.ValidPath(slug) || strings.ContainsAny(slug, `/\`) {
		return false
	}
	for _, r := range slug {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// bucketIndex is the part of the publish index that is read here.
type bucketIndex struct {
	Runs []struct {
		RunID       string `json:"run_id"`
		PublishedAt string `json:"published_at"`
	} `json:"runs"`
	Providers []string `json:"providers"`
}

// readIndex reads the index and the version of its newest run.
func readIndex(ctx context.Context, b *blob.Bucket) (idx bucketIndex, ver string, err error) {
	raw, err := get(ctx, b, indexKey)
	if err != nil {
		return idx, "", err
	}
	if err := json.Unmarshal(raw, &idx); err != nil {
		return idx, "", fmt.Errorf("registry bucket: %s: %w", indexKey, err)
	}
	if len(idx.Providers) == 0 {
		return idx, "", fmt.Errorf("registry bucket: %s lists no provider", indexKey)
	}
	// The newest run is the one with the greatest published_at; the first of equals.
	best := -1
	var bestAt time.Time
	for i, r := range idx.Runs {
		at, err := time.Parse(time.RFC3339, r.PublishedAt)
		if err != nil {
			return idx, "", fmt.Errorf("registry bucket: %s: run %d has no valid published_at", indexKey, i)
		}
		if best < 0 || at.After(bestAt) {
			best, bestAt = i, at
		}
	}
	if best < 0 || idx.Runs[best].RunID == "" {
		return idx, "", fmt.Errorf("registry bucket: %s names no run", indexKey)
	}
	return idx, version(idx.Runs[best].RunID, idx.Runs[best].PublishedAt), nil
}

// BucketVersion reads only the index and returns the version of its newest run, the one
// ReadBucket's batch would have.
func BucketVersion(ctx context.Context, b *blob.Bucket) (string, error) {
	_, v, err := readIndex(ctx, b)
	return v, err
}

// ReadBucket reads the index and the newest document of every provider it lists, into one
// record per provider and the providers' address ranges. Nothing
// is returned unless every listed provider is there and valid.
func ReadBucket(ctx context.Context, b *blob.Bucket) (source.Batch, error) {
	idx, v, err := readIndex(ctx, b)
	if err != nil {
		return source.Batch{}, err
	}
	out := source.Batch{Source: source.Registry, Version: v, Ranges: map[string][]source.Range{}}
	seen := map[string]bool{}
	for _, slug := range idx.Providers {
		if !plainName(slug) {
			return source.Batch{}, fmt.Errorf("registry bucket: %s: slug %q is not a plain name", indexKey, slug)
		}
		if seen[slug] {
			return source.Batch{}, fmt.Errorf("registry bucket: %s: slug %q is listed twice", indexKey, slug)
		}
		seen[slug] = true
		key := "providers/" + slug + "/latest.json"
		raw, err := get(ctx, b, key)
		if err != nil {
			return source.Batch{}, fmt.Errorf("provider %q: %w", slug, err)
		}
		var d Document
		if err := json.Unmarshal(raw, &d); err != nil {
			return source.Batch{}, fmt.Errorf("registry bucket: provider %q: %s: %w", slug, key, err)
		}
		if d.Slug != slug {
			return source.Batch{}, fmt.Errorf("registry bucket: provider %q: %s holds the document of %q", slug, key, d.Slug)
		}
		r, err := record(d)
		if err != nil {
			return source.Batch{}, err
		}
		out.Records = append(out.Records, r)
		out.Ranges[slug] = ranges(d)
	}
	sortRecords(out.Records)
	return out, nil
}

// get reads one object. Its error names the object key and the kind of failure, never the
// bucket or the endpoint (gocloud's own text carries them).
func get(ctx context.Context, b *blob.Bucket, key string) ([]byte, error) {
	// No size cap on purpose: no largest real case is measured; the caller's context bounds the read.
	raw, err := b.ReadAll(ctx, key)
	if err != nil {
		var what string
		switch {
		case errors.Is(ctx.Err(), context.Canceled) || errors.Is(ctx.Err(), context.DeadlineExceeded):
			what = "cancelled"
		default:
			switch gcerrors.Code(err) {
			case gcerrors.NotFound:
				what = "not found"
			case gcerrors.PermissionDenied:
				what = "permission denied"
			default:
				what = "other failure"
			}
		}
		return nil, fmt.Errorf("registry bucket: read %s: %s", key, what)
	}
	return raw, nil
}

// OpenBucket opens the registry bucket at path-style addresses (<endpoint>/<bucket>/<key>,
// which S3-compatible stores want). Uploads are not made here, but the checksum setting is
// the one pulsarprotectmail's blobstore.OpenS3 uses for the same kind of store.
func OpenBucket(cfg config.RegistryS3) (*blob.Bucket, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("registry bucket: not configured (PC_REGISTRY_S3_*)")
	}
	region := cfg.Region
	if region == "" {
		region = "auto"
	}
	client := s3.New(s3.Options{
		Region:       region,
		BaseEndpoint: aws.String(cfg.Endpoint),
		UsePathStyle: true,
		Credentials:  credentials.NewStaticCredentialsProvider(cfg.AccessKey, cfg.SecretKey, ""),
		HTTPClient:   &http.Client{},
	})
	b, err := s3blob.OpenBucket(context.Background(), client, cfg.Bucket,
		&s3blob.Options{RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired})
	if err != nil {
		return nil, errors.New("registry bucket: open failed")
	}
	return b, nil
}
