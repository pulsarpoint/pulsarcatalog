package publish

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"gocloud.dev/blob"
	"gocloud.dev/blob/s3blob"
	"gocloud.dev/gcerrors"

	"github.com/pulsarpoint/pulsarcatalog/internal/config"
)

// LatestKey is the pointer to the newest snapshot.
const LatestKey = "v1/latest.json"

// VersionKey is where the snapshot of version v is written. It is never written twice:
// version numbers are never reused, and WriteSnapshot writes only a key that does not exist.
func VersionKey(v int64) string { return fmt.Sprintf("v1/versions/%d.json.gz", v) }

// TimeFormat is how CreatedAt is written: RFC 3339 in UTC with milliseconds.
const TimeFormat = "2006-01-02T15:04:05.000Z07:00"

// Pointer is latest.json: the newest snapshot's version, the SHA-256 (lowercase hex) and
// size of its file, and its CreatedAt.
type Pointer struct {
	Version   int64  `json:"version"`
	SHA256    string `json:"sha256"`
	Bytes     int64  `json:"bytes"`
	CreatedAt string `json:"created_at"`
}

// Write writes the numbered snapshot s (WriteSnapshot) and then latest.json naming it
// (WritePointer), so a reader never sees a pointer to a missing file. It returns the file's
// SHA-256 and size. When the snapshot's write fails, latest.json is not touched. A publisher
// that must check something between the two writes calls them itself.
func Write(ctx context.Context, b *blob.Bucket, s Snapshot) (fileSHA256 string, size int64, err error) {
	p, err := WriteSnapshot(ctx, b, s)
	if err != nil {
		return "", 0, err
	}
	if err := WritePointer(ctx, b, p); err != nil {
		return "", 0, err
	}
	return p.SHA256, p.Bytes, nil
}

// WriteSnapshot writes the numbered snapshot s to VersionKey(s.Version), gzipped at
// GzipLevel, and returns the pointer that names it. The write is conditional (the store's
// if-none-match; memblob, fileblob and s3blob support it): a file that exists is never written
// over, and the error then wraps ErrVersionExists. An error never carries the bucket's name,
// its endpoint or a key: only the object written and the failure's kind.
func WriteSnapshot(ctx context.Context, b *blob.Bucket, s Snapshot) (Pointer, error) {
	if s.Version < 1 || s.CreatedAt == "" || s.ContentSHA256 != s.ContentHash() {
		return Pointer{}, errors.New("publish: the snapshot has no version, no time or not its content hash")
	}
	file, err := compress(s)
	if err != nil {
		return Pointer{}, err
	}
	if err := put(ctx, b, VersionKey(s.Version), "application/gzip", file, true); err != nil {
		return Pointer{}, err
	}
	sum := sha256.Sum256(file)
	return Pointer{Version: s.Version, SHA256: hex.EncodeToString(sum[:]), Bytes: int64(len(file)), CreatedAt: s.CreatedAt}, nil
}

// WritePointer writes latest.json = p. Call it only after the snapshot p names is written.
func WritePointer(ctx context.Context, b *blob.Bucket, p Pointer) error {
	ptr, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("publish: %w", err)
	}
	return put(ctx, b, LatestKey, "application/json", ptr, false)
}

// ErrVersionExists is wrapped by WriteSnapshot's error when the version's file is in the
// bucket already: it was written by an earlier publish, and it is not written over.
var ErrVersionExists = errors.New("the version's file exists already; it is not written over")

// ReadPointer reads latest.json; ok is false when the bucket has none. A latest.json that is
// not a pointer to a version is an error. An error never carries the bucket's name or its
// endpoint.
func ReadPointer(ctx context.Context, b *blob.Bucket) (p Pointer, ok bool, err error) {
	raw, err := b.ReadAll(ctx, LatestKey)
	switch {
	case gcerrors.Code(err) == gcerrors.NotFound:
		return Pointer{}, false, nil
	case err != nil && ctx.Err() != nil:
		return Pointer{}, false, fmt.Errorf("publish: reading %s: %w", LatestKey, ctx.Err())
	case err != nil:
		return Pointer{}, false, fmt.Errorf("publish: reading %s failed (%s)", LatestKey, gcerrors.Code(err))
	}
	if err := json.Unmarshal(raw, &p); err != nil || p.Version < 1 {
		return Pointer{}, false, fmt.Errorf("publish: %s names no version", LatestKey)
	}
	return p, true, nil
}

func compress(s Snapshot) ([]byte, error) {
	js, err := s.Encode()
	if err != nil {
		return nil, fmt.Errorf("publish: %w", err)
	}
	var buf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&buf, GzipLevel)
	if err != nil {
		return nil, fmt.Errorf("publish: %w", err)
	}
	if _, err := zw.Write(js); err != nil {
		return nil, fmt.Errorf("publish: %w", err)
	}
	if err := zw.Close(); err != nil {
		return nil, fmt.Errorf("publish: %w", err)
	}
	return buf.Bytes(), nil
}

// put writes one object; ifNotExist writes it only when the key does not exist (an existing
// one is ErrVersionExists). The store's error text is dropped: an S3 client's quotes the
// request's address (endpoint and bucket).
func put(ctx context.Context, b *blob.Bucket, key, contentType string, data []byte, ifNotExist bool) error {
	err := b.WriteAll(ctx, key, data, &blob.WriterOptions{ContentType: contentType, IfNotExist: ifNotExist})
	switch {
	case err == nil:
		return nil
	case ctx.Err() != nil:
		return fmt.Errorf("publish: writing %s: %w", key, ctx.Err())
	case ifNotExist && gcerrors.Code(err) == gcerrors.FailedPrecondition:
		return fmt.Errorf("publish: writing %s: %w", key, ErrVersionExists)
	}
	return fmt.Errorf("publish: writing %s failed (%s)", key, gcerrors.Code(err))
}

// OpenBucket opens the publish bucket at path-style addresses (<endpoint>/<bucket>/<key>,
// which S3-compatible stores want), as registry.OpenBucket opens the registry's, with the
// checksum setting pulsarprotectmail's blobstore.OpenS3 uses for uploads to the same kind of
// store. The HTTP client has no timeout of its own: no largest upload is measured, so a
// write ends with its context.
func OpenBucket(cfg config.PublishS3) (*blob.Bucket, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("publish bucket: not configured (PC_PUBLISH_S3_ENDPOINT, _BUCKET, _ACCESS_KEY and _SECRET_KEY are needed)")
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
		return nil, errors.New("publish bucket: open failed")
	}
	return b, nil
}
