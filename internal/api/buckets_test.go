package api_test

import (
	"bytes"
	"context"
	"errors"
	"strings"

	"gocloud.dev/blob"
	"gocloud.dev/blob/driver"
	"gocloud.dev/gcerrors"
)

// viewOf is a view of a bucket that a push may close: closing it leaves the bucket open, so
// the test reads what every push wrote. It lists and deletes there too; refuse makes every
// write under v1/nuclei/ fail.
type viewOf struct {
	inner  *blob.Bucket
	refuse bool
}

func (v viewOf) ErrorCode(err error) gcerrors.ErrorCode { return gcerrors.Code(err) }
func (v viewOf) As(any) bool                            { return false }
func (v viewOf) ErrorAs(error, any) bool                { return false }
func (v viewOf) Attributes(ctx context.Context, key string) (*driver.Attributes, error) {
	a, err := v.inner.Attributes(ctx, key)
	if err != nil {
		return nil, err
	}
	return &driver.Attributes{ContentType: a.ContentType, Size: a.Size, ModTime: a.ModTime, ETag: a.ETag, MD5: a.MD5}, nil
}
func (v viewOf) ListPaged(ctx context.Context, opts *driver.ListOptions) (*driver.ListPage, error) {
	token := opts.PageToken
	if len(token) == 0 {
		token = blob.FirstPageToken
	}
	objs, next, err := v.inner.ListPage(ctx, token, max(opts.PageSize, 1000), &blob.ListOptions{Prefix: opts.Prefix, Delimiter: opts.Delimiter})
	if err != nil {
		return nil, err
	}
	page := &driver.ListPage{NextPageToken: next}
	for _, o := range objs {
		page.Objects = append(page.Objects, &driver.ListObject{Key: o.Key, ModTime: o.ModTime, Size: o.Size, MD5: o.MD5, IsDir: o.IsDir})
	}
	return page, nil
}
func (v viewOf) NewRangeReader(ctx context.Context, key string, off, n int64, _ *driver.ReaderOptions) (driver.Reader, error) {
	r, err := v.inner.NewRangeReader(ctx, key, off, n, nil)
	if err != nil {
		return nil, err
	}
	return viewReader{r}, nil
}
func (v viewOf) NewTypedWriter(ctx context.Context, key, contentType string, opts *driver.WriterOptions) (driver.Writer, error) {
	return &viewWriter{v: v, ctx: ctx, key: key, ct: contentType, ifNotExist: opts != nil && opts.IfNotExist}, nil
}
func (v viewOf) Copy(context.Context, string, string, *driver.CopyOptions) error {
	return errors.New("viewOf: no copy")
}
func (v viewOf) Delete(ctx context.Context, key string, _ *driver.DeleteOptions) error {
	return v.inner.Delete(ctx, key)
}
func (v viewOf) SignedURL(context.Context, string, *driver.SignedURLOptions) (string, error) {
	return "", errors.New("viewOf: no signed URL")
}
func (v viewOf) Close() error { return nil }

type viewReader struct{ r *blob.Reader }

func (r viewReader) Read(p []byte) (int, error) { return r.r.Read(p) }
func (r viewReader) Close() error               { return r.r.Close() }
func (r viewReader) As(any) bool                { return false }
func (r viewReader) Attributes() *driver.ReaderAttributes {
	return &driver.ReaderAttributes{ContentType: r.r.ContentType(), ModTime: r.r.ModTime(), Size: r.r.Size()}
}

type viewWriter struct {
	v          viewOf
	ctx        context.Context
	key, ct    string
	ifNotExist bool
	buf        bytes.Buffer
}

func (w *viewWriter) Write(p []byte) (int, error) { return w.buf.Write(p) }
func (w *viewWriter) Close() error {
	if w.v.refuse && strings.HasPrefix(w.key, "v1/nuclei/") {
		return errors.New("the bucket refused")
	}
	return w.v.inner.WriteAll(w.ctx, w.key, w.buf.Bytes(), &blob.WriterOptions{ContentType: w.ct, IfNotExist: w.ifNotExist})
}

// hangingBucket never answers: every call waits until its context ends.
type hangingBucket struct{}

func (hangingBucket) ErrorCode(err error) gcerrors.ErrorCode { return gcerrors.Code(err) }
func (hangingBucket) As(any) bool                            { return false }
func (hangingBucket) ErrorAs(error, any) bool                { return false }
func (hangingBucket) Attributes(ctx context.Context, _ string) (*driver.Attributes, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (hangingBucket) ListPaged(ctx context.Context, _ *driver.ListOptions) (*driver.ListPage, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (hangingBucket) NewRangeReader(ctx context.Context, _ string, _, _ int64, _ *driver.ReaderOptions) (driver.Reader, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (hangingBucket) NewTypedWriter(ctx context.Context, _, _ string, _ *driver.WriterOptions) (driver.Writer, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}
func (hangingBucket) Copy(ctx context.Context, _, _ string, _ *driver.CopyOptions) error {
	<-ctx.Done()
	return ctx.Err()
}
func (hangingBucket) Delete(ctx context.Context, _ string, _ *driver.DeleteOptions) error {
	<-ctx.Done()
	return ctx.Err()
}
func (hangingBucket) SignedURL(ctx context.Context, _ string, _ *driver.SignedURLOptions) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}
func (hangingBucket) Close() error { return nil }
