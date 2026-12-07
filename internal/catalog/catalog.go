// Package catalog is what follows a change of the catalogue: an import is merged, and a
// merge or a replacement that changed something is published to the bucket.
package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"gocloud.dev/blob"

	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// ErrNotPublished is wrapped by Import's error when the import and the merge are committed
// and only the publish failed; the publish is retried while pending.
var ErrNotPublished = errors.New("imported and merged, not published (retried while pending)")

// Service publishes the catalogue to bucket; a nil bucket is publishing off.
type Service struct {
	st     *store.Store
	bucket *blob.Bucket
	clock  func() time.Time
}

// New returns the service. bucket nil turns publishing off.
func New(st *store.Store, bucket *blob.Bucket, clock func() time.Time) *Service {
	return &Service{st: st, bucket: bucket, clock: clock}
}

// Publishing says whether a bucket is configured.
func (s *Service) Publishing() bool { return s.bucket != nil }

// ImportOption changes how Import stores the batch.
type ImportOption func(*importOptions)

type importOptions struct{ into int64 }

// Into makes Import use the running row id (Store.StartImport made it) instead of inserting
// a new one.
func Into(id int64) ImportOption { return func(o *importOptions) { o.into = id } }

// Import stores b (Store.Import), merges it (Store.Merge, which sets pending in its
// transaction), and then publishes. A failed publish does not undo the import or the merge:
// the error wraps ErrNotPublished and the results are returned with it. With publishing off
// it publishes nothing and returns 0.
func (s *Service) Import(ctx context.Context, b source.Batch, warnings []string, by string, opts ...ImportOption) (store.ImportResult, merge.Report, int64, error) {
	var o importOptions
	for _, f := range opts {
		f(&o)
	}
	var res store.ImportResult
	var err error
	if o.into != 0 {
		res, err = s.st.ImportInto(ctx, o.into, b, warnings, by, s.clock())
	} else {
		res, err = s.st.Import(ctx, b, warnings, by, s.clock())
	}
	if err != nil {
		return store.ImportResult{}, merge.Report{}, 0, err
	}
	rep, err := s.st.Merge(ctx, res.ID, s.clock())
	if err != nil {
		return res, merge.Report{}, 0, err
	}
	v, err := s.Publish(ctx)
	if err != nil {
		return res, rep, 0, fmt.Errorf("%w: %w", ErrNotPublished, err)
	}
	return res, rep, v, nil
}

// PublishIfPending publishes when a merge or a change set pending since the last publish
// (serve's ticker); otherwise it does nothing and returns 0.
func (s *Service) PublishIfPending(ctx context.Context) (int64, error) {
	if s.bucket == nil {
		return 0, nil
	}
	pending, _, err := s.st.PublishState(ctx)
	if err != nil || !pending {
		return 0, err
	}
	return s.Publish(ctx)
}

// Publish publishes the catalogue when its content differs from the newest published
// version, and returns the new version (0: nothing changed, or publishing is off). The whole
// cycle holds the publish lock, so two publishes never interleave and latest.json never
// moves back: take pending, build the snapshot, compare its content hash with the newest
// published version's, and when it differs take a new number, write the snapshot, then
// latest.json, then the published_versions row. pending is taken before the build, so a
// change committed while the build runs leaves it set for the next publish. A failure sets
// pending again and keeps the error (without bucket or endpoint) in last_error.
func (s *Service) Publish(ctx context.Context) (int64, error) {
	if s.bucket == nil {
		return 0, nil
	}
	lock, err := s.st.LockPublish(ctx)
	if err != nil {
		return 0, fmt.Errorf("publish: taking the publish lock: %w", err)
	}
	defer lock.Release()
	if err := s.st.TakePublishPending(ctx); err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	v, err := s.publish(ctx, lock)
	if err != nil {
		// recorded even when ctx has ended: the next tick must try again
		if ferr := s.st.PublishFailed(context.WithoutCancel(ctx), err.Error()); ferr != nil {
			return 0, fmt.Errorf("%w (recording the failure: %v)", err, ferr)
		}
		return 0, err
	}
	if err := s.st.PublishSucceeded(ctx); err != nil {
		return v, fmt.Errorf("publish: version %d published, clearing the last error failed: %w", v, err)
	}
	return v, nil
}

func (s *Service) publish(ctx context.Context, lock *store.PublishLock) (int64, error) {
	snap, rep, err := s.st.PublishSnapshot(ctx)
	if err != nil {
		return 0, err
	}
	hash := snap.ContentHash()
	_, newest, err := s.st.NewestPublished(ctx)
	if err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	if hash == newest {
		return 0, nil
	}
	if rep.LeftOut == nil {
		rep.LeftOut = []publish.LeftOutRule{}
	}
	report, err := json.Marshal(rep)
	if err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	v, err := s.st.NextPublishedVersion(ctx)
	if err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	at := s.clock().UTC().Truncate(time.Millisecond)
	snap.Version, snap.CreatedAt, snap.ContentSHA256 = v, at.Format(publish.TimeFormat), hash
	p, err := publish.WriteSnapshot(ctx, s.bucket, snap)
	if err != nil {
		return 0, err
	}
	// The lock may have been lost while the build and the upload ran (its session ended):
	// another publisher could then hold a higher number, and this pointer would move
	// latest.json back. The snapshot file stays (a number is never reused).
	if err := lock.Held(ctx); err != nil {
		return 0, fmt.Errorf("publish: version %d written, latest.json not: %w", v, err)
	}
	if err := publish.WritePointer(ctx, s.bucket, p); err != nil {
		return 0, err
	}
	if err := s.st.InsertPublished(ctx, store.PublishedVersion{Version: v, ContentSHA256: hash, FileSHA256: p.SHA256, Bytes: p.Bytes,
		CreatedAt: at, Report: report}); err != nil {
		return 0, fmt.Errorf("publish: version %d written, recording it failed: %w", v, err)
	}
	return v, nil
}

// ErrAcceptedNotPublished is wrapped by Accept's error when the accept is committed and only
// the publish failed.
var ErrAcceptedNotPublished = errors.New("accepted; publishing will be retried")

// Accept accepts the open proposal id for the person by (Store.AcceptProposal: the write,
// the decision and the merge in one transaction) and then publishes, outside that
// transaction. A bucket outage never rolls back a person's accept: a failed publish leaves
// pending set for serve's ticker, and the error wraps ErrAcceptedNotPublished. It returns the
// new published version (0: nothing new, or publishing is off).
func (s *Service) Accept(ctx context.Context, id int64, by string) (int64, error) {
	if err := s.st.AcceptProposal(ctx, id, by, s.clock()); err != nil {
		return 0, err
	}
	v, err := s.Publish(ctx)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrAcceptedNotPublished, err)
	}
	return v, nil
}
