// Package catalog is what follows a change of the catalogue: an import is merged, and a
// merge or a replacement that changed something is published to the bucket.
package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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

// beforeRelease is a test seam: called with the lock held, after the last check of pending and
// before the unlock. Nil in production.
var beforeRelease func()

// ErrPublishBusy is returned by PublishNow and Accept when another publish holds the publish
// lock: the change is committed and pending, and that publish includes it.
var ErrPublishBusy = errors.New("another publish is running")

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

// Merge merges the stored import id again (one whose merge failed, or did not run) and then
// publishes, as Import does after its store: a failed publish wraps ErrNotPublished.
func (s *Service) Merge(ctx context.Context, id int64) (merge.Report, int64, error) {
	rep, err := s.st.Merge(ctx, id, s.clock())
	if err != nil {
		return merge.Report{}, 0, err
	}
	v, err := s.Publish(ctx)
	if err != nil {
		return rep, 0, fmt.Errorf("%w: %w", ErrNotPublished, err)
	}
	return rep, v, nil
}

// MergeUnmerged merges the newest import of every source that is not merged (its merge
// failed, or a stop came between the store and the merge; Store.UnmergedImports), each in a
// merge of its own, and returns how many were merged. A failed merge is recorded on its row
// (Store.Merge) and the others still run; the errors are returned joined. It does not
// publish: a merge sets pending, and serve's start and tick publish after it.
func (s *Service) MergeUnmerged(ctx context.Context) (int, error) {
	ids, err := s.st.UnmergedImports(ctx)
	if err != nil {
		return 0, fmt.Errorf("reading the imports not merged: %w", err)
	}
	merged := 0
	var errs []error
	for _, id := range ids {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		if _, err := s.st.Merge(ctx, id, s.clock()); err != nil {
			errs = append(errs, fmt.Errorf("import %d: %w", id, err))
			continue
		}
		merged++
	}
	return merged, errors.Join(errs...)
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
// version, and returns the newest version it published (0: nothing changed, or publishing is
// off). It waits for the publish lock: it is for serve's ticker and the CLI, never for a
// request (PublishNow). The whole cycle holds the lock, so two publishes never interleave and
// latest.json never moves back: take pending, build the snapshot, read latest.json, compare
// the content hash with the newest published version's (the same only when latest.json names
// that version), and when it differs take a new number above both latest.json's and the
// newest row's (a restored database's sequence is moved past them), write the snapshot (never
// over an existing file), then latest.json, then the published_versions row. pending is taken
// before the build, so a change committed while the build runs leaves it set; the holder of
// the lock then runs another cycle (a cycle with nothing new publishes nothing), so a change
// made by a request that found the lock held is published before the lock is released. A
// failure sets pending again and keeps the error (without bucket or endpoint) in last_error;
// a failed cycle is not repeated here, the ticker retries.
func (s *Service) Publish(ctx context.Context) (int64, error) {
	if s.bucket == nil {
		return 0, nil
	}
	lock, err := s.st.LockPublish(ctx)
	if err != nil {
		return 0, fmt.Errorf("publish: taking the publish lock: %w", err)
	}
	return s.hold(ctx, lock)
}

// PublishNow is Publish for a request: it takes the publish lock without waiting. When
// another publish holds it, nothing is published, the change's pending flag stays set, and
// the error is ErrPublishBusy: the holder publishes what is pending before it lets go. A
// request that wins the lock may run more than one cycle when a merge commits during its own
// cycle; that is accepted (changes come at a person's pace).
func (s *Service) PublishNow(ctx context.Context) (int64, error) {
	if s.bucket == nil {
		return 0, nil
	}
	lock, taken, err := s.st.TryLockPublish(ctx)
	if err != nil {
		return 0, fmt.Errorf("publish: taking the publish lock: %w", err)
	}
	if !taken {
		return 0, ErrPublishBusy
	}
	return s.hold(ctx, lock)
}

// hold runs the cycles under the lock it is given and releases it. A change commits its
// pending flag before the request that made it tries the lock, so after the unlock a read of
// pending sees every change whose request found this lock held: when it is set, the lock is
// taken again without waiting and drained (when another publish took it first, that one
// drains). It returns the newest version published; a cycle that fails after one published
// is logged, not returned: the callers' "will be retried" would be wrong for what is out.
func (s *Service) hold(ctx context.Context, lock *store.PublishLock) (int64, error) {
	var newest int64
	for {
		v, err := func() (int64, error) { // a round: the lock is released even when it panics
			defer lock.Release()
			v, err := s.drain(ctx, lock)
			if err == nil && beforeRelease != nil {
				beforeRelease()
			}
			return v, err
		}()
		if v != 0 {
			newest = v
		}
		if err != nil {
			if newest != 0 {
				slog.Error("a publish cycle failed after a version was published; retried while pending", "version", newest, "err", err)
				return newest, nil
			}
			return 0, err
		}
		pending, _, err := s.st.PublishState(ctx)
		if err != nil {
			return newest, fmt.Errorf("publish: %w", err)
		}
		if !pending {
			return newest, nil
		}
		var taken bool
		if lock, taken, err = s.st.TryLockPublish(ctx); err != nil {
			return newest, fmt.Errorf("publish: taking the publish lock: %w", err)
		}
		if !taken {
			return newest, nil // the holder drains it
		}
	}
}

// drain runs cycles under the held lock while pending is set after a successful one, and
// returns the newest version published.
func (s *Service) drain(ctx context.Context, lock *store.PublishLock) (int64, error) {
	var newest int64
	for {
		v, err := s.cycle(ctx, lock)
		if v != 0 {
			newest = v
		}
		if err != nil {
			return newest, err
		}
		pending, _, err := s.st.PublishState(ctx)
		if err != nil {
			return newest, fmt.Errorf("publish: %w", err)
		}
		if !pending {
			return newest, nil
		}
	}
}

// cycle is one publish under the held lock.
func (s *Service) cycle(ctx context.Context, lock *store.PublishLock) (int64, error) {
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
	// What the bucket names now, read under the lock: after a restore of an older backup (or a
	// published_versions row whose insert failed) latest.json is ahead of the newest row.
	ptr, havePtr, err := publish.ReadPointer(ctx, s.bucket)
	if err != nil {
		return 0, err
	}
	newestVersion, newest, err := s.st.NewestPublished(ctx)
	if err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	// Unchanged only when latest.json names the newest recorded version and the content is
	// that version's; otherwise what latest.json names is not known to be this content.
	if havePtr && ptr.Version == newestVersion && hash == newest {
		return 0, nil
	}
	if rep.LeftOut == nil {
		rep.LeftOut = []publish.LeftOutRule{}
	}
	report, err := json.Marshal(rep)
	if err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	v, err := s.st.NextPublishedVersion(ctx, max(ptr.Version, newestVersion))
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
// pending set for serve's ticker, and the error wraps ErrAcceptedNotPublished. It never waits
// for the publish lock: when another publish holds it the accept is committed, pending stays
// set, the error is ErrPublishBusy (the accept is not lost: the holder publishes it before it
// lets go), and the version is 0. It returns the new published version (0: nothing new, or
// publishing is off).
func (s *Service) Accept(ctx context.Context, id int64, by string) (int64, error) {
	if err := s.st.AcceptProposal(ctx, id, by, s.clock()); err != nil {
		return 0, err
	}
	v, err := s.PublishNow(ctx)
	if errors.Is(err, ErrPublishBusy) {
		return 0, err
	}
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrAcceptedNotPublished, err)
	}
	return v, nil
}
