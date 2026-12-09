// Package catalog is what follows a change of the catalogue: an import is merged, a merge or
// a replacement that changed something makes a new published version (database only, under
// the publish lock), and each version is pushed to every publish target (a bucket set up in
// the admin), one target at a time under a lock of its own and never under the publish lock.
package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"gocloud.dev/blob"

	"github.com/pulsarpoint/pulsarcatalog/internal/merge"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// ErrNotPublished is wrapped by Import's and Merge's error when the import and the merge are
// committed and only the make of the version failed; it is retried while pending.
var ErrNotPublished = errors.New("imported and merged, no version made (retried while pending)")

// Test seams, nil in production: beforeRelease is called with the publish lock held, after
// the last check of pending and before the unlock; afterBuild after a make has built the
// snapshot and before it takes a number; beforeTargetsRead when CheckFirst is about to read
// the targets.
var (
	beforeRelease     func()
	afterBuild        func()
	beforeTargetsRead func()
)

// ErrPublishBusy is returned by MakeNow and Accept when another make holds the publish lock:
// the change is committed and pending, and that make includes it.
var ErrPublishBusy = errors.New("another publish is running")

// Service makes the published versions and pushes them to the publish targets.
type Service struct {
	st    *store.Store
	clock func() time.Time
	key   *secret.Key
	open  func(publish.S3) (*blob.Bucket, error)
	logf  func(format string, args ...any)

	// the backup bucket, which is never a target
	backupEndpoint, backupBucket string

	// publishNetworkServices and publishProductCPEs gate optional snapshot fields (off by default).
	publishNetworkServices bool
	publishProductCPEs     bool

	// bg is the context the background pushes run with (serve's, so a stop ends them); nil:
	// no background push, the caller pushes (the commands). wg waits for them.
	bgMu sync.Mutex
	bg   context.Context
	wg   sync.WaitGroup

	// waiting is the targets (id → name) whose first check after the start has not returned;
	// nil: no make waits (CheckFirst).
	gateMu  sync.Mutex
	waiting map[int32]string
}

// Option changes a Service.
type Option func(*Service)

// WithKey gives the machine's key (PC_SECRET_KEY): without it no target can be saved and
// none is pushed.
func WithKey(k *secret.Key) Option { return func(s *Service) { s.key = k } }

// WithOpener replaces how a target's bucket is opened (publish.OpenBucket; tests open
// memblob or fileblob buckets). The service puts the target's prefix on top of it.
func WithOpener(open func(publish.S3) (*blob.Bucket, error)) Option {
	return func(s *Service) { s.open = open }
}

// WithBackupBucket names the backup bucket (PC_BACKUP_S3_ENDPOINT and _BUCKET), which is
// refused as a target: readers read the targets, and the dumps hold password and key hashes.
func WithBackupBucket(endpoint, bucket string) Option {
	return func(s *Service) { s.backupEndpoint, s.backupBucket = endpoint, bucket }
}

// WithLog sets where the background pushes log (serve's log); slog by default.
func WithLog(logf func(format string, args ...any)) Option { return func(s *Service) { s.logf = logf } }

// WithPublishNetworkServices enables or disables including network_services in snapshots.
func WithPublishNetworkServices(include bool) Option {
	return func(s *Service) { s.publishNetworkServices = include }
}

// WithPublishProductCPEs enables or disables including cpes and nmap_aliases on products in snapshots.
func WithPublishProductCPEs(include bool) Option {
	return func(s *Service) { s.publishProductCPEs = include }
}

// New returns the service on st.
func New(st *store.Store, clock func() time.Time, opts ...Option) *Service {
	s := &Service{st: st, clock: clock, open: publish.OpenBucket,
		logf: func(format string, args ...any) { slog.Error(fmt.Sprintf(format, args...)) }}
	for _, o := range opts {
		o(s)
	}
	return s
}

// HasKey says whether the machine has its secret key.
func (s *Service) HasKey() bool { return s.key != nil }

// Background makes every version made from now on be pushed at once, in the background, with
// ctx (serve's: a stop ends the pushes); Wait waits for them. Without it the caller pushes
// (PushAll; the commands).
func (s *Service) Background(ctx context.Context) {
	s.bgMu.Lock()
	s.bg = ctx
	s.bgMu.Unlock()
}

// Wait waits for the background pushes to end.
func (s *Service) Wait() { s.wg.Wait() }

func (s *Service) background() context.Context {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	return s.bg
}

// ImportOption changes how Import stores the batch.
type ImportOption func(*importOptions)

type importOptions struct{ into int64 }

// Into makes Import use the running row id (Store.StartImport made it) instead of inserting
// a new one.
func Into(id int64) ImportOption { return func(o *importOptions) { o.into = id } }

// Import stores b (Store.Import), merges it (Store.Merge, which sets pending in its
// transaction), and then makes a version (Make), whose pushes run in the background when
// Background is set. A failed make does not undo the import or the merge: the error wraps
// ErrNotPublished and the results are returned with it. It returns the version made (0:
// nothing changed).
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
	v, err := s.Make(ctx)
	if errors.Is(err, ErrChecksPending) {
		return res, rep, 0, nil // pending stays set; the end of the first checks makes it
	}
	if err != nil {
		return res, rep, 0, fmt.Errorf("%w: %w", ErrNotPublished, err)
	}
	return res, rep, v, nil
}

// Merge merges the stored import id again (one whose merge failed, or did not run) and then
// makes a version, as Import does after its store: a failed make wraps ErrNotPublished.
func (s *Service) Merge(ctx context.Context, id int64) (merge.Report, int64, error) {
	rep, err := s.st.Merge(ctx, id, s.clock())
	if err != nil {
		return merge.Report{}, 0, err
	}
	v, err := s.Make(ctx)
	if errors.Is(err, ErrChecksPending) {
		return rep, 0, nil
	}
	if err != nil {
		return rep, 0, fmt.Errorf("%w: %w", ErrNotPublished, err)
	}
	return rep, v, nil
}

// MergeUnmerged merges the newest import of every source that is not merged (its merge
// failed, or a stop came between the store and the merge; Store.UnmergedImports), each in a
// merge of its own, and returns how many were merged. A failed merge is recorded on its row
// (Store.Merge) and the others still run; the errors are returned joined. It makes no
// version: a merge sets pending, and serve's start and tick make one after it.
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

// MakeIfPending makes a version when a merge or a change set pending since the last make
// (serve's ticker); otherwise it does nothing and returns 0.
func (s *Service) MakeIfPending(ctx context.Context) (int64, error) {
	if s.checking() {
		return 0, nil // the end of the first checks makes it
	}
	pending, _, err := s.st.PublishState(ctx)
	if err != nil || !pending {
		return 0, err
	}
	return s.Make(ctx)
}

// Make makes a new published version when the catalogue's content differs from the newest
// version's, or the floor is not below the newest version (a target was found ahead of the
// database), and returns it (0: nothing to make). It touches no bucket: the snapshot is
// built, numbered above the newest version and the floor, and its file is stored with the
// published_versions row in one transaction; the pushes follow (in the background when
// Background is set). It waits for the publish lock: it is for serve's ticker and the
// commands, never for a request (MakeNow). The whole cycle holds the lock, so two makes never
// interleave: take pending, build, compare, number, record. pending is taken before the
// build, so a change committed while the build runs leaves it set; the holder of the lock
// then runs another cycle, so a change made by a request that found the lock held is made
// before the lock is released. A failure sets pending again and keeps the error in
// last_error; a failed cycle is not repeated here, the ticker retries.
func (s *Service) Make(ctx context.Context) (int64, error) {
	if s.checking() {
		return 0, ErrChecksPending
	}
	lock, err := s.st.LockPublish(ctx)
	if err != nil {
		return 0, fmt.Errorf("publish: taking the publish lock: %w", err)
	}
	return s.hold(ctx, lock)
}

// MakeNow is Make for a request: it takes the publish lock without waiting. When another
// make holds it, nothing is made, the change's pending flag stays set, and the error is
// ErrPublishBusy: the holder makes what is pending before it lets go.
func (s *Service) MakeNow(ctx context.Context) (int64, error) {
	if s.checking() {
		return 0, ErrPublishBusy // pending stays set; the end of the first checks makes it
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
// taken again without waiting and drained (when another make took it first, that one
// drains). It returns the newest version made; a cycle that fails after one made a version is
// logged, not returned: the callers' "will be retried" would be wrong for what is made. A
// version made is pushed in the background when Background is set.
func (s *Service) hold(ctx context.Context, lock *store.PublishLock) (int64, error) {
	newest, err := s.rounds(ctx, lock)
	if newest != 0 {
		s.pushInBackground(true)
	}
	return newest, err
}

func (s *Service) rounds(ctx context.Context, lock *store.PublishLock) (int64, error) {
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
				s.logf("a publish cycle failed after version %d was made; retried while pending: %v", newest, err)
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
// returns the newest version made.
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

// cycle is one make under the held lock.
func (s *Service) cycle(ctx context.Context, lock *store.PublishLock) (int64, error) {
	if err := s.st.TakePublishPending(ctx); err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	v, err := s.make(ctx, lock)
	if err != nil {
		// recorded even when ctx has ended: the next tick must try again
		if ferr := s.st.PublishFailed(context.WithoutCancel(ctx), err.Error()); ferr != nil {
			return 0, fmt.Errorf("%w (recording the failure: %v)", err, ferr)
		}
		return 0, err
	}
	if err := s.st.PublishSucceeded(ctx); err != nil {
		return v, fmt.Errorf("publish: version %d made, clearing the last error failed: %w", v, err)
	}
	return v, nil
}

func (s *Service) make(ctx context.Context, lock *store.PublishLock) (int64, error) {
	snap, rep, err := s.st.PublishSnapshot(ctx,
		publish.WithNetworkServices(s.publishNetworkServices),
		publish.WithProductCPEs(s.publishProductCPEs),
	)
	if err != nil {
		return 0, err
	}
	if afterBuild != nil {
		afterBuild()
	}
	hash := snap.ContentHash()
	newestVersion, newest, err := s.st.NewestPublished(ctx)
	if err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	floor, err := s.st.VersionFloor(ctx)
	if err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	file, haveFile, err := s.st.PublishedFileInfo(ctx)
	if err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	// Unchanged only when the content is the newest version's, no target was found ahead of
	// it, and the file kept is that version's (a database whose newest version has no file,
	// made before the files were kept, makes a new version, so every target gets one).
	if hash == newest && floor < newestVersion && haveFile && file.Version == newestVersion {
		return 0, nil
	}
	if rep.LeftOut == nil {
		rep.LeftOut = []publish.LeftOutRule{}
	}
	report, err := json.Marshal(rep)
	if err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	v, err := s.st.NextPublishedVersion(ctx, max(floor, newestVersion))
	if err != nil {
		return 0, fmt.Errorf("publish: %w", err)
	}
	at := s.clock().UTC().Truncate(time.Millisecond)
	snap.Version, snap.CreatedAt, snap.ContentSHA256 = v, at.Format(publish.TimeFormat), hash
	gz, p, err := publish.File(snap)
	if err != nil {
		return 0, err
	}
	// on the lock's own session: committed only while the lock is held
	if err := s.st.RecordVersion(ctx, lock, store.PublishedVersion{Version: v, ContentSHA256: hash, FileSHA256: p.SHA256, Bytes: p.Bytes,
		CreatedAt: at, Report: report}, gz); err != nil {
		return 0, fmt.Errorf("publish: recording version %d failed: %w", v, err)
	}
	return v, nil
}

// ErrAcceptedNotPublished is wrapped by Accept's error when the accept is committed and only
// the make of the version failed.
var ErrAcceptedNotPublished = errors.New("accepted; publishing will be retried")

// Accept accepts the open proposal id for the person by (Store.AcceptProposal: the write,
// the decision and the merge in one transaction) and then makes the version, outside that
// transaction; its pushes run in the background, so the request never waits for a bucket. A
// failed make never rolls back a person's accept: pending stays set for serve's ticker, and
// the error wraps ErrAcceptedNotPublished. It never waits for the publish lock: when another
// make holds it the accept is committed, pending stays set, the error is ErrPublishBusy (the
// holder makes it before it lets go), and the version is 0. It returns the new version (0:
// nothing new).
func (s *Service) Accept(ctx context.Context, id int64, by string) (int64, error) {
	if err := s.st.AcceptProposal(ctx, id, by, s.clock()); err != nil {
		return 0, err
	}
	v, err := s.MakeNow(ctx)
	if errors.Is(err, ErrPublishBusy) {
		return 0, err
	}
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrAcceptedNotPublished, err)
	}
	return v, nil
}
