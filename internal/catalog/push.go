package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// Outcome is how a push of one target ended.
type Outcome string

const (
	Pushed     Outcome = "pushed"     // the version's file (when missing) and latest.json were written
	UpToDate   Outcome = "up_to_date" // the target holds the newest version already; nothing written
	Ahead      Outcome = "ahead"      // the target names a version the database does not have; nothing written
	Failed     Outcome = "failed"     // a read or a write failed; Err says which (no endpoint, bucket or key)
	Busy       Outcome = "busy"       // a push of the target runs already
	Unreadable Outcome = "unreadable" // its keys do not decrypt with this machine's key (or it has none)
	Off        Outcome = "off"        // the target is switched off
	NoVersion  Outcome = "no_version" // no version is made yet
	Gone       Outcome = "gone"       // the target was removed
)

// PushResult is one target's push.
type PushResult struct {
	ID      int32
	Name    string
	Outcome Outcome
	Version int64 // the version pushed, or found (Ahead: the version the target names)
	Err     error // Failed only
}

// Line says the result in one line, naming the target by its name only.
func (r PushResult) Line() string {
	switch r.Outcome {
	case Pushed:
		return fmt.Sprintf("%s: pushed version %d", r.Name, r.Version)
	case UpToDate:
		return fmt.Sprintf("%s: holds version %d already", r.Name, r.Version)
	case Ahead:
		return fmt.Sprintf("%s: names version %d, ahead of this database; nothing written there, the next version is made above it", r.Name, r.Version)
	case Failed:
		return fmt.Sprintf("%s: not pushed: %v", r.Name, r.Err)
	case Busy:
		return fmt.Sprintf("%s: a push of it runs already", r.Name)
	case Unreadable:
		return fmt.Sprintf("%s: not pushed: %s", r.Name, errUnreadableKeys)
	case Off:
		return fmt.Sprintf("%s: switched off, not pushed", r.Name)
	case NoVersion:
		return fmt.Sprintf("%s: no version is made yet", r.Name)
	}
	return fmt.Sprintf("%s: removed", r.Name)
}

// errUnreadableKeys is the text of a target whose keys do not open: the database was restored
// onto another machine (or the machine has no key).
var errUnreadableKeys = errors.New("its keys do not decrypt with this machine's key (PC_SECRET_KEY); enter them again")

// Purposes of the sealed keys: the column each is stored in.
const (
	purposeAccess = "publish_targets.access_key"
	purposeSecret = "publish_targets.secret_key"
)

// keys opens a target's two keys; ok is false when they do not open with the machine's key.
func (s *Service) keys(t store.PublishTarget) (access, secretKey string, ok bool) {
	if s.key == nil {
		return "", "", false
	}
	a, err := s.key.Open(purposeAccess, t.AccessKey)
	if err != nil {
		return "", "", false
	}
	k, err := s.key.Open(purposeSecret, t.SecretKey)
	if err != nil {
		return "", "", false
	}
	return a, k, true
}

// Push pushes the newest version to target id, waiting for nothing but the target's bucket:
// it takes the target's push lock without waiting (Busy when a push of it runs). It is the
// button's work, and each background push's.
func (s *Service) Push(ctx context.Context, id int32) PushResult {
	lock, taken, err := s.st.TryLockPushTarget(ctx, id)
	if err != nil {
		return PushResult{ID: id, Outcome: Failed, Err: fmt.Errorf("taking its push lock: %w", err)}
	}
	if !taken {
		r := PushResult{ID: id, Outcome: Busy}
		if t, err := s.st.PublishTarget(ctx, id); err == nil {
			r.Name = t.Name
		}
		return r
	}
	defer lock.Release()
	for {
		r := s.pushOnce(ctx, id)
		if r.Outcome != Pushed && r.Outcome != UpToDate {
			return r
		}
		// a version made while this push ran is pushed by it too: the make's own push found
		// this target's lock held and left it
		f, ok, err := s.st.PublishedFileInfo(ctx)
		if err != nil || !ok || f.Version <= r.Version {
			return r
		}
	}
}

// pushOnce is one push of the newest version to target id, under its push lock: read the
// target's latest.json; ahead of the database (a version above ours, or ours with another
// file): raise the floor, write nothing; ours: make sure its file is there; otherwise write
// the version's file (never over an existing one: one with other bytes is the ahead case),
// then latest.json, then record it.
func (s *Service) pushOnce(ctx context.Context, id int32) PushResult {
	t, err := s.st.PublishTarget(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return PushResult{ID: id, Outcome: Gone}
	}
	if err != nil {
		return PushResult{ID: id, Outcome: Failed, Err: err}
	}
	r := PushResult{ID: id, Name: t.Name}
	if !t.Enabled {
		r.Outcome = Off
		return r
	}
	f, ok, err := s.st.PublishedFile(ctx)
	if err != nil {
		r.Outcome, r.Err = Failed, err
		return r
	}
	if !ok {
		r.Outcome = NoVersion
		return r
	}
	access, sk, ok := s.keys(t)
	if !ok {
		r.Outcome = Unreadable
		return r
	}
	fail := func(err error) PushResult {
		r.Outcome, r.Err = Failed, err
		if ferr := s.st.PublishTargetFailed(ctx, id, err.Error()); ferr != nil {
			r.Err = fmt.Errorf("%w (recording the failure: %v)", err, ferr)
		}
		return r
	}
	b, err := s.open(publish.S3{Endpoint: t.Endpoint, Region: t.Region, Bucket: t.Bucket, AccessKey: access, SecretKey: sk})
	if err != nil {
		return fail(errors.New("opening its bucket failed"))
	}
	b = publish.Prefixed(b, t.Prefix)
	defer b.Close()
	ahead := func(v int64) PushResult {
		r.Outcome, r.Version = Ahead, v
		if err := s.st.RaisePublishFloor(ctx, v); err != nil {
			return fail(fmt.Errorf("it names version %d, ahead of this database; raising the floor failed: %w", v, err))
		}
		if err := s.st.PublishTargetFailed(ctx, id, fmt.Sprintf("it names version %d, ahead of this database (a restore of an older dump?); "+
			"nothing was written there, and the next version is made above it", v)); err != nil {
			r.Outcome, r.Err = Failed, err
		}
		return r
	}
	ptr, has, err := publish.ReadPointer(ctx, b)
	if err != nil {
		return fail(err)
	}
	if has && (ptr.Version > f.Version || ptr.Version == f.Version && ptr.SHA256 != f.SHA256) {
		return ahead(ptr.Version)
	}
	r.Outcome, r.Version = Pushed, f.Version
	if has && ptr.Version == f.Version {
		r.Outcome = UpToDate
	}
	// the version's file: written when missing, never over one with other bytes
	switch err := publish.PutVersion(ctx, b, f.Version, f.File); {
	case errors.Is(err, publish.ErrVersionExists):
		there, ok, err := publish.ReadVersion(ctx, b, f.Version)
		if err != nil {
			return fail(err)
		}
		if sum := sha256.Sum256(there); ok && hex.EncodeToString(sum[:]) != f.SHA256 {
			return ahead(f.Version)
		}
	case err != nil:
		return fail(err)
	default:
		r.Outcome = Pushed // the file was missing
	}
	if r.Outcome == Pushed {
		p := publish.Pointer{Version: f.Version, SHA256: f.SHA256, Bytes: f.Bytes, CreatedAt: f.CreatedAt.UTC().Format(publish.TimeFormat)}
		if err := publish.WritePointer(ctx, b, p); err != nil {
			return fail(err)
		}
	}
	if err := s.st.PublishTargetPushed(ctx, id, f.Version, s.clock()); err != nil {
		r.Outcome, r.Err = Failed, fmt.Errorf("version %d is there, recording it failed: %w", f.Version, err)
	}
	return r
}

// PushAll pushes to every target that is on, each on its own and at the same time, and waits
// for all of them (the commands, the tests). behindOnly leaves out the targets that hold the
// newest version already. When a target was ahead of the database, a version above it is
// made and pushed once more (its result replaces the first). The results are by name.
func (s *Service) PushAll(ctx context.Context, behindOnly bool) ([]PushResult, error) {
	res, _, err := s.pushAllRetry(ctx, behindOnly)
	return res, err
}

// PushEverywhere is PushAll of every target that is on (the commands); made is the version made
// above a target that was ahead (0: none).
func (s *Service) PushEverywhere(ctx context.Context) (res []PushResult, made int64, err error) {
	return s.pushAllRetry(ctx, false)
}

// pushAllRetry is PushAll; made is the version made above a target that was ahead (0: none).
func (s *Service) pushAllRetry(ctx context.Context, behindOnly bool) ([]PushResult, int64, error) {
	res, err := s.pushAll(ctx, behindOnly)
	if err != nil {
		return nil, 0, err
	}
	if !slices.ContainsFunc(res, func(r PushResult) bool { return r.Outcome == Ahead }) {
		return res, 0, nil
	}
	made, err := s.Make(ctx)
	if err != nil {
		return res, 0, err
	}
	again, err := s.pushAll(ctx, true)
	if err != nil {
		return res, made, err
	}
	for i := range res {
		if j := slices.IndexFunc(again, func(a PushResult) bool { return a.ID == res[i].ID }); j >= 0 {
			res[i] = again[j]
		}
	}
	return res, made, nil
}

func (s *Service) pushAll(ctx context.Context, behindOnly bool) ([]PushResult, error) {
	ids, err := s.toPush(ctx, behindOnly)
	if err != nil {
		return nil, err
	}
	res := make([]PushResult, len(ids))
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() { res[i] = s.Push(ctx, id) })
	}
	wg.Wait()
	return res, nil
}

// toPush lists the targets that are on (by name), without those that hold the newest
// version already when behindOnly.
func (s *Service) toPush(ctx context.Context, behindOnly bool) ([]int32, error) {
	targets, err := s.st.EnabledPublishTargets(ctx)
	if err != nil {
		return nil, err
	}
	var newest int64
	if behindOnly {
		f, ok, err := s.st.PublishedFileInfo(ctx)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, nil
		}
		newest = f.Version
	}
	var ids []int32
	for _, t := range targets {
		if !behindOnly || t.PushedVersion < newest {
			ids = append(ids, t.ID)
		}
	}
	return ids, nil
}

// pushInBackground starts a push of every target that is on (behind only, or all) when
// Background is set; each runs on its own. It returns at once.
func (s *Service) pushInBackground(behindOnly bool) {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil {
		return
	}
	ids, err := s.toPush(ctx, behindOnly)
	if err != nil {
		s.logf("pushing: reading the targets failed, the next tick tries again: %v", err)
		return
	}
	for _, id := range ids {
		s.StartPush(id)
	}
}

// StartPush starts a push of target id in the background (a button, a version made, the
// tick) and returns at once; nothing happens without Background. A target found ahead makes a
// new version (which is pushed in its turn) when the publish lock is free.
func (s *Service) StartPush(id int32) {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil { // none, or serve is stopping
		return
	}
	s.wg.Go(func() {
		r := s.Push(ctx, id)
		switch r.Outcome {
		case Pushed, Failed, Unreadable, Ahead:
			s.logf("publish target %s", r.Line())
		}
		if r.Outcome == Ahead {
			if _, err := s.MakeNow(ctx); err != nil && !errors.Is(err, ErrPublishBusy) {
				s.logf("making the version above a target that is ahead failed; retried while pending: %v", err)
			}
		}
	})
}

// StartPushAll starts a push of every target that is on (behindOnly: only those that do not
// hold the newest version) in the background and returns at once.
func (s *Service) StartPushAll(behindOnly bool) { s.pushInBackground(behindOnly) }

// MakeAndPush is the commands' publish: make the version (waiting for the publish lock), then
// push to every target that is on and wait for the pushes. A push that fails is in its
// result, not in the error: the error is the make's (the import or the merge stays). The
// version is the newest made by this call (0: none).
func (s *Service) MakeAndPush(ctx context.Context) (int64, []PushResult, error) {
	v, err := s.Make(ctx)
	if err != nil {
		return 0, nil, err
	}
	res, made, err := s.pushAllRetry(ctx, false)
	if made != 0 {
		v = made
	}
	return v, res, err
}
