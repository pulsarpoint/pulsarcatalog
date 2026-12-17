package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"

	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"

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
	NoVersion  Outcome = "no_version" // no version is made yet
	Gone       Outcome = "gone"       // the target was removed
	Checked    Outcome = "checked"    // a first check: the target is not ahead; nothing written
	NoSet      Outcome = "no_set"     // no security set is stored yet; nothing written

	// moved: the target's place changed while it was pushed; the push starts again
	moved Outcome = "moved"
)

// PushResult is one target's push.
type PushResult struct {
	ID      int32
	Name    string
	Outcome Outcome
	Version int64 // the version pushed, or found (Ahead: the version the target names)
	Err     error // Failed only

	// Restored is, of a security push, the parts that were missing or of another size on a
	// target that already held the pointer, and were put back.
	Restored int

	quiet         bool   // Unreadable, and already noted: not logged again
	cleanupFailed int    // a template or security push: the old archives or parts its cleanup could not delete
	setMadeAt     string // a security push: the made_at of the set pushed or found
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
	case NoVersion:
		return fmt.Sprintf("%s: no version is made yet", r.Name)
	case Checked:
		return fmt.Sprintf("%s: checked, not ahead of this database", r.Name)
	case NoSet:
		return fmt.Sprintf("%s: no security set is made yet", r.Name)
	}
	return fmt.Sprintf("%s: removed", r.Name)
}

// errUnreadableKeys is the text of a target whose keys do not open: the database was restored
// onto another machine (or the machine has no key).
var errUnreadableKeys = errors.New("its keys do not decrypt with this machine's key (PC_SECRET_KEY); enter them both again")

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
// it takes the target's push lock without waiting (Busy when a push of it runs). It is each
// background push's work. The icon objects the target lacks are those its record (written as
// each is uploaded) does not name.
func (s *Service) Push(ctx context.Context, id int32, by string) PushResult {
	return s.push(ctx, id, false, by)
}

// PushNow is Push for the buttons ("Publish", "Publish all") and a save: it also lists the
// target's v1/icons/ and uploads every icon object of the newest version that is not there,
// also when the pointer already names the newest version (an object deleted in the store).
func (s *Service) PushNow(ctx context.Context, id int32, by string) PushResult {
	return s.push(ctx, id, true, by)
}

// push is one publish of the catalogue to location id, and one task: by is who started it.
func (s *Service) push(ctx context.Context, id int32, list bool, by string) PushResult {
	run := s.beginTarget(ctx, store.TaskPublishCatalogue, id, by)
	res := s.locked(ctx, id, func(lock *store.SessionLock) PushResult {
		for {
			r := s.pushOnce(ctx, lock, id, list, run)
			if r.Outcome == moved {
				continue // pushed again to where the target is now
			}
			if r.Outcome != Pushed && r.Outcome != UpToDate {
				return r
			}
			// a version made while this push ran is pushed by it too: the make's own push found
			// this target's lock held and left it
			f, ok, err := s.st.PublishedFileInfo(ctx)
			if err != nil || !ok || f.Version <= r.Version {
				s.checkAfter(ctx, run, id, store.CheckCatalogue, r) // the publish's last step, inside its lock
				return r
			}
		}
	})
	run.endPublish(res, res.Line())
	return res
}

// locked runs work under target id's push lock, taken without waiting: Busy when another
// push (or check) of it holds the lock.
func (s *Service) locked(ctx context.Context, id int32, work func(*store.SessionLock) PushResult) PushResult {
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
	return work(lock)
}

// target is one push's (or check's) view of a target: its row as read, its bucket opened at
// its prefix, and how the push records a failure or an ahead.
type target struct {
	s   *Service
	ctx context.Context
	t   store.PublishTarget
	b   *blob.Bucket
	r   PushResult
	run *Run // the task of the publish this is the view of; nil: none
}

// open reads target id and opens its bucket. A result is returned instead (done true) when
// the target is gone, when no version is made yet (needVersion), when its keys do not
// open (noted once in last_error), or when the bucket cannot be opened.
func (s *Service) openTarget(ctx context.Context, id int32) (tg *target, r PushResult, done bool) {
	t, err := s.st.PublishTarget(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, PushResult{ID: id, Outcome: Gone}, true
	}
	if err != nil {
		return nil, PushResult{ID: id, Outcome: Failed, Err: err}, true
	}
	tg = &target{s: s, ctx: ctx, t: t, r: PushResult{ID: id, Name: t.Name}}
	b, ok, err := s.openBucket(t)
	if !ok {
		tg.r.Outcome = Unreadable
		changed, err := s.st.NotePublishTarget(ctx, id, errUnreadableKeys.Error())
		tg.r.quiet = err == nil && !changed
		return nil, tg.r, true
	}
	if err != nil {
		return nil, tg.fail(err), true
	}
	tg.b = b
	return tg, PushResult{}, false
}

// openBucket opens target t's bucket at its prefix; ok is false when its keys do not open with
// the machine's key. The error names no endpoint, bucket or key.
func (s *Service) openBucket(t store.PublishTarget) (b *blob.Bucket, ok bool, err error) {
	access, sk, ok := s.keys(t)
	if !ok {
		return nil, false, nil
	}
	b, err = s.open(publish.S3{Endpoint: t.Endpoint, Region: t.Region, Bucket: t.Bucket, AccessKey: access, SecretKey: sk})
	if err != nil {
		return nil, true, errors.New("opening its bucket failed")
	}
	return publish.Prefixed(b, t.Prefix), true, nil
}

// fail records a push's failure (when the target is still where the push read it) and returns
// the result.
func (tg *target) fail(err error) PushResult {
	tg.r.Outcome, tg.r.Err = Failed, err
	if _, ferr := tg.s.st.PublishTargetFailed(tg.ctx, tg.t, err.Error()); ferr != nil {
		tg.r.Err = fmt.Errorf("%w (recording the failure: %v)", err, ferr)
	}
	return tg.r
}

// ahead raises the floor to v (the version the target names, or ours with other bytes) and
// notes it on the target; nothing is written to the target.
func (tg *target) ahead(v int64) PushResult {
	tg.r.Outcome, tg.r.Version = Ahead, v
	if err := tg.s.st.RaisePublishFloor(tg.ctx, v); err != nil {
		return tg.fail(fmt.Errorf("it names version %d, ahead of this database; raising the floor failed: %w", v, err))
	}
	if _, err := tg.s.st.PublishTargetFailed(tg.ctx, tg.t, fmt.Sprintf("it names version %d, ahead of this database (a restore of an older dump?); "+
		"nothing was written there, and the next version is made above it", v)); err != nil {
		tg.r.Outcome, tg.r.Err = Failed, err
	}
	return tg.r
}

// fileThere says whether the target holds version v's file and whether its bytes are sha.
func (tg *target) fileThere(v int64, sha string) (there, same bool, err error) {
	got, ok, err := publish.ReadVersion(tg.ctx, tg.b, v)
	if err != nil || !ok {
		return false, false, err
	}
	sum := sha256.Sum256(got)
	return true, hex.EncodeToString(sum[:]) == sha, nil
}

// pushOnce is one push of the newest version to target id, under its push lock: read the
// target's latest.json; ahead of the database (a version above ours, or ours with another
// file): raise the floor, write nothing. Otherwise look at the version's file (a store may
// ignore the conditional write, so it is looked at first): there with other bytes is the
// ahead case; missing, it is written (conditionally as well); then latest.json, only while the
// push lock is held; then the version is recorded, only when the target is still where the
// push read it (moved: the push starts again).
func (s *Service) pushOnce(ctx context.Context, lock *store.SessionLock, id int32, list bool, run *Run) PushResult {
	run.Look("Reading what the target holds", 0, 0)
	f, icons, ok, err := s.st.PublishedFileWithIcons(ctx)
	if err != nil {
		return PushResult{ID: id, Outcome: Failed, Err: err}
	}
	tg, r, done := s.openTarget(ctx, id)
	if done {
		return r
	}
	defer tg.b.Close()
	tg.run = run
	if !ok {
		tg.r.Outcome = NoVersion
		return tg.r
	}
	ptr, has, err := publish.ReadPointer(ctx, tg.b)
	if err != nil {
		return tg.fail(err)
	}
	if has && (ptr.Version > f.Version || ptr.Version == f.Version && ptr.SHA256 != f.SHA256) {
		return tg.ahead(ptr.Version)
	}
	tg.r.Version = f.Version
	if !list {
		// the record is trusted only while the target looks as it was left: with no latest.json,
		// or without the file of the version it was recorded as holding, its bucket was emptied
		// or changed in place, and the icons it lacks are found by listing
		if list, err = tg.changedInPlace(has); err != nil {
			return tg.fail(err)
		}
	}
	uploaded, r, done := tg.pushIcons(f.Version, icons, list)
	if done {
		return r
	}
	there, same, err := tg.fileThere(f.Version, f.SHA256)
	switch {
	case err != nil:
		return tg.fail(err)
	case there && !same:
		return tg.ahead(f.Version)
	case !there:
		tg.run.Step("Version file", 0, 0)
		switch err := publish.PutVersion(ctx, tg.b, f.Version, f.File); {
		case errors.Is(err, publish.ErrVersionExists):
			// written meanwhile by someone else: it must be there now, with our bytes
			there, same, err := tg.fileThere(f.Version, f.SHA256)
			switch {
			case err != nil:
				return tg.fail(err)
			case !there:
				return tg.fail(fmt.Errorf("publish: %s is refused as existing but cannot be read", publish.VersionKey(f.Version)))
			case !same:
				return tg.ahead(f.Version)
			}
		case err != nil:
			return tg.fail(err)
		}
	}
	tg.r.Outcome = UpToDate
	if uploaded {
		tg.r.Outcome = Pushed
	}
	if !there || !has || ptr.Version != f.Version {
		tg.r.Outcome = Pushed
		// the lock may have been lost while the file was written (its session ended): another
		// push of this target could then hold a higher version, and this would move it back
		if err := lock.Held(ctx); err != nil {
			return tg.fail(fmt.Errorf("version %d written, latest.json not: the push lock was lost", f.Version))
		}
		tg.run.Step("Pointer", 0, 0)
		p := publish.Pointer{Version: f.Version, SHA256: f.SHA256, Bytes: f.Bytes, CreatedAt: f.CreatedAt.UTC().Format(publish.TimeFormat)}
		if err := publish.WritePointer(ctx, tg.b, p); err != nil {
			return tg.fail(err)
		}
	}
	recorded, err := s.st.PublishTargetPushed(ctx, tg.t, f.Version, s.clock())
	switch {
	case err != nil:
		tg.r.Outcome, tg.r.Err = Failed, fmt.Errorf("version %d is there, recording it failed: %w", f.Version, err)
	case !recorded:
		tg.r.Outcome = moved
	}
	return tg.r
}

// changedInPlace says whether the target's bucket no longer holds what its record says: it has
// no latest.json (has false) while it was pushed to, or the file of the version it was recorded
// as holding is gone.
func (tg *target) changedInPlace(has bool) (bool, error) {
	if tg.t.PushedVersion == 0 {
		return false, nil // nothing recorded (a new target, or one moved: its record is cleared)
	}
	if !has {
		return true, nil
	}
	ok, err := tg.b.Exists(tg.ctx, publish.VersionKey(tg.t.PushedVersion))
	if err != nil {
		return false, fmt.Errorf("publish: looking for %s failed (%s)", publish.VersionKey(tg.t.PushedVersion), gcerrors.Code(err))
	}
	return !ok, nil
}

// pushIcons uploads the icon objects of version v (icons) the target lacks, one after another,
// each recorded as soon as it is there, before the version's file and the pointer: the pointer
// moves only when every icon of the version is there. The target lacks an object its record
// does not name, or (list: the buttons) one its listing of v1/icons/ does not show; an object
// the listing shows is recorded without an upload. uploaded says whether one was written. A
// result is returned instead (done) when an upload or a record fails, when the target was moved
// (moved: the push starts again), and when a blob of v is gone because a newer version was made
// meanwhile (moved: the push goes on to the newer version at once).
//
// The objects go up one after another: the first push to a target uploads about 7,000 of them
// (measured 2026-12-08: 7,014 objects for the 7,151 entries of the list, 69,148,210 bytes), and
// its time is to be measured on the first real push and written here; there are no parallel
// uploads and no limit before that measurement.
func (tg *target) pushIcons(v int64, icons []store.IconObject, list bool) (uploaded bool, r PushResult, done bool) {
	s, ctx := tg.s, tg.ctx
	held, err := s.st.TargetIcons(ctx, tg.t.ID)
	if err != nil {
		return false, tg.fail(err), true
	}
	var listed map[string]bool
	if list {
		if listed, err = publish.ListIcons(ctx, tg.b); err != nil {
			return false, tg.fail(err), true
		}
	}
	record := func(sha string) (PushResult, bool) {
		recorded, err := s.st.TargetIconPushed(ctx, tg.t, sha)
		switch {
		case err != nil:
			return tg.fail(fmt.Errorf("an icon is there, recording it failed: %w", err)), true
		case !recorded:
			tg.r.Outcome = moved
			return tg.r, true
		}
		return PushResult{}, false
	}
	total := int64(len(icons))
	for i, ic := range icons {
		tg.run.Look("Icons", int64(i), total)
		key := publish.IconKey(ic.SHA256, ic.ContentType)
		if list && listed[key] {
			if !held[ic.SHA256] {
				if r, done := record(ic.SHA256); done {
					return uploaded, r, true
				}
			}
			continue
		}
		if !list && held[ic.SHA256] {
			continue
		}
		data, ok, err := s.st.IconBlob(ctx, ic.SHA256)
		if err != nil {
			return uploaded, tg.fail(err), true
		}
		if !ok {
			// removed: only version v listed it, and a newer version was made meanwhile
			if f, ok, err := s.st.PublishedFileInfo(ctx); err == nil && ok && f.Version > v {
				tg.r.Outcome = moved
				return uploaded, tg.r, true
			}
			return uploaded, tg.fail(fmt.Errorf("publish: the database holds no file for %s", key)), true
		}
		tg.run.Step("Icons", int64(i), total)
		if err := publish.PutIcon(ctx, tg.b, key, ic.ContentType, data); err != nil {
			return uploaded, tg.fail(err), true
		}
		uploaded = true
		if r, done := record(ic.SHA256); done {
			return uploaded, r, true
		}
	}
	tg.run.Look("Icons", total, total)
	return uploaded, PushResult{}, false
}

// check is a target's first check after the start: under its push lock (waited for), read its
// latest.json (and the file of the newest version's number); a target ahead raises the floor.
// Nothing is written to it.
func (s *Service) check(ctx context.Context, id int32) PushResult {
	// a push of the target that runs may not have read its pointer yet: the check waits for it
	// and reads the pointer itself (a check that never gets the lock holds the first make)
	lock, err := s.st.LockPushTarget(ctx, id)
	if err != nil {
		return PushResult{ID: id, Outcome: Failed, Err: fmt.Errorf("taking its push lock: %w", err)}
	}
	defer lock.Release()
	return func() PushResult {
		f, _, err := s.st.PublishedFileInfo(ctx) // none: version 0, and any pointer is ahead
		if err != nil {
			return PushResult{ID: id, Outcome: Failed, Err: err}
		}
		tg, r, done := s.openTarget(ctx, id)
		if done {
			return r
		}
		defer tg.b.Close()
		ptr, has, err := publish.ReadPointer(ctx, tg.b)
		if err != nil {
			return tg.fail(err)
		}
		if has && (ptr.Version > f.Version || ptr.Version == f.Version && ptr.SHA256 != f.SHA256) {
			return tg.ahead(ptr.Version)
		}
		if f.Version > 0 {
			there, same, err := tg.fileThere(f.Version, f.SHA256)
			if err != nil {
				return tg.fail(err)
			}
			if there && !same {
				return tg.ahead(f.Version)
			}
		}
		tg.r.Outcome = Checked
		return tg.r
	}()
}

// CheckTargets runs the first check of every target, each on its own, and waits
// for all of them (the commands run it before their make). The results are by name.
func (s *Service) CheckTargets(ctx context.Context) ([]PushResult, error) {
	targets, err := s.st.PublishTargetRefs(ctx)
	if err != nil {
		return nil, err
	}
	res := make([]PushResult, len(targets))
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Go(func() { res[i] = s.check(ctx, t.ID) })
	}
	wg.Wait()
	return res, nil
}

// ErrChecksPending is Make's error while the first make after the start waits for the first
// check of every target (CheckFirst); pending stays set, and the make runs when the
// last check has returned.
var ErrChecksPending = errors.New("the first make after the start waits for the first check of every publish target")

// CheckFirst starts the first check of every target, in the background, and holds
// every make until each has returned (ok, ahead or failed): a target ahead of the database (a
// restore of an older dump) raises the floor before any number is taken. A request's make
// answers busy meanwhile. A check that never returns holds the first make: there is no timeout
// (no measurement); WaitingFor names it, and removing it releases it. A
// check waits for a push of its target that runs. When the last check has returned, the make
// runs and the targets behind are pushed. The hold is on when it is called, before the targets
// are read: serve calls it once, at start, before it serves and before its jobs run.
func (s *Service) CheckFirst(ctx context.Context) {
	s.gateMu.Lock()
	s.waiting = map[int32]string{} // the hold is on before anything is read
	s.gateMu.Unlock()
	if beforeTargetsRead != nil {
		beforeTargetsRead()
	}
	targets, err := s.st.PublishTargetRefs(ctx)
	if err != nil {
		s.logf("the first check of the publish targets could not read them; making without it: %v", err)
		s.gateMu.Lock()
		s.waiting = nil
		s.gateMu.Unlock()
		s.wg.Go(func() { s.afterChecks(ctx) })
		return
	}
	s.gateMu.Lock()
	for _, t := range targets {
		s.waiting[t.ID] = t.Name
	}
	s.gateMu.Unlock()
	if len(targets) == 0 {
		s.checked(0)
		return
	}
	for _, t := range targets {
		s.wg.Go(func() {
			r := s.check(ctx, t.ID)
			switch {
			case r.Outcome == Failed, r.Outcome == Ahead, r.Outcome == Unreadable && !r.quiet:
				s.logf("publish target %s", r.Line())
			}
			s.checked(t.ID)
		})
	}
}

// checked marks target id's first check as returned (or released: the target is
// removed); after the last one the gate opens and the make runs.
func (s *Service) checked(id int32) {
	s.gateMu.Lock()
	if s.waiting == nil {
		s.gateMu.Unlock()
		return
	}
	delete(s.waiting, id)
	open := len(s.waiting) == 0
	if open {
		s.waiting = nil
	}
	s.gateMu.Unlock()
	if open {
		if ctx := s.background(); ctx != nil {
			s.wg.Go(func() { s.afterChecks(ctx) })
		}
	}
}

// afterChecks is the first make after the start, and the pushes of the targets behind.
func (s *Service) afterChecks(ctx context.Context) {
	v, err := s.Make(ctx)
	switch {
	case err != nil:
		s.logf("making the version failed, retried while pending: %v", err)
	case v != 0:
		s.logf("made version %d", v)
	}
	s.pushInBackground(true, false, BySchedule)
}

// checking says whether the first make still waits for a first check.
func (s *Service) checking() bool {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	return s.waiting != nil
}

// WaitingFor names the targets whose first check the first make waits for, by name; empty
// when it waits for none.
func (s *Service) WaitingFor() []string {
	s.gateMu.Lock()
	defer s.gateMu.Unlock()
	names := make([]string, 0, len(s.waiting))
	for _, n := range s.waiting {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// PushAll pushes to every target, each on its own and at the same time, and waits
// for all of them (the commands, the tests). behindOnly leaves out the targets that hold the
// newest version already. When a target was ahead of the database, a version above it is
// made after the whole batch has returned and pushed once more (its result replaces the
// first). The results are by name.
func (s *Service) PushAll(ctx context.Context, behindOnly bool, by string) ([]PushResult, error) {
	res, _, err := s.pushAllRetry(ctx, behindOnly, by)
	return res, err
}

// PushEverywhere is PushAll of every target (the commands); made is the version made
// above a target that was ahead (0: none).
func (s *Service) PushEverywhere(ctx context.Context, by string) (res []PushResult, made int64, err error) {
	return s.pushAllRetry(ctx, false, by)
}

// pushAllRetry is PushAll; made is the version made above a target that was ahead (0: none).
func (s *Service) pushAllRetry(ctx context.Context, behindOnly bool, by string) ([]PushResult, int64, error) {
	res, err := s.pushAll(ctx, behindOnly, by)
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
	again, err := s.pushAll(ctx, true, by)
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

func (s *Service) pushAll(ctx context.Context, behindOnly bool, by string) ([]PushResult, error) {
	ids, err := s.toPush(ctx, behindOnly)
	if err != nil {
		return nil, err
	}
	res := make([]PushResult, len(ids))
	var wg sync.WaitGroup
	for i, id := range ids {
		wg.Go(func() { res[i] = s.Push(ctx, id, by) })
	}
	wg.Wait()
	return res, nil
}

// toPush lists the targets (by name), without those that hold the newest
// version already when behindOnly.
func (s *Service) toPush(ctx context.Context, behindOnly bool) ([]int32, error) {
	targets, err := s.st.PublishTargetRefs(ctx)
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

// pushInBackground starts one batch: a push of every target (behind only, or all)
// when Background is set, each on its own; list makes each a PushNow. It returns at once. While
// the first make waits for the first checks nothing is started: the end of the checks pushes.
func (s *Service) pushInBackground(behindOnly, list bool, by string) {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil || s.checking() {
		return
	}
	ids, err := s.toPush(ctx, behindOnly)
	if err != nil {
		s.logf("pushing: reading the targets failed, the next tick tries again: %v", err)
		return
	}
	s.startBatch(ctx, ids, list, by)
}

// StartPush starts a push of target id in the background (a button, a save) and returns at
// once; nothing happens without Background.
func (s *Service) StartPush(id int32, by string) {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil { // none, or serve is stopping
		return
	}
	s.startBatch(ctx, []int32{id}, true, by)
}

// startBatch pushes ids, each on its own. A target found ahead does not make a version by
// itself: when the whole batch has returned (so every target of it has raised the floor), a
// version above them is made (when the publish lock is free), which is pushed in its turn.
func (s *Service) startBatch(ctx context.Context, ids []int32, list bool, by string) {
	if len(ids) == 0 {
		return
	}
	s.wg.Go(func() {
		var mu sync.Mutex
		ahead := false
		var wg sync.WaitGroup
		for _, id := range ids {
			wg.Go(func() {
				r := s.push(ctx, id, list, by)
				switch {
				case r.Outcome == Pushed, r.Outcome == Failed, r.Outcome == Ahead, r.Outcome == Unreadable && !r.quiet:
					s.logf("publish target %s", r.Line())
				}
				if r.Outcome == Ahead {
					mu.Lock()
					ahead = true
					mu.Unlock()
				}
			})
		}
		wg.Wait()
		if ahead {
			if _, err := s.MakeNow(ctx); err != nil && !errors.Is(err, ErrPublishBusy) {
				s.logf("making the version above a target that is ahead failed; retried while pending: %v", err)
			}
		}
	})
}

// StartPushAll starts a push of every target (behindOnly: only those that do not
// hold the newest version) in the background and returns at once. All of them (the button) is
// a PushNow of each.
func (s *Service) StartPushAll(behindOnly bool, by string) {
	s.pushInBackground(behindOnly, !behindOnly, by)
}

// MakeAndPush is the commands' publish: check every target, make the version
// (waiting for the publish lock), then push to every target and wait for the
// pushes. A push that fails is in its result, not in the error: the error is the make's. The
// version is the newest made by this call (0: none).
func (s *Service) MakeAndPush(ctx context.Context, by string) (int64, []PushResult, error) {
	if _, err := s.CheckTargets(ctx); err != nil {
		return 0, nil, err
	}
	v, err := s.Make(ctx)
	if err != nil {
		return 0, nil, err
	}
	res, made, err := s.pushAllRetry(ctx, false, by)
	if made != 0 {
		v = made
	}
	return v, res, err
}
