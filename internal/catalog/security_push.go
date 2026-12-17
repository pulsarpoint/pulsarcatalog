package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"gocloud.dev/blob"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// securityPushTries is how often one security push starts again when the target was moved, or
// the set was made again, while it ran.
const securityPushTries = 3

// securityVerifyEvery is how long a check of a target's parts holds: a tick's push of a target
// that holds the stored pointer lists its parts again once the last check is older than this.
const securityVerifyEvery = 24 * time.Hour

// securityBeforePartRead is a test seam, nil in production: called just before a push reads a
// part's bytes from the store.
var securityBeforePartRead func()

// securityBeforeRecheck is a test seam, nil in production: called after a push of a new pointer
// has uploaded the parts it lacked, before it checks its lock and reads the stored set again.
var securityBeforeRecheck func()

// storedSetErr is the error of a push whose read of the stored set failed: one whose pointer
// does not parse says so itself (store.ErrSecuritySetUnreadable); an error of the database is
// said as a failed read.
func storedSetErr(err error) error {
	if errors.Is(err, store.ErrSecuritySetUnreadable) {
		return err
	}
	return fmt.Errorf("reading the stored security set: %w", err)
}

// PushSecurity pushes the stored security set to target id, under the target's security push
// lock taken without waiting (Busy when a security push of it runs; the catalogue's and the
// templates' pushes of the target hold other locks). A push does not make: NoSet when no set is
// stored, and then nothing is opened or recorded. One push:
//
//  1. the target's pointer is read: one that cannot be read as the format is not written over
//     (the push fails, nothing is written);
//  2. when it is the stored pointer's text, the tick's push (verify false) of a target whose
//     parts were checked within securityVerifyEvery, and whose last security push did not fail
//     (a failed check is checked again by the next push), ends there: UpToDate, recorded;
//  3. otherwise the parts are listed once, and every part the stored pointer names that the
//     listing does not show with the pointer's bytes is read from the store and uploaded, one
//     after another (a part the store no longer holds, or whose bytes are not its name, means
//     the set was made again: the push starts again);
//  4. when the target held the stored pointer, the push ends: UpToDate, or Pushed with Restored
//     the parts put back; the check is recorded, the pointer is not written again;
//  5. for a new pointer, the lock is checked (lost: nothing more is written), the stored set is
//     read again (another text: the push starts again, so an older pointer never follows a newer
//     set), the pointer is written, and only then the parts that neither it nor the target's
//     replaced pointer names are deleted, the lock checked first (cleanUp);
//  6. the pointer's text, the count of failed deletes and the check are recorded:
//     security_pushed_at moves only when the text is new to the target.
//
// A failure is recorded on the target (its security error, never the catalogue's or the
// templates') and holds back nothing else. Its text names no endpoint, bucket or key.
func (s *Service) PushSecurity(ctx context.Context, id int32, verify bool, by string) PushResult {
	run := s.beginTarget(ctx, store.TaskPublishSecurity, id, by)
	r := s.pushSecurity(ctx, id, verify, run)
	run.endPublish(r, securityLine(r))
	return r
}

func (s *Service) pushSecurity(ctx context.Context, id int32, verify bool, run *Run) PushResult {
	lock, taken, err := s.st.TryLockSecurityPush(ctx, id)
	if err != nil {
		return PushResult{ID: id, Outcome: Failed, Err: fmt.Errorf("taking its security push lock: %w", err)}
	}
	if !taken {
		r := PushResult{ID: id, Outcome: Busy}
		if t, err := s.st.PublishTarget(ctx, id); err == nil {
			r.Name = t.Name
		}
		return r
	}
	defer lock.Release()
	var r PushResult
	for range securityPushTries {
		if r = s.pushSecurityOnce(ctx, lock, id, verify, run); r.Outcome != moved {
			s.checkAfter(ctx, run, id, store.CheckSecurity, r) // the publish's last step, inside its lock
			return r
		}
	}
	r.Outcome, r.Err = Failed, fmt.Errorf("the target or the stored security set changed during each of %d tries; the next round pushes it", securityPushTries)
	return r
}

// securityPush is one security push's view of a target: its row as read when the push started.
type securityPush struct {
	s   *Service
	ctx context.Context
	t   store.PublishTarget
	r   PushResult
	run *Run // the task of the publish; nil: none
}

// fail records the push's failure as the target's security error (when the target is still
// where the push read it) and returns the result.
func (p *securityPush) fail(err error) PushResult {
	p.r.Outcome, p.r.Err = Failed, err
	if _, ferr := p.s.st.SecurityTargetFailed(p.ctx, p.t, err.Error()); ferr != nil {
		p.r.Err = fmt.Errorf("%w (recording the failure: %v)", err, ferr)
	}
	return p.r
}

// record records that the target holds the pointer raw, with cleanupFailed, and the check when
// verified; a target moved meanwhile is not recorded, and the push starts again (moved).
func (p *securityPush) record(raw string, cleanupFailed int, verified bool) PushResult {
	p.r.cleanupFailed = cleanupFailed
	recorded, err := p.s.st.SecurityTargetPushed(p.ctx, p.t, raw, cleanupFailed, verified, p.s.clock())
	switch {
	case err != nil:
		p.r.Outcome, p.r.Err = Failed, fmt.Errorf("the security set made at %s is there, recording it failed: %w", p.r.setMadeAt, err)
	case !recorded:
		p.r.Outcome = moved // pushed again to where the target is now
	}
	return p.r
}

func (s *Service) pushSecurityOnce(ctx context.Context, lock *store.SessionLock, id int32, verify bool, run *Run) PushResult {
	t, err := s.st.PublishTarget(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return PushResult{ID: id, Outcome: Gone}
	}
	if err != nil {
		return PushResult{ID: id, Outcome: Failed, Err: err}
	}
	p := &securityPush{s: s, ctx: ctx, t: t, r: PushResult{ID: id, Name: t.Name}, run: run}
	set, ok, err := s.st.SecuritySet(ctx)
	if err != nil {
		p.r.Outcome, p.r.Err = Failed, storedSetErr(err)
		return p.r
	}
	if !ok {
		p.r.Outcome = NoSet
		return p.r
	}
	p.r.setMadeAt = set.Pointer.MadeAt
	b, ok, err := s.openBucket(t)
	if !ok {
		p.r.Outcome, p.r.quiet = Unreadable, t.SecurityError == errUnreadableKeys.Error()
		if !p.r.quiet {
			_, _ = s.st.SecurityTargetFailed(ctx, t, errUnreadableKeys.Error())
		}
		return p.r
	}
	if err != nil {
		return p.fail(err)
	}
	defer b.Close()
	run.Look("Reading what the target holds", 0, 0)
	held, heldRaw, has, err := publish.ReadSecurityPointer(ctx, b) // 1
	if err != nil {
		return p.fail(err) // one that cannot be understood is not written over
	}
	same := has && heldRaw == set.Raw
	if same && !verify && t.SecurityError == "" && t.SecurityPointer == set.Raw && !t.SecurityVerifiedAt.IsZero() && // 2
		!s.clock().After(t.SecurityVerifiedAt.Add(securityVerifyEvery)) {
		p.r.Outcome = UpToDate
		return p.record(set.Raw, t.SecurityCleanupFailed, false)
	}
	listed, err := publish.ListSecurityParts(ctx, b) // 3
	if err != nil {
		return p.fail(err)
	}
	uploaded, r, done := p.upload(b, set.Pointer, listed)
	if done {
		return r
	}
	if same { // 4
		p.r.Outcome, p.r.Restored = UpToDate, uploaded
		if uploaded > 0 {
			p.r.Outcome = Pushed
		}
		return p.record(set.Raw, t.SecurityCleanupFailed, true)
	}
	if securityBeforeRecheck != nil {
		securityBeforeRecheck()
	}
	if err := lock.Held(ctx); err != nil { // 5
		return p.fail(errors.New("the security push lock was lost before the pointer was written; nothing more was written"))
	}
	again, ok, err := s.st.SecuritySet(ctx)
	switch {
	case err != nil:
		p.r.Outcome, p.r.Err = Failed, storedSetErr(err)
		return p.r
	case !ok || again.Raw != set.Raw:
		p.r.Outcome = moved // made again since it was read: the newer set is pushed
		return p.r
	}
	run.Step("Pointer", 0, 0)
	if err := publish.WriteSecurityPointer(ctx, b, set.Raw); err != nil {
		return p.fail(err)
	}
	cleanupFailed := 0
	if has { // a target that held no pointer has nothing of ours to clean up
		var lost bool
		if cleanupFailed, lost = p.cleanUp(lock, b, set.Pointer, held, listed); lost {
			return p.fail(errors.New("the pointer was written, but the security push lock was lost before the old parts were deleted; none was deleted"))
		}
	}
	p.r.Outcome = Pushed
	return p.record(set.Raw, cleanupFailed, true) // 6
}

// upload uploads, one after another, every part of ptr that the listing does not show with the
// pointer's bytes, each with the bytes the store holds; one part's bytes are held at a time.
// uploaded counts them. A result is returned instead (done) when a read or an upload fails, and
// when the store no longer holds a part, or holds other bytes under its name (moved: the set was
// made again, the push starts again).
func (p *securityPush) upload(b *blob.Bucket, ptr secset.Pointer, listed map[string]int64) (uploaded int, r PushResult, done bool) {
	total := int64(len(ptr.Parts))
	for i, ref := range ptr.Parts {
		p.run.Look("Parts", int64(i), total)
		if size, ok := listed[publish.SecurityPartKey(ref.SHA256)]; ok && size == ref.Bytes {
			continue
		}
		if securityBeforePartRead != nil {
			securityBeforePartRead()
		}
		data, ok, err := p.s.st.SecurityPartData(p.ctx, ref.SHA256)
		if err != nil {
			return uploaded, p.fail(err), true
		}
		if sum := sha256.Sum256(data); !ok || hex.EncodeToString(sum[:]) != ref.SHA256 || int64(len(data)) != ref.Bytes {
			p.r.Outcome = moved
			return uploaded, p.r, true
		}
		p.run.Step("Parts", int64(i), total)
		if err := publish.PutSecurityPart(p.ctx, b, ref.SHA256, data); err != nil {
			return uploaded, p.fail(err), true
		}
		uploaded++
	}
	p.run.Look("Parts", total, total)
	return uploaded, PushResult{}, false
}

// cleanUp deletes, after the pointer ptr was written in place of old, every part the push's
// listing showed that neither names (parts this push uploaded are ptr's); the lock is checked
// first (lost: nothing is deleted). failed counts the deletes that failed: not an error of the
// push, the page shows the count.
func (p *securityPush) cleanUp(lock *store.SessionLock, b *blob.Bucket, ptr, old secset.Pointer, listed map[string]int64) (failed int, lost bool) {
	keep := map[string]bool{}
	for _, q := range []secset.Pointer{ptr, old} {
		for _, ref := range q.Parts {
			keep[publish.SecurityPartKey(ref.SHA256)] = true
		}
	}
	var gone []string
	for k := range listed {
		if !keep[k] {
			gone = append(gone, k)
		}
	}
	if len(gone) == 0 {
		return 0, false
	}
	slices.Sort(gone)
	if err := lock.Held(p.ctx); err != nil {
		return 0, true
	}
	for i, k := range gone {
		p.run.Step("Removing old parts", int64(i), int64(len(gone)))
		if err := publish.DeleteSecurityPart(p.ctx, b, k); err != nil {
			failed++
		}
	}
	return failed, false
}

// partWord is "part" for one, "parts" for any other number.
func partWord(n int) string {
	if n == 1 {
		return "part"
	}
	return "parts"
}

// securityLine says a security push's result in one line, naming the target by its name only.
func securityLine(r PushResult) string {
	var line string
	switch r.Outcome {
	case Pushed:
		if r.Restored > 0 {
			verb := "were"
			if r.Restored == 1 {
				verb = "was"
			}
			line = fmt.Sprintf("%s: holds the security set made at %s; %d %s %s put back", r.Name, r.setMadeAt, r.Restored, partWord(r.Restored), verb)
		} else {
			line = fmt.Sprintf("%s: security set made at %s pushed", r.Name, r.setMadeAt)
		}
	case UpToDate:
		line = fmt.Sprintf("%s: holds the security set made at %s already", r.Name, r.setMadeAt)
	case NoSet:
		return fmt.Sprintf("%s: no security set is made yet; nothing pushed", r.Name)
	case Failed:
		return fmt.Sprintf("%s: security set not pushed: %v", r.Name, r.Err)
	case Busy:
		return fmt.Sprintf("%s: a security push of it runs already", r.Name)
	case Unreadable:
		return fmt.Sprintf("%s: security set not pushed: %s", r.Name, errUnreadableKeys)
	default:
		return fmt.Sprintf("%s: removed", r.Name)
	}
	if r.cleanupFailed > 0 {
		line += fmt.Sprintf("; %d old %s could not be deleted", r.cleanupFailed, partWord(r.cleanupFailed))
	}
	return line
}

// logSecurity logs a background security push's result when it says something: a NoSet and an
// UpToDate are not logged.
func (s *Service) logSecurity(r PushResult) {
	switch {
	case r.Outcome == Pushed, r.Outcome == Failed, r.Outcome == Unreadable && !r.quiet:
		s.logf("publish target %s", securityLine(r))
	}
}

// StartSecurityPush starts a security push of target id in the background ("Publish") and
// returns at once; nothing happens without Background. It makes the set first when one is due (a
// make that is not needed, waits or is held by another returns at once), then checks the target's
// parts (verify) whatever the last check.
func (s *Service) StartSecurityPush(id int32, by string) {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil { // none, or serve is stopping
		return
	}
	s.wg.Go(func() {
		if !s.makeSecuritySetLogged(ctx, by) {
			return
		}
		s.logSecurity(s.PushSecurity(ctx, id, true, by))
	})
}

// StartSecurityPushAll starts, in the background, a security push of every target, each on its
// own, and returns at once (the tick, after its make). A target that holds the stored pointer is
// read and nothing more, unless its parts' last check is older than securityVerifyEvery.
func (s *Service) StartSecurityPushAll(by string) {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil {
		return
	}
	s.wg.Go(func() { s.pushSecurityAll(ctx, by) })
}

// pushSecurityAll pushes the security set to every target, each on its own, and returns when all have ended.
func (s *Service) pushSecurityAll(ctx context.Context, by string) {
	targets, err := s.st.PublishTargetRefs(ctx)
	if err != nil {
		s.logf("pushing the security set: reading the targets failed, the next tick tries again: %v", err)
		return
	}
	var wg sync.WaitGroup
	for _, ref := range targets {
		wg.Go(func() { s.logSecurity(s.PushSecurity(ctx, ref.ID, false, by)) })
	}
	wg.Wait()
}
