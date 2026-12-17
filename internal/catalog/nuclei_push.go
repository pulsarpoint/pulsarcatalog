package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"gocloud.dev/blob"
	"gocloud.dev/gcerrors"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// ErrNucleiNotAhead is PublishNucleiAnyway's refusal of a target that is not marked ahead.
var ErrNucleiNotAhead = store.ErrNucleiNotAhead

// nucleiPushTries is how often one template push starts again when the target was moved, or an
// archive was made again, while it ran.
const nucleiPushTries = 3

// PushNuclei pushes the Nuclei templates to target id, under the target's template push lock
// taken without waiting (Busy when a template push of it runs; the catalogue's push of the
// target is another lock).
// One push:
//
//  1. a target marked ahead (nuclei_ahead) is Ahead, and nothing is read or written there;
//  2. what is pending is made, and the target's pointer read: a pointer whose decisions'
//     revision is above the database's, or above the floor a restore set on the target, marks
//     the target ahead, and nothing is written or deleted;
//  3. the pointer is built (nucleiPointerOf);
//  4. the archives of the database's entries that the target lacks are uploaded, with the bytes
//     the database holds;
//  5. the lock is checked: lost, the push fails and writes nothing more;
//  6. a pointer that differs from the target's is written, and only then the archives that
//     neither it nor the one it replaced names are deleted (cleanUp);
//  7. the revision, the pointer as written, the time and the count of failed deletes are
//     recorded, and the floor cleared: Pushed when anything was written, else UpToDate.
//
// A failure is recorded on the target (its template error, never the catalogue's) and holds
// back nothing else. Its text names no endpoint, bucket or key.
func (s *Service) PushNuclei(ctx context.Context, id int32, by string) PushResult {
	run := s.beginTarget(ctx, store.TaskPublishTemplates, id, by)
	r := s.pushNuclei(ctx, id, run)
	run.endPublish(r, nucleiLine(r))
	return r
}

func (s *Service) pushNuclei(ctx context.Context, id int32, run *Run) PushResult {
	lock, taken, err := s.st.TryLockNucleiPush(ctx, id)
	if err != nil {
		return PushResult{ID: id, Outcome: Failed, Err: fmt.Errorf("taking its template push lock: %w", err)}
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
	for range nucleiPushTries {
		if r = s.pushNucleiOnce(ctx, lock, id, run); r.Outcome != moved {
			s.checkAfter(ctx, run, id, store.CheckTemplates, r) // the publish's last step, inside its lock
			return r
		}
	}
	r.Outcome, r.Err = Failed, fmt.Errorf("the target or its archives changed during each of %d tries; the next round pushes it", nucleiPushTries)
	return r
}

// nucleiPush is one template push's view of a target: its row as read when the push started.
type nucleiPush struct {
	s   *Service
	ctx context.Context
	t   store.PublishTarget
	r   PushResult
	run *Run // the task of the publish; nil: none
}

// fail records the push's failure as the target's template error (when the target is still
// where the push read it) and returns the result.
func (p *nucleiPush) fail(err error) PushResult {
	p.r.Outcome, p.r.Err = Failed, err
	if _, ferr := p.s.st.NucleiTargetFailed(p.ctx, p.t, err.Error()); ferr != nil {
		p.r.Err = fmt.Errorf("%w (recording the failure: %v)", err, ferr)
	}
	return p.r
}

// ahead marks the target as holding the decisions' revision rev, above the database's; nothing
// is written to it.
func (p *nucleiPush) ahead(rev int64) PushResult {
	p.r.Outcome, p.r.Version = Ahead, rev
	if _, err := p.s.st.NucleiTargetAhead(p.ctx, p.t, rev); err != nil {
		p.r.Outcome, p.r.Err = Failed, fmt.Errorf("it holds decisions' revision %d, above this database's; marking it failed: %w", rev, err)
	}
	return p.r
}

func (s *Service) pushNucleiOnce(ctx context.Context, lock *store.SessionLock, id int32, run *Run) PushResult {
	t, err := s.st.PublishTarget(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return PushResult{ID: id, Outcome: Gone}
	}
	if err != nil {
		return PushResult{ID: id, Outcome: Failed, Err: err}
	}
	p := &nucleiPush{s: s, ctx: ctx, t: t, r: PushResult{ID: id, Name: t.Name}, run: run}
	if t.NucleiAhead != 0 { // 1
		p.r.Outcome, p.r.Version = Ahead, t.NucleiAhead
		return p.r
	}
	run.Look("Waiting for the templates to be made", 0, 0)
	view, err := s.nucleiReady(ctx, run.starter())
	if err != nil {
		p.r.Outcome, p.r.Err = Failed, s.notMade(ctx, err)
		return p.r
	}
	b, ok, err := s.openBucket(t)
	if !ok {
		p.r.Outcome, p.r.quiet = Unreadable, t.NucleiError == errUnreadableKeys.Error()
		if !p.r.quiet {
			_, _ = s.st.NucleiTargetFailed(ctx, t, errUnreadableKeys.Error())
		}
		return p.r
	}
	if err != nil {
		return p.fail(err)
	}
	defer b.Close()
	run.Look("Reading what the target holds", 0, 0)
	held, heldRaw, has, err := publish.ReadNucleiPointer(ctx, b) // 2
	if err != nil {
		return p.fail(err) // one that cannot be understood is not written over
	}
	// ahead: the pointer names decisions above the database's revision, or above the floor a
	// restore set on the target (decisions made after the backup, which the restored database
	// does not have, though its revision may have passed the pointer's since). A pointer at or
	// below the floor, none or one that cannot be read is handled as without a floor.
	if has && (held.DecisionsRevision > view.Revision || (t.HasNucleiFloor && held.DecisionsRevision > t.NucleiFloor)) {
		return p.ahead(held.DecisionsRevision)
	}
	var old *publish.NucleiPointer
	if has {
		old = &held
	}
	ptr, ours := nucleiPointerOf(view, old, s.clock()) // 3
	p.r.Version = view.Revision
	wrote, r, done := p.upload(b, ptr, ours) // 4
	if done {
		return r
	}
	if err := lock.Held(ctx); err != nil { // 5
		return p.fail(errors.New("the template push lock was lost before the pointer was written; nothing more was written"))
	}
	raw, cleanupFailed := heldRaw, t.NucleiCleanupFailed
	if !has || ptr.MadeAt != held.MadeAt || !sameEntries(ptr, held) { // 6
		run.Step("Pointer", 0, 0)
		if raw, err = publish.WriteNucleiPointer(ctx, b, ptr); err != nil {
			return p.fail(err)
		}
		wrote = true
		var lost bool
		if cleanupFailed, lost = p.cleanUp(lock, b, ptr, old); lost {
			return p.fail(errors.New("the pointer was written, but the template push lock was lost before the old archives were deleted; none was deleted"))
		}
	}
	p.r.Outcome, p.r.cleanupFailed = UpToDate, cleanupFailed
	if wrote {
		p.r.Outcome = Pushed
	}
	recorded, err := s.st.NucleiTargetPushed(ctx, t, view.Revision, raw, cleanupFailed, s.clock()) // 7
	switch {
	case err != nil:
		p.r.Outcome, p.r.Err = Failed, fmt.Errorf("the templates of revision %d are there, recording it failed: %w", view.Revision, err)
	case !recorded:
		p.r.Outcome = moved // pushed again to where the target is now
	}
	return p.r
}

// errNucleiNotMade begins the error of a push whose make failed: nothing is pushed then.
const errNucleiNotMade = "the template archives could not be made, so nothing was pushed"

// notMade records a make that failed (err) as the template error of every target, as the ruling has it: nothing is pushed in that round, to any of them.
// It returns the error recorded. An import being written (store.ErrNucleiWriting) is no failure:
// nothing is recorded, and the next round makes and pushes what waits.
func (s *Service) notMade(ctx context.Context, err error) error {
	err = fmt.Errorf("%s: %w", errNucleiNotMade, err)
	if errors.Is(err, store.ErrNucleiWriting) {
		return err
	}
	targets, lerr := s.st.PublishTargetRefs(ctx)
	if lerr != nil {
		return fmt.Errorf("%w (reading the targets to record it on: %v)", err, lerr)
	}
	for _, ref := range targets {
		if t, terr := s.st.PublishTarget(ctx, ref.ID); terr == nil {
			_, _ = s.st.NucleiTargetFailed(ctx, t, err.Error())
		}
	}
	return err
}

// nucleiReady makes what is pending and reads what a push builds its pointer from, both while it
// holds the make lock (waited for): the archives read are those of the revision read with them,
// never older ones with a newer revision. A change that commits after the make and before the
// read leaves the view pending, and the make runs again (at most nucleiMakeTries times).
func (s *Service) nucleiReady(ctx context.Context, by string) (store.NucleiPublish, error) {
	l, err := s.st.LockNucleiMake(ctx)
	if err != nil {
		return store.NucleiPublish{}, err
	}
	defer l.Release()
	for range nucleiMakeTries {
		if _, err := s.makeIfPending(ctx, by); err != nil {
			return store.NucleiPublish{}, err
		}
		v, err := s.st.NucleiPublishView(ctx)
		if err != nil {
			return store.NucleiPublish{}, err
		}
		if err := l.Held(ctx); err != nil {
			return store.NucleiPublish{}, errors.New("the lock of making the archives was lost")
		}
		if !v.Pending {
			return v, nil
		}
	}
	return store.NucleiPublish{}, errors.New("the decisions or the sources changed while the archives were made, each time; the next round makes them")
}

// nucleiPointerOf builds the pointer a push writes: the sources in id order; a source with
// publishing on and an archive gives its entry (ours maps the archive's key to the source); a
// source that waits to be read again (imported before, no data now) with publishing on gives
// the entry the target's own pointer (held, nil when it has none) has for its slug, unchanged;
// every other source gives none. made_at is held's when everything else is equal.
func nucleiPointerOf(v store.NucleiPublish, held *publish.NucleiPointer, now time.Time) (p publish.NucleiPointer, ours map[string]int32) {
	p = publish.NucleiPointer{Format: publish.NucleiFormat, MadeAt: now.UTC().Format(publish.TimeFormat), DecisionsRevision: v.Revision,
		Sources: []publish.NucleiPointerSource{}}
	ours = map[string]int32{}
	for _, src := range v.Sources {
		if !src.Publishing {
			continue
		}
		if !src.HasData {
			if src.ImportedCommit == "" || held == nil {
				continue
			}
			if i := slices.IndexFunc(held.Sources, func(e publish.NucleiPointerSource) bool { return e.Slug == src.Slug }); i >= 0 {
				p.Sources = append(p.Sources, held.Sources[i])
			}
			continue
		}
		a, ok := v.Archives[src.ID]
		if !ok {
			continue
		}
		key := publish.NucleiArchiveKey(a.SHA256)
		p.Sources = append(p.Sources, publish.NucleiPointerSource{Slug: src.Slug, Name: src.Name, Repository: src.Repository,
			Commit: src.Read.Commit, LicenceNote: src.LicenceNote, Archive: key, SHA256: a.SHA256, Bytes: a.Bytes, Templates: a.Templates})
		ours[key] = src.ID
	}
	if held != nil && sameEntries(p, *held) {
		p.MadeAt = held.MadeAt
	}
	return p, ours
}

// sameEntries says whether two pointers are equal but for made_at.
func sameEntries(a, b publish.NucleiPointer) bool {
	return a.Format == b.Format && a.DecisionsRevision == b.DecisionsRevision && slices.Equal(a.Sources, b.Sources)
}

// upload uploads the archives of the pointer's entries made from the database (ours) that the
// target lacks, each with the bytes the database holds; a waiting source's entry is the
// target's own and is neither checked nor uploaded. wrote says one was written. A result is
// returned instead (done) when a check or an upload fails, and when an archive was made again
// since the pointer was built (moved: the push starts again).
func (p *nucleiPush) upload(b *blob.Bucket, ptr publish.NucleiPointer, ours map[string]int32) (wrote bool, r PushResult, done bool) {
	total := int64(len(ours))
	var n int64
	for _, e := range ptr.Sources {
		id, ok := ours[e.Archive]
		if !ok {
			continue
		}
		p.run.Look("Archives", n, total)
		n++
		there, err := b.Exists(p.ctx, e.Archive)
		if err != nil {
			return wrote, p.fail(fmt.Errorf("publish: looking for %s failed (%s)", e.Archive, gcerrors.Code(err))), true
		}
		if there {
			continue
		}
		data, ok, err := p.s.st.NucleiArchiveData(p.ctx, id)
		if err != nil {
			return wrote, p.fail(err), true
		}
		if sum := sha256.Sum256(data); !ok || hex.EncodeToString(sum[:]) != e.SHA256 {
			p.r.Outcome = moved
			return wrote, p.r, true
		}
		p.run.Step("Archives", n-1, total)
		if err := publish.PutNucleiArchive(p.ctx, b, e.SHA256, data); err != nil {
			return wrote, p.fail(err), true
		}
		wrote = true
	}
	p.run.Look("Archives", total, total)
	return wrote, PushResult{}, false
}

// cleanUp deletes, after a new pointer ptr was written in place of old (nil: the target had
// none), every archive the target's listing shows that neither names; the lock is checked first
// (lost: nothing is deleted). failed counts the deletes that failed; a listing that fails counts
// as one. Neither is an error of the push: the page shows the count.
func (p *nucleiPush) cleanUp(lock *store.SessionLock, b *blob.Bucket, ptr publish.NucleiPointer, old *publish.NucleiPointer) (failed int, lost bool) {
	keep := map[string]bool{}
	for _, q := range []*publish.NucleiPointer{&ptr, old} {
		if q == nil {
			continue
		}
		for _, e := range q.Sources {
			keep[e.Archive], keep[publish.NucleiArchiveKey(e.SHA256)] = true, true
		}
	}
	listed, err := publish.ListNucleiArchives(p.ctx, b)
	if err != nil {
		return 1, false
	}
	var gone []string
	for _, k := range listed {
		if !keep[k] {
			gone = append(gone, k)
		}
	}
	if len(gone) == 0 {
		return 0, false
	}
	if err := lock.Held(p.ctx); err != nil {
		return 0, true
	}
	for i, k := range gone {
		p.run.Step("Removing old archives", int64(i), int64(len(gone)))
		if err := publish.DeleteNucleiArchive(p.ctx, b, k); err != nil {
			failed++
		}
	}
	return failed, false
}

// nucleiLine says a template push's result in one line, naming the target by its name only.
func nucleiLine(r PushResult) string {
	var line string
	switch r.Outcome {
	case Pushed:
		line = fmt.Sprintf("%s: templates of decisions' revision %d pushed", r.Name, r.Version)
	case UpToDate:
		line = fmt.Sprintf("%s: holds the templates of decisions' revision %d already", r.Name, r.Version)
	case Ahead:
		return fmt.Sprintf("%s: holds templates of decisions' revision %d, above this database's; nothing is written there until Publish anyway", r.Name, r.Version)
	case Failed:
		return fmt.Sprintf("%s: templates not pushed: %v", r.Name, r.Err)
	case Busy:
		return fmt.Sprintf("%s: a template push of it runs already", r.Name)
	case Unreadable:
		return fmt.Sprintf("%s: templates not pushed: %s", r.Name, errUnreadableKeys)
	default:
		return fmt.Sprintf("%s: removed", r.Name)
	}
	if r.cleanupFailed > 0 {
		line += fmt.Sprintf("; %d old archive(s) could not be deleted", r.cleanupFailed)
	}
	return line
}

// logNuclei logs a background template push's result when it says something.
func (s *Service) logNuclei(r PushResult) {
	switch {
	case r.Outcome == Pushed, r.Outcome == Failed, r.Outcome == Ahead, r.Outcome == Unreadable && !r.quiet:
		s.logf("publish target %s", nucleiLine(r))
	}
}

// StartNucleiPush starts a template push of target id in the background (a button, a save) and
// returns at once; nothing happens without Background. The push makes what is pending first.
func (s *Service) StartNucleiPush(id int32, by string) {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil { // none, or serve is stopping
		return
	}
	s.wg.Go(func() { s.logNuclei(s.PushNuclei(ctx, id, by)) })
}

// StartNucleiPushAll starts, in the background, a template push of every target,
// each on its own, and returns at once. What is pending is made first: when that
// fails, nothing is pushed in this round and the failure is recorded as the template error of
// each of those targets (the next make that works, and its push, clear it); an import being
// written is logged once and recorded nowhere.
func (s *Service) StartNucleiPushAll(by string) {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil {
		return
	}
	s.wg.Go(func() {
		targets, err := s.st.PublishTargetRefs(ctx)
		if err != nil {
			s.logf("pushing the templates: reading the targets failed, the next tick tries again: %v", err)
			return
		}
		if len(targets) == 0 {
			return
		}
		if _, err := s.nucleiReady(ctx, by); err != nil {
			s.logf("nuclei templates: %v; tried again on the next tick", s.notMade(ctx, err))
			return
		}
		var wg sync.WaitGroup
		for _, ref := range targets {
			wg.Go(func() { s.logNuclei(s.PushNuclei(ctx, ref.ID, by)) })
		}
		wg.Wait()
	})
}

// PublishNucleiAnyway is a person's answer to a target marked ahead (its pointer holds newer
// decisions than this database, after a restore): the decisions' revision is raised above the
// target's, the mark cleared and the archives set to be made, and a push of the target starts.
// The log line names who pressed it. store.ErrNotFound when there is no such target;
// ErrNucleiNotAhead when it is not marked.
func (s *Service) PublishNucleiAnyway(ctx context.Context, id int32, by string) error {
	ahead, revision, err := s.st.PublishNucleiAnyway(ctx, id)
	if err != nil {
		return err
	}
	name := fmt.Sprint(id)
	if t, err := s.st.PublishTarget(ctx, id); err == nil {
		name = t.Name
	}
	s.logf("nuclei templates: %s pressed Publish anyway for publish target %s: the decisions' revision is now %d, above the %d the target holds; "+
		"its templates are replaced by this database's, and one disallowed after the backup may be published again", by, name, revision, ahead)
	s.StartNucleiPush(id, by)
	return nil
}

// NucleiDelivery reads the decisions' revision and says, for each target given, whether something waits for it (pending): a change waits to be made (an import does
// not raise the revision), or the pointer a push would build now differs, made_at aside, from the
// one it was last left holding. No bucket is read and nothing is made.
func (s *Service) NucleiDelivery(ctx context.Context, targets []store.PublishTarget) (revision int64, pending map[int32]bool, err error) {
	v, err := s.st.NucleiPublishView(ctx)
	if err != nil {
		return 0, nil, err
	}
	pending = map[int32]bool{}
	for _, t := range targets {
		var held publish.NucleiPointer
		if v.Pending || t.NucleiPointer == "" || json.Unmarshal([]byte(t.NucleiPointer), &held) != nil {
			pending[t.ID] = true
			continue
		}
		p, _ := nucleiPointerOf(v, &held, time.Time{})
		pending[t.ID] = !sameEntries(p, held)
	}
	return v.Revision, pending, nil
}
