package catalog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"gocloud.dev/blob"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

const (
	// checkEvery is how old the last check of a kind may be before the tick checks it again.
	checkEvery = 24 * time.Hour
	// checkPublishStep is the last step of a publish: the check of what it just wrote.
	checkPublishStep = "Checking what the target holds"
	// checkPointerMax bounds the pointer text a check reads and keeps (store.SaveTargetCheck clips at the same size).
	checkPointerMax = 1 << 20
	// checkBucketProbe is the prefix of the one listing that proves a bucket is there when a pointer is not.
	checkBucketProbe = "v1/"
)

// checkLabels are the kinds as the task's result names them.
var checkLabels = map[store.CheckKind]string{store.CheckCatalogue: "catalogue", store.CheckTemplates: "templates", store.CheckSecurity: "security"}

// stateWords are the states as the task's result says them (as the page does, in lower case).
var stateWords = map[TargetState]string{
	StateInSync: "in sync", StateBehind: "behind", StateNewer: "newer on S3", StateIncomplete: "incomplete", StateDiffers: "differs",
	StateNever: "never published", StateFailed: "failed", StateUnchecked: "not checked yet", StateCheckFailed: "could not check",
}

// kindLock is one kind with the function that takes its push lock without waiting: the lock its publish holds.
type kindLock struct {
	kind store.CheckKind
	try  func(context.Context, int32) (*store.SessionLock, bool, error)
}

func (s *Service) kindLocks() []kindLock {
	return []kindLock{{store.CheckCatalogue, s.st.TryLockPushTarget}, {store.CheckTemplates, s.st.TryLockNucleiPush},
		{store.CheckSecurity, s.st.TryLockSecurityPush}}
}

// CheckTarget reads the three kinds of location id from its bucket and records what it found:
// one task of kind check, started by by. Each kind is read under its push lock, taken without
// waiting: a kind whose publish runs now is left as it was (that publish ends with its own
// check). Nothing is written to the bucket, and nothing is recorded of a kind that could not be
// read except that it could not (check_failed).
func (s *Service) CheckTarget(ctx context.Context, id int32, by string) {
	run := s.beginTarget(ctx, store.TaskCheck, id, by)
	var left []store.CheckKind  // the kinds not checked: a publish holds the lock, or the lock or the record failed
	var broke []store.CheckKind // of those, the kinds whose lock or record failed
	var firstErr error          // the first lock or record error: it is no publish that runs
	held, checked := 0, 0
	for i, k := range s.kindLocks() {
		lock, taken, err := k.try(ctx, id)
		if err != nil || !taken {
			left = append(left, k.kind)
			if err == nil {
				held++
				continue
			}
			broke = append(broke, k.kind)
			if firstErr == nil {
				firstErr = fmt.Errorf("taking the lock of the %s: %w", checkLabels[k.kind], err)
			}
			continue
		}
		run.Step("Checking the "+checkLabels[k.kind], int64(i), int64(len(checkLabels)))
		_, ok, err := s.checkKind(ctx, id, k.kind)
		lock.Release()
		if ok {
			checked++
		} else if err != nil {
			left, broke = append(left, k.kind), append(broke, k.kind)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	if ctx.Err() != nil {
		run.End(store.TaskInterrupted, "", nil)
		return
	}
	t, err := s.st.PublishTarget(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		run.End(store.TaskNothing, "removed", nil)
		return
	}
	if err != nil {
		run.End(store.TaskFailed, "", errors.New("the check could not read the location"))
		return
	}
	if checked == 0 && held == len(checkLabels) {
		run.End(store.TaskNothing, "A publish of each kind runs now", nil)
		return
	}
	if checked == 0 && firstErr != nil {
		run.End(store.TaskFailed, "", fmt.Errorf("nothing was checked: %s", publish.Clip(firstErr.Error())))
		return
	}
	statuses, err := s.TargetStatuses(ctx, []store.PublishTarget{t})
	if err != nil {
		run.End(store.TaskFailed, "", errors.New("the check could not read its result"))
		return
	}
	failed := false
	var parts []string
	for _, kind := range []store.CheckKind{store.CheckCatalogue, store.CheckTemplates, store.CheckSecurity} {
		st := statuses[id][kind]
		text := stateWords[st.State]
		switch {
		case slices.Contains(left, kind):
			text = "being published, left as it was"
			if slices.Contains(broke, kind) {
				text = "could not be checked, left as it was"
			}
		case st.State == StateCheckFailed:
			failed = true
			text += " (" + st.Reason + ")"
		}
		parts = append(parts, checkLabels[kind]+": "+text)
	}
	result := strings.Join(parts, "; ")
	if failed {
		run.End(store.TaskFailed, result, nil)
		return
	}
	run.End(store.TaskDone, result, nil)
}

// StartCheck starts a check of location id in the background and returns at once; nothing
// happens without Background or without the machine's key.
func (s *Service) StartCheck(id int32, by string) {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil || s.key == nil {
		return
	}
	s.wg.Go(func() { s.CheckTarget(ctx, id, by) })
}

// StartChecksDue is the tick's: a check, by the schedule, of every location with a kind never
// checked or last checked more than a day ago, each on its own, in the background.
func (s *Service) StartChecksDue() {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil || s.key == nil {
		return
	}
	ids, err := s.st.TargetsToCheck(ctx, s.clock().Add(-checkEvery))
	if err != nil {
		s.logf("checks: reading which locations are due failed, the next tick tries again: %v", err)
		return
	}
	for _, id := range ids {
		s.StartCheck(id, BySchedule)
	}
}

// checkAfter is the last step of a publish of kind, inside its push lock and after its record:
// the check of what the publish left there. It follows a publish that wrote, and a person's that
// found nothing to write; it never changes the publish's result.
func (s *Service) checkAfter(ctx context.Context, run *Run, id int32, kind store.CheckKind, r PushResult) {
	if r.Outcome != Pushed && ((r.Outcome != UpToDate && r.Outcome != NoSet) || run.starter() == BySchedule) {
		return
	}
	if ctx.Err() != nil {
		return
	}
	run.Step(checkPublishStep, 0, 0)
	s.checkKind(ctx, id, kind)
}

// checkKind reads one kind of location id and records what it found, when the location is still
// where it was read. The caller holds the kind's push lock. ok says that a check was recorded; err is a failure to record it.
func (s *Service) checkKind(ctx context.Context, id int32, kind store.CheckKind) (c store.TargetCheck, ok bool, err error) {
	t, err := s.st.PublishTarget(ctx, id)
	if err != nil {
		return c, false, nil // gone (the caller says so) or not readable: nothing to record
	}
	c = store.TargetCheck{TargetID: id, Kind: kind, CheckedAt: s.clock()}
	b, keysOpen, err := s.openBucket(t)
	switch {
	case !keysOpen:
		c.Found, c.Error = store.FoundError, errUnreadableKeys.Error()
	case err != nil:
		c.Found, c.Error = store.FoundError, err.Error()
	default:
		defer b.Close()
		c = s.readKind(ctx, b, c)
	}
	if ctx.Err() != nil {
		return c, false, nil // a stop is no finding
	}
	recorded, err := s.st.SaveTargetCheck(ctx, t, c)
	if err != nil {
		s.logf("check of %s: recording it failed: %v", t.Name, err)
		return c, false, fmt.Errorf("recording the check failed: %w", err)
	}
	return c, recorded, nil
}

// readKind reads kind c.Kind from b into c. Whatever cannot be read makes the whole kind
// FoundError with the reason; nothing is written.
func (s *Service) readKind(ctx context.Context, b *blob.Bucket, c store.TargetCheck) store.TargetCheck {
	var err error
	switch c.Kind {
	case store.CheckCatalogue:
		err = s.readCatalogue(ctx, b, &c)
	case store.CheckTemplates:
		err = s.readTemplates(ctx, b, &c)
	default:
		err = s.readSecurity(ctx, b, &c)
	}
	if err != nil {
		return store.TargetCheck{TargetID: c.TargetID, Kind: c.Kind, CheckedAt: c.CheckedAt, Found: store.FoundError, Error: publish.Clip(err.Error())}
	}
	return c
}

// readPointer reads the kind's pointer object into c: none (FoundNone), one over the bound
// (FoundUnreadable, its first bytes), or its text (Found stays empty: the caller says what it
// is). ok says the text is there to be understood.
func readPointer(ctx context.Context, b *blob.Bucket, key string, c *store.TargetCheck) (text string, ok bool, err error) {
	text, there, over, err := publish.ReadText(ctx, b, key, checkPointerMax)
	switch {
	case err != nil:
		return "", false, err
	case !there:
		// an absent object also reads so from a bucket that does not exist: one read-only
		// listing tells them apart
		if err := publish.ListFirst(ctx, b, checkBucketProbe); err != nil {
			return "", false, err
		}
		c.Found = store.FoundNone
		return "", false, nil
	}
	text = strings.ReplaceAll(strings.ToValidUTF8(text, "�"), "\x00", "�")
	if over {
		c.Found, c.Pointer = store.FoundUnreadable, text
		return text, false, nil
	}
	return text, true, nil
}

// unreadable says the object read is not this kind's pointer.
func unreadable(c *store.TargetCheck, text string) {
	c.Found, c.Pointer = store.FoundUnreadable, text
}

// compare counts the files a pointer names that the bucket's listing does not show with their
// size: want maps each key to its size, listed is what the bucket holds.
func compare(c *store.TargetCheck, want map[string]int64, listed map[string]int64) {
	for key, size := range want {
		c.Files++
		if got, ok := listed[key]; !ok || got != size {
			c.Missing++
		}
	}
}

func (s *Service) readCatalogue(ctx context.Context, b *blob.Bucket, c *store.TargetCheck) error {
	text, ok, err := readPointer(ctx, b, publish.LatestKey, c)
	if err != nil || !ok {
		return err
	}
	var p publish.Pointer
	if json.Unmarshal([]byte(text), &p) != nil || p.Version < 1 {
		unreadable(c, text)
		return nil
	}
	c.Found, c.Pointer = store.FoundPointer, text
	local, icons, hasLocal, err := s.st.PublishedFileWithIcons(ctx)
	if err != nil {
		return err
	}
	if catalogueState(&store.TargetCheck{Found: store.FoundPointer, Pointer: text}, "", local, hasLocal).State != StateInSync {
		return nil
	}
	size, there, err := publish.VersionSize(ctx, b, p.Version)
	if err != nil {
		return err
	}
	c.Files++
	if !there || size != p.Bytes {
		c.Missing++
	}
	listed, err := publish.ListIconSizes(ctx, b)
	if err != nil {
		return err
	}
	want := make(map[string]int64, len(icons))
	for _, ic := range icons {
		want[publish.IconKey(ic.SHA256, ic.ContentType)] = ic.Bytes
	}
	compare(c, want, listed)
	return nil
}

func (s *Service) readTemplates(ctx context.Context, b *blob.Bucket, c *store.TargetCheck) error {
	text, ok, err := readPointer(ctx, b, publish.NucleiLatestKey, c)
	if err != nil || !ok {
		return err
	}
	var p publish.NucleiPointer
	if json.Unmarshal([]byte(text), &p) != nil || p.Format != publish.NucleiFormat {
		unreadable(c, text)
		return nil
	}
	c.Found, c.Pointer = store.FoundPointer, text
	view, err := s.st.NucleiPublishView(ctx)
	if err != nil {
		return err
	}
	if templatesState(&store.TargetCheck{Found: store.FoundPointer, Pointer: text}, "", view, s.clock()).State != StateInSync {
		return nil
	}
	listed, err := publish.ListNucleiArchiveSizes(ctx, b)
	if err != nil {
		return err
	}
	want := make(map[string]int64, len(p.Sources))
	for _, e := range p.Sources {
		want[e.Archive] = e.Bytes
	}
	compare(c, want, listed)
	return nil
}

func (s *Service) readSecurity(ctx context.Context, b *blob.Bucket, c *store.TargetCheck) error {
	text, ok, err := readPointer(ctx, b, publish.SecurityLatestKey, c)
	if err != nil || !ok {
		return err
	}
	p, err := secset.ParsePointer([]byte(text))
	if err != nil {
		unreadable(c, text)
		return nil
	}
	c.Found, c.Pointer = store.FoundPointer, text
	set, hasSet, err := s.storedSet(ctx)
	if err != nil {
		return err
	}
	if securityState(&store.TargetCheck{Found: store.FoundPointer, Pointer: text}, "", set, hasSet).State != StateInSync {
		return nil
	}
	listed, err := publish.ListSecurityParts(ctx, b)
	if err != nil {
		return err
	}
	want := make(map[string]int64, len(p.Parts))
	for _, ref := range p.Parts {
		want[publish.SecurityPartKey(ref.SHA256)] = ref.Bytes
	}
	compare(c, want, listed)
	return nil
}

// storedSet reads the stored security set; hasSet is false when none is stored or the stored
// pointer cannot be read.
func (s *Service) storedSet(ctx context.Context) (set store.SecSet, hasSet bool, err error) {
	set, ok, err := s.st.SecuritySet(ctx)
	if errors.Is(err, store.ErrSecuritySetUnreadable) {
		return set, false, nil
	}
	return set, ok, err
}

// TargetStatuses works out the state of each kind of each location given, from its last check,
// its errors and what this database holds. It reads the checks, the newest version, the
// templates' view and the stored set once, whatever the number of locations; no bucket is read.
func (s *Service) TargetStatuses(ctx context.Context, targets []store.PublishTarget) (map[int32]map[store.CheckKind]KindStatus, error) {
	out := make(map[int32]map[store.CheckKind]KindStatus, len(targets))
	if len(targets) == 0 {
		return out, nil
	}
	ids := make([]int32, len(targets))
	for i, t := range targets {
		ids[i] = t.ID
	}
	checks, err := s.st.TargetChecks(ctx, ids)
	if err != nil {
		return nil, err
	}
	local, hasLocal, err := s.st.PublishedFileInfo(ctx)
	if err != nil {
		return nil, err
	}
	view, err := s.st.NucleiPublishView(ctx)
	if err != nil {
		return nil, err
	}
	set, hasSet, err := s.storedSet(ctx)
	if err != nil {
		return nil, err
	}
	now := s.clock()
	for _, t := range targets {
		of := func(k store.CheckKind) *store.TargetCheck {
			if c, ok := checks[t.ID][k]; ok {
				return &c
			}
			return nil
		}
		out[t.ID] = map[store.CheckKind]KindStatus{
			store.CheckCatalogue: catalogueState(of(store.CheckCatalogue), t.LastError, local, hasLocal),
			store.CheckTemplates: templatesState(of(store.CheckTemplates), t.NucleiError, view, now),
			store.CheckSecurity:  securityState(of(store.CheckSecurity), t.SecurityError, set, hasSet),
		}
	}
	return out, nil
}
