package catalog

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// securityBeforeRead is a test seam, nil in production: called just before a make reads the
// set's rows.
var securityBeforeRead func()

// securityBeforeNeeded is a test seam, nil in production: called just before a make reads the
// stored set to decide whether it is needed.
var securityBeforeNeeded func()

// securityRead is the read of the set's rows: the store's, which a test replaces.
var securityRead = func(ctx context.Context, st *store.Store, rule int, each func(secset.Row) error) (store.SecSetInputs, error) {
	return st.ReadSecuritySet(ctx, rule, each)
}

// securityAfterPart is a test seam, nil in production: called after each part of a make is
// kept, with the number kept so far; its error fails the make.
var securityAfterPart func(kept int) error

// MakeSecuritySet makes the set when one is needed, under the make lock taken without waiting.
// made says a new set was stored. waits, when not empty, is why none can be made now (the
// store's NotReady text). Neither is an error.
//
// A make is needed when no set is stored, when the stored one cannot be read (a release
// tightened the format: it is made again, never left stuck), when it was made by another
// secset.Maker, or when the lists or the names build it was made from are not those of now. The
// rows are read in one view (store.ReadSecuritySet) and written part by part: one part's rows
// and bytes are held at a time, each kept (store.KeepSecurityPart) before the next begins. The
// pointer is stored only after the read ended and the lock was found still held; a failure
// anywhere before leaves the stored set and its parts as they were.
//
// A make that fails after it began reading drops every part that neither the stored pointer names
// nor it kept itself (dropFailedParts), so the stored set's parts are never dropped, and after a
// failed make the table holds the stored set's parts and that make's own. A make that fails the
// same way every tick keeps the same parts and rewrites nothing; with the imports moving on, each
// failed make replaces the parts of the one before. A make that succeeds, waits or is not needed
// drops nothing: a save deletes the parts its pointer does not name, and the parts a make kept
// before it found it must wait stay until a save or a failed make deletes them.
//
// That bound has exceptions: it does not hold while every make loses its lock before its drop
// (dropFailedParts drops nothing then), while the process is killed in every make, or while the
// drop times out every time; in each, the parts stay until the next make that ends (saved, or
// failed with its drop done) removes them.
func (s *Service) MakeSecuritySet(ctx context.Context) (made bool, waits string, err error) {
	l, taken, err := s.st.TryLockSecurityMake(ctx)
	if err != nil || !taken {
		return false, "", err
	}
	defer l.Release()
	in, err := s.st.SecuritySetInputs(ctx, namekey.Version)
	if err != nil {
		return false, "", err
	}
	if in.NotReady != "" {
		return false, in.NotReady, nil
	}
	if needed, err := s.securityMakeNeeded(ctx, in); err != nil || !needed {
		return false, "", err
	}

	if securityBeforeRead != nil {
		securityBeforeRead()
	}
	var parts []secset.PartRef
	var kept []string // the SHA-256s of the parts this make kept
	fail := func(err error) (bool, string, error) {
		s.dropFailedParts(ctx, l, kept)
		return false, "", err
	}
	var w *secset.PartWriter
	current := ""
	finished := map[string]bool{}
	finish := func() error {
		ref, data, err := w.Finish()
		w = nil
		if err != nil {
			return err
		}
		if err := s.st.KeepSecurityPart(ctx, ref, data, s.clock()); err != nil {
			return fmt.Errorf("security set, part %s: %w", ref.Name, err)
		}
		parts, kept = append(parts, ref), append(kept, ref.SHA256)
		if securityAfterPart != nil {
			return securityAfterPart(len(parts))
		}
		return nil
	}
	read, err := securityRead(ctx, s.st, namekey.Version, func(r secset.Row) error {
		name := r.PartName()
		if name == "" {
			return fmt.Errorf("security set: a row of %s has no part: its CVE id has no year", rowCVE(r))
		}
		if w != nil && name != current {
			if err := finish(); err != nil {
				return err
			}
		}
		if w == nil {
			if finished[name] {
				return fmt.Errorf("security set: the rows of the part %s did not come together", name)
			}
			finished[name] = true
			w, current = secset.NewPartWriter(name), name
		}
		return w.Add(r)
	})
	if err != nil {
		return fail(err)
	}
	if read.NotReady != "" { // the lists moved between the two reads
		return false, read.NotReady, nil
	}
	if w != nil {
		if err := finish(); err != nil {
			return fail(err)
		}
	}
	if err := l.Held(ctx); err != nil {
		return fail(fmt.Errorf("security set: the make's lock: %w", err))
	}
	now := s.clock()
	p := secset.Pointer{Format: secset.Format, MadeAt: now.UTC().Format(secset.TimeFormat), Feeds: read.Feeds,
		NamesBuiltAt: read.NamesBuiltAt, Parts: parts}
	raw, err := p.Marshal()
	if err != nil {
		return fail(err)
	}
	if err := s.st.SaveSecuritySet(ctx, string(raw), p, read, now); err != nil {
		return fail(err)
	}
	_, n, bytes, _ := pointerSizes(p)
	s.logf("security set: made at %s: %d %s, %d bytes", p.MadeAt, n, partWord(n), bytes)
	return true, "", nil
}

// dropFailedParts is the drop of a make that failed after it began reading: best effort, only
// while the make still holds its lock (another make may be running otherwise), with a context that
// does not end with the make's, bounded. Every part goes that neither the stored pointer names nor
// kept holds; a failure is logged, never returned in place of the make's own error.
func (s *Service) dropFailedParts(ctx context.Context, l *store.SessionLock, kept []string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if err := l.Held(ctx); err != nil {
		s.logf("security set: the parts of the failed make are not dropped: the make's lock: %v", err)
		return
	}
	if _, err := s.st.DropSecurityPartsExcept(ctx, kept); err != nil {
		s.logf("security set: dropping the parts of the failed make: %v", err)
	}
}

// securityMakeNeeded says whether the stored set must be made again for the inputs in. A stored
// set whose pointer cannot be read (store.ErrSecuritySetUnreadable) is logged and made again; any
// other error (of the database) is returned, and nothing is made; when ctx has ended, that is the
// error.
func (s *Service) securityMakeNeeded(ctx context.Context, in store.SecSetInputs) (bool, error) {
	if securityBeforeNeeded != nil {
		securityBeforeNeeded()
	}
	set, ok, err := s.st.SecuritySet(ctx)
	if err != nil && ctx.Err() != nil {
		return false, ctx.Err()
	}
	if errors.Is(err, store.ErrSecuritySetUnreadable) {
		s.logf("security set: %v; it is made again", err)
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return !ok || securityNeeded(set, in), nil
}

// rowCVE is the CVE id of a row of a yearly part, the only rows whose part can be "".
func rowCVE(r secset.Row) string {
	switch v := r.(type) {
	case secset.CVE:
		return v.ID
	case secset.Match:
		return v.CVEID
	case secset.Configuration:
		return v.CVEID
	case secset.Affected:
		return v.CVEID
	case secset.CVEName:
		return v.CVEID
	}
	return fmt.Sprintf("%T", r)
}

// StartSecuritySet does, in the background, what a tick does for the security data: a make when
// one is needed, then a push of every target that takes it. A make that fails does not hold the
// pushes back: it is logged, its error is kept for the page (SecuritySetView.Error) until a make
// returns without one, and the set stored before, if any, is pushed (and its parts checked) as
// in any round; the make is tried again at the next tick. A make that ends because the service
// stops pushes nothing and keeps no error. A set that waits is logged once per reason, not every
// tick.
//
// The make ends (made, waits, not needed or failed) before any push starts. Two calls at once do
// not make twice: the second's make finds the make lock taken and returns at once, as not needed,
// and that call pushes the set stored then; a target's push lock is taken by one of the two
// calls' pushes, the other's is Busy (not logged), and a push whose set is made again before it
// writes the pointer starts again with the newer one. A call whose make finds the make lock taken
// also forgets the kept error of the last make, so the page can miss that error for one tick; the
// make that holds the lock keeps its error again if it fails.
func (s *Service) StartSecuritySet() {
	ctx := s.background()
	if ctx == nil || ctx.Err() != nil { // none, or serve is stopping
		return
	}
	s.wg.Go(func() {
		_, waits, err := s.MakeSecuritySet(ctx)
		if err != nil && ctx.Err() != nil { // serve is stopping
			return
		}
		s.securityMadeWith(err)
		if err != nil {
			s.securityWaitSaidOnce("")
			s.logf("security set: the make failed; the set stored before, if any, is still pushed, and the make is tried again at the next tick: %v", err)
		} else if s.securityWaitSaidOnce(waits) {
			s.logf("security set: not made now, as %s; the set stored before, if any, is still pushed", waits)
		}
		s.pushSecurityAll(ctx)
	})
}

// securityMadeWith keeps the error of a make StartSecuritySet started (capped, on one line), or
// forgets the one kept when err is nil.
func (s *Service) securityMadeWith(err error) {
	text := ""
	if err != nil {
		text = publish.Clip(err.Error())
	}
	s.securityWaitMu.Lock()
	defer s.securityWaitMu.Unlock()
	s.securityMakeError = text
}

// securityMakeErr is the last make's error that StartSecuritySet keeps ("": it did not fail).
func (s *Service) securityMakeErr() string {
	s.securityWaitMu.Lock()
	defer s.securityWaitMu.Unlock()
	return s.securityMakeError
}

// securityWaitSaidOnce says whether waits, the reason a make waits, is to be logged: it is when
// it is not the reason last logged. "" (nothing waits, or a make ran) forgets the reason.
func (s *Service) securityWaitSaidOnce(waits string) bool {
	s.securityWaitMu.Lock()
	defer s.securityWaitMu.Unlock()
	if waits == s.securityWaitSaid {
		return false
	}
	s.securityWaitSaid = waits
	return waits != ""
}

// SecuritySetView is the stored security set as the Publishing page shows it, and whether a make
// waits or is due. MadeAt, Parts, Bytes and Rows are the stored pointer's (its parts' sizes and
// rows summed), the left-out counts the stored set's.
//
// One Waits text comes with Due true: a stored set that cannot be read, while nothing else waits,
// is said as securityUnreadable, and the next make makes it again. While a reason also waits,
// Waits is securityUnreadable, "; " and that reason, and Due is false.
type SecuritySetView struct {
	MadeAt      time.Time // zero: none stored, or the stored one cannot be read
	Parts       int
	Bytes, Rows int64
	Waits       string // why a make cannot run now, "" when it can or none is needed; but see securityUnreadable
	Due         bool   // a make is needed and can run
	Error       string // the last make's error (capped, on one line), "" when the last make did not fail

	LeftOutRecords, LeftOutNVD int64
}

// securityBeforeDeliveryRead is a test seam, nil in production: called by SecurityDelivery after
// it read the inputs and before it reads the stored set.
var securityBeforeDeliveryRead func()

// securityUnreadable is Waits for a stored set that cannot be read.
const securityUnreadable = "the stored security set cannot be read; it is made again at the next make"

// SecurityDelivery reads the stored security set and what a make would be made from, and says,
// for each target given, whether it is pending: it takes the set (its security switch is on, whatever
// its catalogue's switch says), and the pointer it was last left holding is not the stored one; a
// target that does not take it is pushed nothing, so nothing is pending for it. Error is the last make's error that StartSecuritySet
// keeps. No bucket is read and nothing is made.
// A stored set that cannot be read is said in Waits (with the reason a make waits after it, when
// one does), with no MadeAt and nothing pending; it is no error, an error of the database is.
func (s *Service) SecurityDelivery(ctx context.Context, targets []store.PublishTarget) (SecuritySetView, map[int32]bool, error) {
	in, err := s.st.SecuritySetInputs(ctx, namekey.Version)
	if err != nil {
		return SecuritySetView{}, nil, err
	}
	if securityBeforeDeliveryRead != nil {
		securityBeforeDeliveryRead()
	}
	var v SecuritySetView
	set, ok, err := s.st.SecuritySet(ctx)
	unreadable := errors.Is(err, store.ErrSecuritySetUnreadable)
	if err != nil && !unreadable {
		return SecuritySetView{}, nil, err
	}
	v.Waits, v.Error = in.NotReady, s.securityMakeErr()
	switch {
	case unreadable:
		v.Waits = securityUnreadable
		if in.NotReady != "" {
			v.Waits += "; " + in.NotReady
		}
	case ok:
		v.MadeAt, v.Parts, v.Bytes, v.Rows = pointerSizes(set.Pointer)
		v.LeftOutRecords, v.LeftOutNVD = set.LeftOutRecords, set.LeftOutNVD
	}
	v.Due = in.NotReady == "" && (unreadable || !ok || securityNeeded(set, in))
	pending := map[int32]bool{}
	for _, t := range targets {
		if t.Security {
			pending[t.ID] = ok && t.SecurityPointer != set.Raw
		}
	}
	return v, pending, nil
}

// securityNeeded says whether the stored set (read) must be made again for the inputs in: it was
// made by another secset.Maker, or from other lists or names.
func securityNeeded(set store.SecSet, in store.SecSetInputs) bool {
	return set.Maker != secset.Maker || !set.Pointer.SameInputs(secset.Pointer{Feeds: in.Feeds, NamesBuiltAt: in.NamesBuiltAt})
}

// pointerSizes is when a pointer's set was made (zero when its text is not a time), its parts and
// their bytes and rows summed.
func pointerSizes(p secset.Pointer) (madeAt time.Time, parts int, bytes, rows int64) {
	madeAt, err := time.Parse(secset.TimeFormat, p.MadeAt)
	if err != nil {
		madeAt = time.Time{}
	}
	for _, ref := range p.Parts {
		bytes, rows = bytes+ref.Bytes, rows+ref.Rows
	}
	return madeAt.UTC(), len(p.Parts), bytes, rows
}

// SecurityHeld reads a pointer's text that a target was last left holding: when its set was made
// and its parts and their bytes. No text, or one that does not parse, gives zeros.
func SecurityHeld(raw string) (madeAt time.Time, parts int, bytes int64) {
	if raw == "" {
		return time.Time{}, 0, 0
	}
	p, err := secset.ParsePointer([]byte(raw))
	if err != nil {
		return time.Time{}, 0, 0
	}
	madeAt, parts, bytes, _ = pointerSizes(p)
	return madeAt, parts, bytes
}
