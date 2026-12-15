package catalog

import (
	"context"
	"fmt"

	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// securityBeforeRead is a test seam, nil in production: called just before a make reads the
// set's rows.
var securityBeforeRead func()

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
// anywhere before leaves the stored set and its parts as they were (a part kept by a make that
// failed and named by no pointer goes with the next save).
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
			return err
		}
		parts = append(parts, ref)
		if securityAfterPart != nil {
			return securityAfterPart(len(parts))
		}
		return nil
	}
	read, err := s.st.ReadSecuritySet(ctx, namekey.Version, func(r secset.Row) error {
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
		return false, "", err
	}
	if read.NotReady != "" { // the lists moved between the two reads
		return false, read.NotReady, nil
	}
	if w != nil {
		if err := finish(); err != nil {
			return false, "", err
		}
	}
	if err := l.Held(ctx); err != nil {
		return false, "", fmt.Errorf("security set: the make's lock: %w", err)
	}
	now := s.clock()
	p := secset.Pointer{Format: secset.Format, MadeAt: now.UTC().Format(secset.TimeFormat), Feeds: read.Feeds,
		NamesBuiltAt: read.NamesBuiltAt, Parts: parts}
	raw, err := p.Marshal()
	if err != nil {
		return false, "", err
	}
	if err := s.st.SaveSecuritySet(ctx, string(raw), p, read, now); err != nil {
		return false, "", err
	}
	return true, "", nil
}

// securityMakeNeeded says whether the stored set must be made again for the inputs in. A stored
// set that cannot be read is logged and made again.
func (s *Service) securityMakeNeeded(ctx context.Context, in store.SecSetInputs) (bool, error) {
	set, ok, err := s.st.SecuritySet(ctx)
	if err != nil {
		s.logf("security set: %v; it is made again", err)
		return true, nil
	}
	return !ok || set.Maker != secset.Maker || !set.Pointer.SameInputs(secset.Pointer{Feeds: in.Feeds, NamesBuiltAt: in.NamesBuiltAt}), nil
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
