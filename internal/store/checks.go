package store

import (
	"context"
	"encoding/json"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// CheckKind is one of the three kinds of thing a location takes.
type CheckKind string

const (
	CheckCatalogue CheckKind = "catalogue"
	CheckTemplates CheckKind = "templates"
	CheckSecurity  CheckKind = "security"
)

// CheckFound is what a check found of a kind's pointer.
type CheckFound string

const (
	FoundPointer    CheckFound = "pointer"    // a pointer, read
	FoundNone       CheckFound = "none"       // no pointer in the bucket
	FoundUnreadable CheckFound = "unreadable" // an object that is not this kind's pointer
	FoundError      CheckFound = "error"      // the check could not read
)

// maxCheckPointer bounds the pointer text kept in a check.
const maxCheckPointer = 1 << 20

// TargetCheck is the last check of one kind of one location. Pointer is the text read, when
// Found is FoundPointer or FoundUnreadable (clipped to 1 MiB). Files is how many files the
// pointer names this database could compare, Missing how many of those were absent or of
// another size.
type TargetCheck struct {
	TargetID       int32
	Kind           CheckKind
	CheckedAt      time.Time
	Found          CheckFound
	Pointer        string
	Files, Missing int
	Error          string
}

func clipText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && !validTail(s) {
		s = s[:len(s)-1]
	}
	return s
}

// validTail reports whether s does not end in a cut UTF-8 sequence (and holds no NUL, which
// text columns refuse, so those are checked by the caller's text only).
func validTail(s string) bool {
	for i := len(s) - 1; i >= 0 && i >= len(s)-4; i-- {
		c := s[i]
		if c < 0x80 {
			return true
		}
		if c >= 0xC0 {
			need := 2
			if c >= 0xF0 {
				need = 4
			} else if c >= 0xE0 {
				need = 3
			}
			return len(s)-i >= need
		}
	}
	return true
}

// SaveTargetCheck records check c of target t, replacing the last of its kind, unless the
// location is no longer where t says (id, endpoint, bucket, prefix): then recorded is false and
// nothing is written. It is written even when ctx has ended.
func (s *Store) SaveTargetCheck(ctx context.Context, t PublishTarget, c TargetCheck) (recorded bool, err error) {
	n, err := s.q.SaveTargetCheck(context.WithoutCancel(ctx), dbq.SaveTargetCheckParams{
		ID: t.ID, EndpointKey: config.EndpointKey(t.Endpoint), Bucket: t.Bucket, Prefix: t.Prefix,
		Kind: string(c.Kind), CheckedAt: c.CheckedAt.UTC().Truncate(time.Millisecond), Found: string(c.Found),
		Pointer: clipText(c.Pointer, maxCheckPointer), Files: int32(c.Files), Missing: int32(c.Missing), Error: c.Error})
	return n > 0, db.CleanError(err)
}

// TargetChecks reads the checks of the locations ids, by location and kind.
func (s *Store) TargetChecks(ctx context.Context, ids []int32) (map[int32]map[CheckKind]TargetCheck, error) {
	out := map[int32]map[CheckKind]TargetCheck{}
	if len(ids) == 0 {
		return out, nil
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.TargetChecks(ctx, list)
	if err != nil {
		return nil, db.CleanError(err)
	}
	for _, r := range rows {
		if out[r.TargetID] == nil {
			out[r.TargetID] = map[CheckKind]TargetCheck{}
		}
		out[r.TargetID][CheckKind(r.Kind)] = TargetCheck{TargetID: r.TargetID, Kind: CheckKind(r.Kind), CheckedAt: r.CheckedAt,
			Found: CheckFound(r.Found), Pointer: r.Pointer, Files: int(r.Files), Missing: int(r.Missing), Error: r.Error}
	}
	return out, nil
}

// TargetsToCheck lists the locations with a kind never checked or checked before the given time.
func (s *Store) TargetsToCheck(ctx context.Context, before time.Time) ([]int32, error) {
	ids, err := s.q.TargetsToCheck(ctx, before.UTC())
	return ids, db.CleanError(err)
}

// DeleteAllTargetChecks deletes every check of every location: a restore calls it on the restored
// database before it is swapped in, so each kind reads "not checked yet" until the next tick.
func (s *Store) DeleteAllTargetChecks(ctx context.Context) error {
	return db.CleanError(s.q.DeleteAllTargetChecks(ctx))
}
