package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
	"github.com/pulsarpoint/pulsarcatalog/internal/nuclei"
)

// NucleiArchive is the newest archive of a source, without its bytes (NucleiArchiveData).
// SHA256 is of the archive's bytes; ListSHA256 of the list of (path, file sha256) it holds.
type NucleiArchive struct {
	SourceID   int32
	SHA256     string
	ListSHA256 string
	Bytes      int64
	Templates  int
	MadeAt     time.Time
}

// TryLockNucleiMake takes the session lock of making the archives without waiting: taken is
// false when another make holds it. See TryLockSchedule.
func (s *Store) TryLockNucleiMake(ctx context.Context) (l *SessionLock, taken bool, err error) {
	return s.lockSession(ctx, lockNucleiMake, true)
}

// LockNucleiMake waits for the session lock of making the archives (a template push makes
// what is pending, and reads what it pushes, while it holds it); the wait ends with ctx.
func (s *Store) LockNucleiMake(ctx context.Context) (*SessionLock, error) {
	l, _, err := s.lockSession(ctx, lockNucleiMake, false)
	return l, err
}

// NucleiPublish is what a template push builds its pointer from, read in one view of the
// database: the decisions' revision, whether a change waits to be made (the archives are then
// not those of the revision), the sources in id order and the archive of each source that has
// one.
type NucleiPublish struct {
	Revision int64
	Pending  bool
	Sources  []NucleiSource
	Archives map[int32]NucleiArchive
}

// NucleiPublishView reads a NucleiPublish in one read-only transaction: a decision or an import
// that commits meanwhile is wholly in or wholly out.
func (s *Store) NucleiPublishView(ctx context.Context) (NucleiPublish, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return NucleiPublish{}, db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	st, err := q.NucleiPublishState(ctx)
	if err != nil {
		return NucleiPublish{}, db.CleanError(err)
	}
	sources, err := nucleiSourcesWith(ctx, q)
	if err != nil {
		return NucleiPublish{}, err
	}
	rows, err := q.ListNucleiArchives(ctx)
	if err != nil {
		return NucleiPublish{}, db.CleanError(err)
	}
	v := NucleiPublish{Revision: st.Revision, Pending: st.Pending, Sources: sources, Archives: make(map[int32]NucleiArchive, len(rows))}
	for _, r := range rows {
		v.Archives[r.SourceID] = NucleiArchive{SourceID: r.SourceID, SHA256: r.Sha256, ListSHA256: r.ListSha256, Bytes: r.Bytes,
			Templates: int(r.Templates), MadeAt: r.MadeAt}
	}
	return v, db.CleanError(tx.Commit())
}

// NucleiSetFiles delivers, in path order (byte order), what the archive of source sourceID
// holds: the templates in state published; the helper files those templates name (a folder
// named gives every file under it); the licence files; and NoticeName with the licence note
// (a newline added when it lacks one) when the note is not empty. Nothing else. A path that
// would come twice comes once: a template, then a helper file, then the notice, then a licence
// file. templates is how many templates were delivered. The bytes are read in one statement,
// one view of the database, so an import that commits meanwhile is wholly in or wholly out.
// The content handed to each is not copied again: it may be kept, and is not to be changed. A source with no data delivers nothing.
// The statement's rows are all in memory before the first is handed on: measured 2026-12-14, a
// make and push of WordPress (95,453 templates, an archive of 14,927,266 bytes) took 11 s and
// raised the service's memory from 180 to 350 MB; official about 2 s (its first archive 12,189
// files, 5,730,392 bytes, memory 140 to 198 MB; with a licence note and one template fewer
// 12,189 files, 5,730,011 bytes, pushed in 1.8 s).
func (s *Store) NucleiSetFiles(ctx context.Context, sourceID int32, each func(path string, content []byte) error) (templates int, err error) {
	rows, err := s.q.NucleiSetEntries(ctx, dbq.NucleiSetEntriesParams{SourceID: sourceID, NoticeName: nuclei.NoticeName})
	if err != nil {
		return 0, db.CleanError(err)
	}
	for i := range rows {
		r := &rows[i]
		if !r.HasContent {
			return 0, fmt.Errorf("nuclei source %d: the template %s has no stored content", sourceID, r.Path)
		}
		if err := each(r.Path, r.Content); err != nil {
			return templates, err
		}
		if r.Rank == 1 {
			templates++
		}
	}
	return templates, nil
}

// NucleiArchives lists the archive of each source that has one, in source order.
func (s *Store) NucleiArchives(ctx context.Context) ([]NucleiArchive, error) {
	rows, err := s.q.ListNucleiArchives(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make([]NucleiArchive, len(rows))
	for i, r := range rows {
		out[i] = NucleiArchive{SourceID: r.SourceID, SHA256: r.Sha256, ListSHA256: r.ListSha256, Bytes: r.Bytes, Templates: int(r.Templates), MadeAt: r.MadeAt}
	}
	return out, nil
}

// NucleiArchiveData reads the bytes of a source's archive; ok is false when it has none.
func (s *Store) NucleiArchiveData(ctx context.Context, sourceID int32) (data []byte, ok bool, err error) {
	data, err = s.q.GetNucleiArchiveData(ctx, sourceID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	return data, true, nil
}

// NucleiCounters reads, in one statement, the revision (raised by a decision, a change of a
// source and a source added or removed) and the count of applied imports: what an archive is
// made under.
func (s *Store) NucleiCounters(ctx context.Context) (revision, imports int64, err error) {
	r, err := s.q.NucleiCounters(ctx)
	if err != nil {
		return 0, 0, db.CleanError(err)
	}
	return r.Revision, r.Imports, nil
}

// SaveNucleiArchive keeps data as the archive of a.SourceID, in place of the one before, under
// lockNuclei and only when the revision and the imports count are still the ones the archive
// was read under (NucleiCounters, read before the source's row and files) and the source is
// there with publishing on: an archive row is only ever stored for the decisions and imports it
// was read under. saved is false, with no error, when it was refused.
func (s *Store) SaveNucleiArchive(ctx context.Context, a NucleiArchive, data []byte, revision, imports int64) (saved bool, err error) {
	err = s.inNucleiTx(ctx, func(q *dbq.Queries) error {
		n, err := q.SaveNucleiArchive(ctx, dbq.SaveNucleiArchiveParams{SourceID: a.SourceID, Sha256: a.SHA256, Bytes: a.Bytes,
			ListSha256: a.ListSHA256, Templates: int32(a.Templates), Data: data, MadeAt: a.MadeAt.UTC().Truncate(time.Millisecond),
			Revision: revision, Imports: imports})
		saved = n > 0
		return db.CleanError(err)
	})
	return saved, err
}

// RemoveNucleiArchive deletes a source's archive; gone says whether there was one.
func (s *Store) RemoveNucleiArchive(ctx context.Context, sourceID int32) (gone bool, err error) {
	err = s.inNucleiTx(ctx, func(q *dbq.Queries) error {
		n, err := q.DeleteNucleiArchive(ctx, sourceID)
		gone = n > 0
		return db.CleanError(err)
	})
	return gone, err
}

// NucleiMakeState reads, in one statement, the counters a make makes under and whether a change
// waits to be made. A make reads it before anything else and hands the counters to
// ClearNucleiPending when it has made every archive.
func (s *Store) NucleiMakeState(ctx context.Context) (revision, imports int64, pending bool, err error) {
	r, err := s.q.NucleiMakeState(ctx)
	if err != nil {
		return 0, 0, false, db.CleanError(err)
	}
	return r.Revision, r.Imports, r.Pending, nil
}

// ClearNucleiPending says that the archives are made, under lockNuclei, and only when the
// revision and the imports count are still revision and imports (NucleiMakeState, read when the
// make started): a decision, a change of a source or an import since then moved one of them,
// and its make waits. cleared is false then. Nothing else clears pending, and nothing sets it
// back: a make cut off before this leaves it set.
func (s *Store) ClearNucleiPending(ctx context.Context, revision, imports int64) (cleared bool, err error) {
	err = s.inNucleiTx(ctx, func(q *dbq.Queries) error {
		n, err := q.ClearNucleiPending(ctx, dbq.ClearNucleiPendingParams{Revision: revision, Imports: imports})
		cleared = n > 0
		return db.CleanError(err)
	})
	return cleared, err
}
