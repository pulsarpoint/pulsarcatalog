package store

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// lockPushTargets is the high half of a target's push lock: the session advisory lock
// (lockPushTargets << 32) | id, so pg_locks shows it as classid 7050221, objid the target's
// id (an INTEGER), objsubid 1. It is none of the other keys (lockCatalogue, lockPublish, the
// schedules', the migration lock), which all have a high half of 0.
const lockPushTargets = 7050221

func lockPushTarget(id int32) int64 { return lockPushTargets<<32 | int64(uint32(id)) }

// lockSecurityPushes is the high half of a target's security push lock, in the same form:
// lockSecurityPushes<<32 | id. It is neither the catalogue's nor the templates' push lock.
const lockSecurityPushes = 7050247

// PublishTarget is a row of publish_targets. AccessKey and SecretKey are the sealed values
// (internal/secret); on an edit, nil keeps the stored one. Enabled, Nuclei and Security are the
// location's three switches (SwitchPublishTarget): the catalogue is pushed where Enabled, the
// templates where Nuclei, the security data where Security, each by itself. Running, NucleiRunning and
// SecurityRunning are set by PublishTargets only: the target's push lock, its template push lock
// or its security push lock is held.
type PublishTarget struct {
	ID                                     int32
	Name, Endpoint, Region, Bucket, Prefix string
	AccessKey, SecretKey                   []byte
	Enabled                                bool
	PushedVersion                          int64     // 0: none
	PushedAt                               time.Time // zero: never
	LastError                              string
	UpdatedBy                              string
	UpdatedAt                              time.Time
	Running                                bool

	// The Nuclei templates: Nuclei says the target takes them. NucleiRevision and NucleiPointer
	// are the decisions' revision and the pointer's text it was last found or left holding,
	// NucleiPushedAt when that pointer was written. NucleiAhead is the revision of a pointer
	// found above the database's (0: none): nothing is pushed until "Publish anyway".
	// NucleiCleanupFailed counts the old archives the last cleanup could not delete.
	// NucleiFloor, when HasNucleiFloor, is the decisions' revision a restore left the database
	// at: a pointer above it is handled as ahead until a push writes the pointer or "Publish
	// anyway" clears it (SetNucleiFloors).
	Nuclei              bool
	NucleiRevision      int64
	NucleiPointer       string
	NucleiPushedAt      time.Time // zero: never
	NucleiError         string
	NucleiAhead         int64
	NucleiCleanupFailed int
	NucleiRunning       bool
	NucleiFloor         int64
	HasNucleiFloor      bool

	// The security set: Security says the target takes it. SecurityPointer is the pointer's text
	// it was last left holding, SecurityPushedAt when that text was written to it,
	// SecurityVerifiedAt when a listing last showed every part of it there (zero: never).
	// SecurityCleanupFailed counts the old parts the last cleanup could not delete. All but the
	// switch are cleared when the target moves to another place.
	Security              bool
	SecurityPointer       string
	SecurityPushedAt      time.Time // zero: never
	SecurityError         string
	SecurityCleanupFailed int
	SecurityVerifiedAt    time.Time // zero: never
	SecurityRunning       bool
}

// The refusals of a save that are the person's to fix.
var (
	ErrTargetNameUsed  = errors.New("a target has this name already")
	ErrTargetPlaceUsed = errors.New("a target names this endpoint, bucket and prefix already")
)

// targetSaveError turns a unique violation of publish_targets into its refusal.
func targetSaveError(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "23505" {
		switch pe.ConstraintName {
		case "publish_targets_name_key":
			return ErrTargetNameUsed
		case "publish_targets_place":
			return ErrTargetPlaceUsed
		}
	}
	return db.CleanError(err)
}

// InsertPublishTarget adds a target and returns its id, with all three switches off (t's are not
// read); ErrTargetNameUsed or ErrTargetPlaceUsed when another has its name or its place.
func (s *Store) InsertPublishTarget(ctx context.Context, t PublishTarget) (int32, error) {
	id, err := s.q.InsertPublishTarget(ctx, dbq.InsertPublishTargetParams{Name: t.Name, Endpoint: t.Endpoint,
		EndpointKey: config.EndpointKey(t.Endpoint), Region: t.Region,
		Bucket: t.Bucket, Prefix: t.Prefix, AccessKey: t.AccessKey, SecretKey: t.SecretKey,
		UpdatedBy: t.UpdatedBy, UpdatedAt: t.UpdatedAt.UTC().Truncate(time.Millisecond)})
	if err != nil {
		return 0, targetSaveError(err)
	}
	return id, nil
}

// UpdatePublishTarget saves an edit of target t.ID: a nil key keeps the stored one, and a
// target moved to another place (endpoint, bucket or prefix) starts with no version pushed, no
// icon object recorded and nothing of the templates or the security set recorded (no pointer,
// time, error, ahead mark or count): the new place holds nothing. No switch is changed (t's are
// not read; SwitchPublishTarget changes them). ErrNotFound when there is no such target;
// ErrTargetNameUsed or ErrTargetPlaceUsed as for an insert.
//
// The target's row is locked first: a push's record of an icon (TargetIconPushed, which reads
// the row FOR SHARE) either commits before the lock, and is then cleared here, or waits for the
// edit and finds the target moved.
func (s *Store) UpdatePublishTarget(ctx context.Context, t PublishTarget) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return db.CleanError(err)
	}
	defer tx.Rollback()
	q := s.q.WithTx(tx)
	key := config.EndpointKey(t.Endpoint)
	old, err := q.LockPublishTargetPlace(ctx, t.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return db.CleanError(err)
	}
	n, err := q.UpdatePublishTarget(ctx, dbq.UpdatePublishTargetParams{ID: t.ID, Name: t.Name, Endpoint: t.Endpoint,
		EndpointKey: key, Region: t.Region,
		Bucket: t.Bucket, Prefix: t.Prefix, AccessKey: t.AccessKey, SecretKey: t.SecretKey,
		UpdatedBy: t.UpdatedBy, UpdatedAt: t.UpdatedAt.UTC().Truncate(time.Millisecond)})
	if err != nil {
		return targetSaveError(err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if old.EndpointKey != key || old.Bucket != t.Bucket || old.Prefix != t.Prefix {
		if err := q.ClearTargetIcons(ctx, t.ID); err != nil {
			return db.CleanError(err)
		}
	}
	return targetSaveError(tx.Commit())
}

// TargetKind is one of the three things a location is pushed: its switch is a column of the row.
type TargetKind string

// The kinds' names, as the API and the pages say them.
const (
	KindCatalogue TargetKind = "catalogue" // the catalogue: the column enabled
	KindNuclei    TargetKind = "nuclei"    // the Nuclei templates: the column nuclei
	KindSecurity  TargetKind = "security"  // the security data: the column security
)

// SwitchPublishTarget switches one kind of target id on or off, in one statement that changes
// that kind's column (and updated_by and updated_at) and no other, and returns the value it had
// (was). Switches of two kinds of one target do not overwrite each other. Nothing in a bucket and
// no state column is touched. ErrNotFound when there is no such target; an error for a kind that
// is none of the three.
func (s *Store) SwitchPublishTarget(ctx context.Context, id int32, kind TargetKind, on bool, by string, now time.Time) (was bool, err error) {
	at := now.UTC().Truncate(time.Millisecond)
	switch kind {
	case KindCatalogue:
		was, err = s.q.SwitchTargetCatalogue(ctx, dbq.SwitchTargetCatalogueParams{ID: id, Switched: on, UpdatedBy: by, UpdatedAt: at})
	case KindNuclei:
		was, err = s.q.SwitchTargetNuclei(ctx, dbq.SwitchTargetNucleiParams{ID: id, Switched: on, UpdatedBy: by, UpdatedAt: at})
	case KindSecurity:
		was, err = s.q.SwitchTargetSecurity(ctx, dbq.SwitchTargetSecurityParams{ID: id, Switched: on, UpdatedBy: by, UpdatedAt: at})
	default:
		return false, errors.New("not a kind of target: " + string(kind))
	}
	if errors.Is(err, sql.ErrNoRows) {
		return false, ErrNotFound
	}
	if err != nil {
		return false, db.CleanError(err)
	}
	return was, nil
}

// DeletePublishTarget removes a target from the list (nothing in its bucket is touched);
// ErrNotFound when there is none.
func (s *Store) DeletePublishTarget(ctx context.Context, id int32) error {
	n, err := s.q.DeletePublishTarget(ctx, id)
	if err != nil {
		return db.CleanError(err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func targetFrom(r dbq.PublishTarget) PublishTarget {
	return PublishTarget{ID: r.ID, Name: r.Name, Endpoint: r.Endpoint, Region: r.Region, Bucket: r.Bucket, Prefix: r.Prefix,
		AccessKey: r.AccessKey, SecretKey: r.SecretKey, Enabled: r.Enabled, PushedVersion: r.PushedVersion, PushedAt: r.PushedAt.Time,
		LastError: r.LastError, UpdatedBy: r.UpdatedBy, UpdatedAt: r.UpdatedAt,
		Nuclei: r.Nuclei, NucleiRevision: r.NucleiRevision, NucleiPointer: r.NucleiPointer, NucleiPushedAt: r.NucleiPushedAt.Time,
		NucleiError: r.NucleiError, NucleiAhead: r.NucleiAhead, NucleiCleanupFailed: int(r.NucleiCleanupFailed),
		NucleiFloor: r.NucleiFloor.Int64, HasNucleiFloor: r.NucleiFloor.Valid,
		Security: r.Security, SecurityPointer: r.SecurityPointer, SecurityPushedAt: r.SecurityPushedAt.Time, SecurityError: r.SecurityError,
		SecurityCleanupFailed: int(r.SecurityCleanupFailed), SecurityVerifiedAt: r.SecurityVerifiedAt.Time}
}

// PublishTarget reads one target; ErrNotFound when there is none.
func (s *Store) PublishTarget(ctx context.Context, id int32) (PublishTarget, error) {
	r, err := s.q.PublishTarget(ctx, id)
	if errors.Is(err, sql.ErrNoRows) {
		return PublishTarget{}, ErrNotFound
	}
	if err != nil {
		return PublishTarget{}, db.CleanError(err)
	}
	return targetFrom(r), nil
}

// PublishTargets reads one page of the targets by name, each with whether its push, its
// template push and its security push run (their locks are held by some session of this
// database), and whether another page follows.
func (s *Store) PublishTargets(ctx context.Context, page int64) ([]PublishTarget, bool, error) {
	page = Page(page)
	rows, err := s.q.PublishTargetsPage(ctx, dbq.PublishTargetsPageParams{Limit: PageSize + 1, Offset: int32((page - 1) * PageSize)})
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	running, err := s.pushesRunning(ctx, lockPushTargets)
	if err != nil {
		return nil, false, err
	}
	nuclei, err := s.pushesRunning(ctx, lockNucleiPushes)
	if err != nil {
		return nil, false, err
	}
	sec, err := s.pushesRunning(ctx, lockSecurityPushes)
	if err != nil {
		return nil, false, err
	}
	out := make([]PublishTarget, len(rows))
	for i, r := range rows {
		out[i] = targetFrom(r)
		out[i].Running, out[i].NucleiRunning, out[i].SecurityRunning = running[r.ID], nuclei[r.ID], sec[r.ID]
	}
	return out, more, nil
}

// pushesRunning reads the ids whose lock of the class (lockPushTargets, lockNucleiPushes,
// lockSecurityPushes) is held in this database.
func (s *Store) pushesRunning(ctx context.Context, class int64) (map[int32]bool, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT objid::bigint FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
		AND classid::bigint = $1 AND objsubid = 1`, class)
	if err != nil {
		return nil, db.CleanError(err)
	}
	defer rows.Close()
	m := map[int32]bool{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, db.CleanError(err)
		}
		m[int32(id)] = true
	}
	return m, db.CleanError(rows.Err())
}

// CountPublishTargets counts the targets.
func (s *Store) CountPublishTargets(ctx context.Context) (int64, error) {
	n, err := s.q.CountPublishTargets(ctx)
	return n, db.CleanError(err)
}

// TargetRef is a target a push is for: its id, its name and the version it holds.
type TargetRef struct {
	ID            int32
	Name          string
	PushedVersion int64
}

// EnabledPublishTargets reads every target whose catalogue is on, by name. The pushes run one per
// target, so the whole list is read (it is the list of buckets set up in the admin).
func (s *Store) EnabledPublishTargets(ctx context.Context) ([]TargetRef, error) {
	rows, err := s.q.EnabledPublishTargets(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make([]TargetRef, len(rows))
	for i, r := range rows {
		out[i] = TargetRef{ID: r.ID, Name: r.Name, PushedVersion: r.PushedVersion}
	}
	return out, nil
}

// PublishTargetPushed records that target t holds version v (pushed_at moves only when v is
// new to it) and clears its last error; recorded is false when the target is no longer where t
// says (an edit moved it while it was pushed) or is gone.
func (s *Store) PublishTargetPushed(ctx context.Context, t PublishTarget, v int64, at time.Time) (recorded bool, err error) {
	n, err := s.q.PublishTargetPushed(ctx, dbq.PublishTargetPushedParams{ID: t.ID, EndpointKey: config.EndpointKey(t.Endpoint), Bucket: t.Bucket, Prefix: t.Prefix,
		Version: v, At: sql.NullTime{Time: at.UTC().Truncate(time.Millisecond), Valid: true}})
	return n > 0, db.CleanError(err)
}

// PublishTargetFailed records a push's failure on target t, even when ctx has ended, unless
// the target is no longer where t says. The text names no endpoint, bucket or key.
func (s *Store) PublishTargetFailed(ctx context.Context, t PublishTarget, lastError string) (recorded bool, err error) {
	n, err := s.q.PublishTargetFailed(context.WithoutCancel(ctx), dbq.PublishTargetFailedParams{ID: t.ID, EndpointKey: config.EndpointKey(t.Endpoint),
		Bucket: t.Bucket, Prefix: t.Prefix, LastError: lastError})
	return n > 0, db.CleanError(err)
}

// NotePublishTarget sets target id's last error to note; changed is false when it was that
// already (the note is then not logged again).
func (s *Store) NotePublishTarget(ctx context.Context, id int32, note string) (changed bool, err error) {
	n, err := s.q.NotePublishTarget(ctx, dbq.NotePublishTargetParams{ID: id, LastError: note})
	return n > 0, db.CleanError(err)
}

// LockPushTarget waits for target id's push lock (a first check waits for a push of the
// target that runs, then reads the target itself); the wait ends with ctx.
func (s *Store) LockPushTarget(ctx context.Context, id int32) (*SessionLock, error) {
	l, _, err := s.lockSession(ctx, lockPushTarget(id), false)
	return l, err
}

// TryLockPushTarget takes the target's push lock without waiting: taken is false when a push
// of that target runs (in this process or another).
func (s *Store) TryLockPushTarget(ctx context.Context, id int32) (l *SessionLock, taken bool, err error) {
	return s.lockSession(ctx, lockPushTarget(id), true)
}

// TryLockNucleiPush takes the target's template push lock without waiting: taken is false when
// a template push of that target runs (in this process or another). It is not the target's
// push lock: the catalogue's push and the templates' never wait for each other.
func (s *Store) TryLockNucleiPush(ctx context.Context, id int32) (l *SessionLock, taken bool, err error) {
	return s.lockSession(ctx, lockNucleiPushes<<32|int64(uint32(id)), true)
}

// SetNucleiFloors sets the decisions' revision of now as the floor of every target, on or off,
// taking the templates or not. A restore calls it on the restored database before it is swapped
// in (nothing else writes to it then): a target may hold a pointer of decisions made after the
// backup, which the restored database does not have, and a push of a revision raised past that
// pointer by later decisions would write over them. While a target's floor is set, a pointer
// above it is handled as ahead.
func (s *Store) SetNucleiFloors(ctx context.Context) error {
	return db.CleanError(s.q.SetNucleiFloors(ctx))
}

// NucleiTargets reads every target that takes the templates (its Nuclei switch is on), by name,
// whatever its catalogue's switch says.
func (s *Store) NucleiTargets(ctx context.Context) ([]TargetRef, error) {
	rows, err := s.q.NucleiTargets(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make([]TargetRef, len(rows))
	for i, r := range rows {
		out[i] = TargetRef{ID: r.ID, Name: r.Name}
	}
	return out, nil
}

// NucleiTargetPushed records that target t holds pointer (its text as written) at the
// decisions' revision, with the count of old archives its cleanup could not delete, and clears
// its template error; nuclei_pushed_at moves to at only when the pointer is new to it. recorded
// is false when the target is no longer where t says (an edit moved it) or is gone.
func (s *Store) NucleiTargetPushed(ctx context.Context, t PublishTarget, revision int64, pointer string, cleanupFailed int, at time.Time) (bool, error) {
	n, err := s.q.NucleiTargetPushed(ctx, dbq.NucleiTargetPushedParams{ID: t.ID, EndpointKey: config.EndpointKey(t.Endpoint), Bucket: t.Bucket,
		Prefix: t.Prefix, Revision: revision, Pointer: pointer, CleanupFailed: int32(cleanupFailed),
		At: sql.NullTime{Time: at.UTC().Truncate(time.Millisecond), Valid: true}})
	return n > 0, db.CleanError(err)
}

// NucleiTargetFailed records a template push's failure on target t, even when ctx has ended,
// unless the target is no longer where t says. The text names no endpoint, bucket or key. The
// catalogue's last error is not touched.
func (s *Store) NucleiTargetFailed(ctx context.Context, t PublishTarget, lastError string) (bool, error) {
	n, err := s.q.NucleiTargetFailed(context.WithoutCancel(ctx), dbq.NucleiTargetFailedParams{ID: t.ID, EndpointKey: config.EndpointKey(t.Endpoint),
		Bucket: t.Bucket, Prefix: t.Prefix, NucleiError: lastError})
	return n > 0, db.CleanError(err)
}

// NucleiTargetAhead marks target t as holding the decisions' revision, above the database's:
// its templates are not pushed until PublishNucleiAnyway. Nothing is marked when the target is
// no longer where t says, or when the database's revision is no longer below revision.
func (s *Store) NucleiTargetAhead(ctx context.Context, t PublishTarget, revision int64) (bool, error) {
	n, err := s.q.NucleiTargetAhead(context.WithoutCancel(ctx), dbq.NucleiTargetAheadParams{ID: t.ID, EndpointKey: config.EndpointKey(t.Endpoint),
		Bucket: t.Bucket, Prefix: t.Prefix, Revision: revision})
	return n > 0, db.CleanError(err)
}

// ErrNucleiNotAhead is PublishNucleiAnyway's refusal of a target that is not marked ahead.
var ErrNucleiNotAhead = errors.New("this target does not hold newer decisions than this database")

// PublishNucleiAnyway raises the decisions' revision above the one target id was found holding
// (never lowering it), clears the target's ahead mark and sets the archives to be made, in one
// transaction under lockNuclei. ahead is the target's revision, revision the database's now.
// ErrNotFound when there is no such target; ErrNucleiNotAhead when it is not marked.
func (s *Store) PublishNucleiAnyway(ctx context.Context, id int32) (ahead, revision int64, err error) {
	err = s.inNucleiTx(ctx, func(q *dbq.Queries) error {
		var err error
		ahead, err = q.LockNucleiTargetAhead(ctx, id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return db.CleanError(err)
		}
		if ahead == 0 {
			return ErrNucleiNotAhead
		}
		if revision, err = q.RaiseNucleiRevisionAbove(ctx, ahead); err != nil {
			return db.CleanError(err)
		}
		return db.CleanError(q.ClearNucleiTargetAhead(ctx, id))
	})
	return ahead, revision, err
}

// TryLockSecurityPush takes the target's security push lock without waiting: taken is false when
// a security push of that target runs (in this process or another). It is neither the target's
// push lock nor its template push lock: the three pushes never wait for each other.
func (s *Store) TryLockSecurityPush(ctx context.Context, id int32) (l *SessionLock, taken bool, err error) {
	return s.lockSession(ctx, lockSecurityPushes<<32|int64(uint32(id)), true)
}

// SecurityTargets reads every target that takes the security set (its Security switch is on), by
// name, whatever its catalogue's switch says.
func (s *Store) SecurityTargets(ctx context.Context) ([]TargetRef, error) {
	rows, err := s.q.SecurityTargets(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := make([]TargetRef, len(rows))
	for i, r := range rows {
		out[i] = TargetRef{ID: r.ID, Name: r.Name}
	}
	return out, nil
}

// SecurityTargetPushed records that target t holds the security pointer (its text), with the
// count of old parts its cleanup could not delete, and clears its security error;
// security_pushed_at moves to at only when the text is new to it, security_verified_at only when
// verified (this push listed the target's parts and every part of pointer was there after it).
// recorded is false when the target is no longer where t says (an edit moved it) or is gone. The
// catalogue's and the templates' state are not touched.
func (s *Store) SecurityTargetPushed(ctx context.Context, t PublishTarget, pointer string, cleanupFailed int, verified bool, at time.Time) (bool, error) {
	n, err := s.q.SecurityTargetPushed(ctx, dbq.SecurityTargetPushedParams{ID: t.ID, EndpointKey: config.EndpointKey(t.Endpoint), Bucket: t.Bucket,
		Prefix: t.Prefix, Pointer: pointer, CleanupFailed: int32(cleanupFailed), Verified: verified,
		At: sql.NullTime{Time: at.UTC().Truncate(time.Millisecond), Valid: true}})
	return n > 0, db.CleanError(err)
}

// SecurityTargetFailed records a security push's failure on target t, even when ctx has ended,
// unless the target is no longer where t says. The text names no endpoint, bucket or key. The
// catalogue's and the templates' errors are not touched.
func (s *Store) SecurityTargetFailed(ctx context.Context, t PublishTarget, lastError string) (bool, error) {
	n, err := s.q.SecurityTargetFailed(context.WithoutCancel(ctx), dbq.SecurityTargetFailedParams{ID: t.ID, EndpointKey: config.EndpointKey(t.Endpoint),
		Bucket: t.Bucket, Prefix: t.Prefix, SecurityError: lastError})
	return n > 0, db.CleanError(err)
}
