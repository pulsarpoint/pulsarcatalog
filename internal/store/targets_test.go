package store_test

import (
	"bytes"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

var targetAt = time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

func target(name, endpoint, bucket, prefix string) store.PublishTarget {
	return store.PublishTarget{Name: name, Endpoint: endpoint, Region: "auto", Bucket: bucket, Prefix: prefix,
		AccessKey: []byte("sealed-a-" + name), SecretKey: []byte("sealed-s-" + name), UpdatedBy: "owner", UpdatedAt: targetAt}
}

func TestPublishTargetsAreAddedEditedAndRemoved(t *testing.T) {
	st, d := newStoreAndDB(t)
	ctx := t.Context()
	id, err := st.InsertPublishTarget(ctx, target("r2", "https://r2.example", "catalog", ""))
	if err != nil {
		t.Fatal(err)
	}
	if g, err := st.PublishTarget(ctx, id); err != nil || g.Enabled || g.Nuclei || g.Security {
		t.Fatalf("a new location has all three switches off: %+v %v", g, err)
	}
	if _, err := st.InsertPublishTarget(ctx, target("r2", "https://other.example", "x", "")); !errors.Is(err, store.ErrTargetNameUsed) {
		t.Fatalf("the same name again: %v", err)
	}
	// the same place: endpoint without case, bucket, prefix
	for _, ep := range []string{"HTTPS://R2.example", "https://r2.example:443", "http://r2.example"} {
		if _, err := st.InsertPublishTarget(ctx, target("r2b", ep, "catalog", "")); !errors.Is(err, store.ErrTargetPlaceUsed) {
			t.Fatalf("the same place again (%s): %v", ep, err)
		}
	}
	other, err := st.InsertPublishTarget(ctx, target("r2-prefixed", "https://r2.example", "catalog", "pc"))
	if err != nil {
		t.Fatalf("another prefix of the same bucket: %v", err)
	}
	placed := target("r2", "https://r2.example", "catalog", "")
	placed.ID = id
	if ok, err := st.PublishTargetPushed(ctx, placed, 4, targetAt); err != nil || !ok {
		t.Fatal(ok, err)
	}
	for _, kind := range []store.TargetKind{store.KindCatalogue, store.KindNuclei, store.KindSecurity} {
		if _, err := st.SwitchPublishTarget(ctx, id, kind, true, "owner", targetAt); err != nil {
			t.Fatal(err)
		}
	}
	// an edit with no keys keeps the stored ones; the same place keeps the state; the switches
	// the edit carries (all off here) are not read: the three stay on
	edit := target("r2", "https://r2.example", "catalog", "")
	edit.ID, edit.AccessKey, edit.SecretKey, edit.Enabled, edit.Nuclei, edit.Security, edit.Region = id, nil, nil, false, false, false, "eu"
	if err := st.UpdatePublishTarget(ctx, edit); err != nil {
		t.Fatal(err)
	}
	got, err := st.PublishTarget(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.AccessKey, []byte("sealed-a-r2")) || !bytes.Equal(got.SecretKey, []byte("sealed-s-r2")) || !got.Enabled || !got.Nuclei || !got.Security ||
		got.Region != "eu" || got.PushedVersion != 4 || !got.PushedAt.Equal(targetAt) {
		t.Fatalf("after an edit without keys: %+v", got)
	}
	// one key given: that one changes
	edit.SecretKey = []byte("sealed-s-new")
	if err := st.UpdatePublishTarget(ctx, edit); err != nil {
		t.Fatal(err)
	}
	if got, _ = st.PublishTarget(ctx, id); !bytes.Equal(got.AccessKey, []byte("sealed-a-r2")) || !bytes.Equal(got.SecretKey, []byte("sealed-s-new")) {
		t.Fatalf("one key: %+v", got)
	}
	// moved to another bucket: nothing is pushed there yet
	if ok, err := st.PublishTargetFailed(ctx, placed, "r2: reading v1/latest.json failed (Unknown)"); err != nil || !ok {
		t.Fatal(ok, err)
	}
	edit.Bucket = "catalog-2"
	if err := st.UpdatePublishTarget(ctx, edit); err != nil {
		t.Fatal(err)
	}
	if got, _ = st.PublishTarget(ctx, id); got.PushedVersion != 0 || !got.PushedAt.IsZero() || got.LastError != "" {
		t.Fatalf("moved: %+v", got)
	}
	// the same place written another way (the scheme's own port) is the same place
	same := placed
	same.Endpoint, same.Bucket = "https://r2.example:443", "catalog-2"
	if ok, err := st.PublishTargetFailed(ctx, same, ""); err != nil || !ok {
		t.Fatalf("the same place by its key: %v %v", ok, err)
	}
	// a push that read the old place records nothing on the moved target
	if ok, err := st.PublishTargetPushed(ctx, placed, 4, targetAt); err != nil || ok {
		t.Fatalf("recorded on a moved target: %v %v", ok, err)
	}
	if ok, err := st.PublishTargetFailed(ctx, placed, "old place"); err != nil || ok {
		t.Fatalf("failure recorded on a moved target: %v %v", ok, err)
	}
	// a note is set once
	if changed, err := st.NotePublishTarget(ctx, id, "note"); err != nil || !changed {
		t.Fatal(changed, err)
	}
	if changed, err := st.NotePublishTarget(ctx, id, "note"); err != nil || changed {
		t.Fatal(changed, err)
	}
	// an edit onto another target's name or place
	edit.Name = "r2-prefixed"
	if err := st.UpdatePublishTarget(ctx, edit); !errors.Is(err, store.ErrTargetNameUsed) {
		t.Fatalf("onto another's name: %v", err)
	}
	edit.Name, edit.Bucket, edit.Prefix = "r2", "catalog", "pc"
	if err := st.UpdatePublishTarget(ctx, edit); !errors.Is(err, store.ErrTargetPlaceUsed) {
		t.Fatalf("onto another's place: %v", err)
	}
	edit.ID = 9999
	edit.Prefix = "x"
	if err := st.UpdatePublishTarget(ctx, edit); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no such target: %v", err)
	}
	if err := st.DeletePublishTarget(ctx, other); err != nil {
		t.Fatal(err)
	}
	if err := st.DeletePublishTarget(ctx, other); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("removed twice: %v", err)
	}
	var n int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM publish_targets`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("%d targets (%v)", n, err)
	}
}

func TestPublishTargetsAreListedByNameAndPaged(t *testing.T) {
	st, d := newStoreAndDB(t)
	ctx := t.Context()
	for i := store.PageSize; i >= 0; i-- { // one more than a page, added in reverse
		if _, err := st.InsertPublishTarget(ctx, target(fmt.Sprintf("t%03d", i), "https://s3.example", fmt.Sprintf("b%d", i), "")); err != nil {
			t.Fatal(err)
		}
	}
	rows, more, err := st.PublishTargets(ctx, 1)
	if err != nil || !more || len(rows) != store.PageSize || rows[0].Name != "t000" || rows[1].Name != "t001" {
		t.Fatalf("page 1: %d rows, more %v (%v)", len(rows), more, err)
	}
	rows, more, err = st.PublishTargets(ctx, 2)
	if err != nil || more || len(rows) != 1 || rows[0].Name != fmt.Sprintf("t%03d", store.PageSize) {
		t.Fatalf("page 2: %+v, more %v (%v)", rows, more, err)
	}
	if n, err := st.CountPublishTargets(ctx); err != nil || n != store.PageSize+1 {
		t.Fatalf("count %d (%v)", n, err)
	}
	// a new location is on nowhere; the catalogue's switch makes it one the catalogue is pushed to
	if enabled, err := st.EnabledPublishTargets(ctx); err != nil || len(enabled) != 0 {
		t.Fatalf("enabled before any switch: %d (%v)", len(enabled), err)
	}
	if _, err := d.ExecContext(ctx, `UPDATE publish_targets SET enabled = true`); err != nil {
		t.Fatal(err)
	}
	enabled, err := st.EnabledPublishTargets(ctx)
	if err != nil || len(enabled) != store.PageSize+1 || enabled[0].Name != "t000" {
		t.Fatalf("enabled: %d (%v)", len(enabled), err)
	}
}

// A push runs while the target's push lock is held; the list says so, for that target only.
func TestATargetsPushLockShowsAsRunning(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	a, err := st.InsertPublishTarget(ctx, target("a", "https://s3.example", "a", ""))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.InsertPublishTarget(ctx, target("b", "https://s3.example", "b", "")); err != nil {
		t.Fatal(err)
	}
	running := func() map[string]bool {
		rows, _, err := st.PublishTargets(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, r := range rows {
			m[r.Name] = r.Running
		}
		return m
	}
	if r := running(); r["a"] || r["b"] {
		t.Fatalf("before: %v", r)
	}
	l, taken, err := st.TryLockPushTarget(ctx, a)
	if err != nil || !taken {
		t.Fatalf("%v %v", taken, err)
	}
	if _, again, err := st.TryLockPushTarget(ctx, a); err != nil || again {
		t.Fatalf("taken twice: %v %v", again, err)
	}
	if r := running(); !r["a"] || r["b"] {
		t.Fatalf("while held: %v", r)
	}
	// the publish lock and a schedule's are other locks
	if pl, taken, err := st.TryLockPublish(ctx); err != nil || !taken {
		t.Fatalf("the publish lock: %v %v", taken, err)
	} else {
		pl.Release()
	}
	l.Release()
	if r := running(); r["a"] {
		t.Fatalf("after: %v", r)
	}
}

func TestThePublishedFileIsReplacedOnlyByANewerVersion(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if _, ok, err := st.PublishedFile(ctx); ok || err != nil {
		t.Fatalf("before any version: %v %v", ok, err)
	}
	lock, err := st.LockPublish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Release()
	record := func(v int64, file string) error {
		return st.RecordVersion(ctx, lock, store.PublishedVersion{Version: v, ContentSHA256: "c" + file, FileSHA256: "f" + file,
			Bytes: int64(len(file)), CreatedAt: targetAt.Add(time.Duration(v) * time.Minute), Report: []byte(`{}`)}, []byte(file))
	}
	if err := record(2, "two"); err != nil {
		t.Fatal(err)
	}
	if err := record(1, "one"); err != nil { // an older version made late (its lock was lost)
		t.Fatal(err)
	}
	f, ok, err := st.PublishedFile(ctx)
	if err != nil || !ok || f.Version != 2 || string(f.File) != "two" || f.SHA256 != "ftwo" || f.Bytes != 3 || !f.CreatedAt.Equal(targetAt.Add(2*time.Minute)) {
		t.Fatalf("%+v %v %v", f, ok, err)
	}
	if err := record(3, "three"); err != nil {
		t.Fatal(err)
	}
	if f, _, _ = st.PublishedFile(ctx); f.Version != 3 || string(f.File) != "three" {
		t.Fatalf("%+v", f)
	}
	// the row and the file are one transaction: a row that cannot be written leaves the file
	if err := record(3, "again"); err == nil {
		t.Fatal("version 3 recorded twice")
	}
	if f, _, _ = st.PublishedFile(ctx); f.Version != 3 || string(f.File) != "three" {
		t.Fatalf("%+v", f)
	}
}

func TestTheFloorOnlyRisesAndSetsPending(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	if err := st.TakePublishPending(ctx); err != nil {
		t.Fatal(err)
	}
	if f, err := st.VersionFloor(ctx); err != nil || f != 0 {
		t.Fatalf("%d %v", f, err)
	}
	if err := st.RaisePublishFloor(ctx, 9); err != nil {
		t.Fatal(err)
	}
	if err := st.RaisePublishFloor(ctx, 5); err != nil {
		t.Fatal(err)
	}
	if f, err := st.VersionFloor(ctx); err != nil || f != 9 {
		t.Fatalf("%d %v", f, err)
	}
	if p, _, err := st.PublishState(ctx); err != nil || !p {
		t.Fatalf("pending %v (%v)", p, err)
	}
}

// securityState is what the database records of a target's security set, and of its catalogue
// and templates beside it.
type securityState struct {
	Pointer, Error         string
	PushedAt, VerifiedAt   int64 // Unix milliseconds; 0: none
	CleanupFailed          int
	LastError, NucleiError string
	PushedVersion          int64
	NucleiPointer          string
}

func securityOf(t *testing.T, st *store.Store, id int32) securityState {
	t.Helper()
	g, err := st.PublishTarget(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return securityState{Pointer: g.SecurityPointer, Error: g.SecurityError, PushedAt: millis(g.SecurityPushedAt), VerifiedAt: millis(g.SecurityVerifiedAt),
		CleanupFailed: g.SecurityCleanupFailed, LastError: g.LastError, NucleiError: g.NucleiError, PushedVersion: g.PushedVersion,
		NucleiPointer: g.NucleiPointer}
}

func millis(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func TestASecurityPushIsRecordedOnItsOwn(t *testing.T) {
	st, d := newStoreAndDB(t)
	ctx := t.Context()
	id, err := st.InsertPublishTarget(ctx, target("r2", "https://r2.example", "catalog", ""))
	if err != nil {
		t.Fatal(err)
	}
	placed := target("r2", "https://r2.example", "catalog", "")
	placed.ID = id
	at := func(h int) time.Time { return targetAt.Add(time.Duration(h)*time.Hour + 123*time.Millisecond) }
	ms := func(h int) int64 { return at(h).UnixMilli() }
	ok := func(recorded bool, err error) {
		t.Helper()
		if err != nil || !recorded {
			t.Fatalf("not recorded: %v %v", recorded, err)
		}
	}
	// the catalogue's and the templates' state, which a security push never touches
	ok(st.PublishTargetPushed(ctx, placed, 4, at(0)))
	ok(st.PublishTargetFailed(ctx, placed, "the catalogue's error"))
	ok(st.NucleiTargetPushed(ctx, placed, 3, "nuclei pointer", 0, at(0)))
	ok(st.NucleiTargetFailed(ctx, placed, "the templates' error"))
	others := securityState{LastError: "the catalogue's error", NucleiError: "the templates' error", PushedVersion: 4, NucleiPointer: "nuclei pointer"}
	want := others
	check := func(what string) {
		t.Helper()
		if got := securityOf(t, st, id); got != want {
			t.Fatalf("%s:\n got %+v\nwant %+v", what, got, want)
		}
	}
	check("before")

	ok(st.SecurityTargetPushed(ctx, placed, "P1", 2, false, at(1)))
	want.Pointer, want.PushedAt, want.CleanupFailed = "P1", ms(1), 2
	check("pushed, not verified")
	ok(st.SecurityTargetFailed(ctx, placed, "the security error"))
	want.Error = "the security error"
	check("failed")
	// the same pointer again: security_pushed_at stays; verified moves security_verified_at
	ok(st.SecurityTargetPushed(ctx, placed, "P1", 0, true, at(2)))
	want.Error, want.CleanupFailed, want.VerifiedAt = "", 0, ms(2)
	check("the same pointer, verified")
	ok(st.SecurityTargetPushed(ctx, placed, "P1", 0, false, at(3)))
	check("the same pointer, not verified")
	ok(st.SecurityTargetPushed(ctx, placed, "P2", 1, true, at(4)))
	want.Pointer, want.PushedAt, want.VerifiedAt, want.CleanupFailed = "P2", ms(4), ms(4), 1
	check("a new pointer")
	ok(st.SecurityTargetFailed(ctx, placed, "again"))
	want.Error = "again"

	// the catalogue's and the templates' records leave the security state as it is
	ok(st.PublishTargetPushed(ctx, placed, 5, at(5)))
	ok(st.PublishTargetFailed(ctx, placed, "the catalogue's second error"))
	ok(st.NucleiTargetPushed(ctx, placed, 4, "nuclei pointer 2", 3, at(5)))
	ok(st.NucleiTargetFailed(ctx, placed, "the templates' second error"))
	ok(st.NotePublishTarget(ctx, id, "a note"))
	want.PushedVersion, want.LastError, want.NucleiPointer, want.NucleiError = 5, "a note", "nuclei pointer 2", "the templates' second error"
	check("after the others' records")

	// an edit in place keeps it; a move to another bucket clears it with the others' state
	edit := placed
	edit.AccessKey, edit.SecretKey, edit.Region = nil, nil, "eu"
	if err := st.UpdatePublishTarget(ctx, edit); err != nil {
		t.Fatal(err)
	}
	check("an edit in place")
	if _, err := d.ExecContext(ctx, `UPDATE publish_targets SET security = true WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	edit.Bucket = "catalog-2"
	if err := st.UpdatePublishTarget(ctx, edit); err != nil {
		t.Fatal(err)
	}
	want = securityState{}
	check("moved")
	if g, _ := st.PublishTarget(ctx, id); !g.Security {
		t.Error("the move switched security data off")
	}
	// a push that read the old place records nothing on the moved target
	if recorded, err := st.SecurityTargetPushed(ctx, placed, "P3", 0, true, at(6)); err != nil || recorded {
		t.Fatalf("recorded on a moved target: %v %v", recorded, err)
	}
	if recorded, err := st.SecurityTargetFailed(ctx, placed, "old place"); err != nil || recorded {
		t.Fatalf("failure recorded on a moved target: %v %v", recorded, err)
	}
	check("after the old place's records")
}

func TestTheTargetsThatTakeSecurityDataAndTheirLock(t *testing.T) {
	st, d := newStoreAndDB(t)
	ctx := t.Context()
	ids := map[string]int32{}
	for _, name := range []string{"on-with", "on-without", "off-with"} {
		id, err := st.InsertPublishTarget(ctx, target(name, "https://s3.example", name, ""))
		if err != nil {
			t.Fatal(err)
		}
		ids[name] = id
	}
	// the security data is its own switch: a location takes it whatever its catalogue's switch says
	if _, err := d.ExecContext(ctx, `UPDATE publish_targets SET security = name <> 'on-without', enabled = name <> 'off-with'`); err != nil {
		t.Fatal(err)
	}
	refs, err := st.SecurityTargets(ctx)
	if err != nil || len(refs) != 2 || refs[0].ID != ids["off-with"] || refs[0].Name != "off-with" || refs[1].ID != ids["on-with"] {
		t.Fatalf("%+v %v", refs, err)
	}
	if g, _ := st.PublishTarget(ctx, ids["on-with"]); !g.Security || !g.Enabled {
		t.Fatalf("%+v", g)
	}
	if g, _ := st.PublishTarget(ctx, ids["off-with"]); !g.Security || g.Enabled {
		t.Fatalf("%+v", g)
	}
	running := func() map[string]bool {
		rows, _, err := st.PublishTargets(ctx, 1)
		if err != nil {
			t.Fatal(err)
		}
		m := map[string]bool{}
		for _, r := range rows {
			if r.SecurityRunning {
				m[r.Name] = true
			}
		}
		return m
	}
	// the catalogue's and the templates' push locks are other locks
	cl, taken, err := st.TryLockPushTarget(ctx, ids["on-with"])
	if err != nil || !taken {
		t.Fatal(taken, err)
	}
	defer cl.Release()
	nl, taken, err := st.TryLockNucleiPush(ctx, ids["on-with"])
	if err != nil || !taken {
		t.Fatal(taken, err)
	}
	defer nl.Release()
	if r := running(); len(r) != 0 {
		t.Fatalf("before: %v", r)
	}
	l, taken, err := st.TryLockSecurityPush(ctx, ids["on-with"])
	if err != nil || !taken {
		t.Fatal(taken, err)
	}
	if _, again, err := st.TryLockSecurityPush(ctx, ids["on-with"]); err != nil || again {
		t.Fatalf("taken twice: %v %v", again, err)
	}
	if r := running(); len(r) != 1 || !r["on-with"] {
		t.Fatalf("while held: %v", r)
	}
	var classid, objid int64
	if err := d.QueryRowContext(ctx, `SELECT classid::bigint, objid::bigint FROM pg_locks WHERE locktype = 'advisory' AND granted
		AND database = (SELECT oid FROM pg_database WHERE datname = current_database())
		AND classid::bigint = 7050247 AND objsubid = 1`).Scan(&classid, &objid); err != nil || objid != int64(ids["on-with"]) {
		t.Fatalf("the lock's key: %d %d (%v)", classid, objid, err)
	}
	l.Release()
	if r := running(); len(r) != 0 {
		t.Fatalf("after: %v", r)
	}
}

// No insert and no edit writes a switch: they are written by SwitchPublishTarget only, and a
// move of the target to another place keeps them.
func TestNoSaveWritesASwitch(t *testing.T) {
	st, _ := newStoreAndDB(t)
	ctx := t.Context()
	on := target("on", "https://r2.example", "on", "")
	on.Enabled, on.Nuclei, on.Security = true, true, true
	id, err := st.InsertPublishTarget(ctx, on)
	if err != nil {
		t.Fatal(err)
	}
	switches := func() [3]bool {
		t.Helper()
		g, err := st.PublishTarget(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return [3]bool{g.Enabled, g.Nuclei, g.Security}
	}
	if got := switches(); got != [3]bool{} {
		t.Fatalf("after the insert of a target that says on: %v", got)
	}
	if _, err := st.SwitchPublishTarget(ctx, id, store.KindSecurity, true, "owner", targetAt); err != nil {
		t.Fatal(err)
	}
	edit := target("on", "https://r2.example", "on", "")
	edit.ID, edit.AccessKey, edit.SecretKey = id, nil, nil
	edit.Enabled, edit.Nuclei, edit.Security = true, true, false
	if err := st.UpdatePublishTarget(ctx, edit); err != nil {
		t.Fatal(err)
	}
	if got := switches(); got != [3]bool{false, false, true} {
		t.Fatalf("after an edit that says otherwise: %v", got)
	}
	edit.Bucket = "elsewhere"
	if err := st.UpdatePublishTarget(ctx, edit); err != nil {
		t.Fatal(err)
	}
	if got := switches(); got != [3]bool{false, false, true} {
		t.Fatalf("after a move: %v", got)
	}
}
