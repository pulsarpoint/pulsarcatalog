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
		AccessKey: []byte("sealed-a-" + name), SecretKey: []byte("sealed-s-" + name), Enabled: true, UpdatedBy: "owner", UpdatedAt: targetAt}
}

func TestPublishTargetsAreAddedEditedAndRemoved(t *testing.T) {
	st, d := newStoreAndDB(t)
	ctx := t.Context()
	id, err := st.InsertPublishTarget(ctx, target("r2", "https://r2.example", "catalog", ""))
	if err != nil {
		t.Fatal(err)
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
	// an edit with no keys keeps the stored ones; the same place keeps the state
	edit := target("r2", "https://r2.example", "catalog", "")
	edit.ID, edit.AccessKey, edit.SecretKey, edit.Enabled, edit.Region = id, nil, nil, false, "eu"
	if err := st.UpdatePublishTarget(ctx, edit); err != nil {
		t.Fatal(err)
	}
	got, err := st.PublishTarget(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.AccessKey, []byte("sealed-a-r2")) || !bytes.Equal(got.SecretKey, []byte("sealed-s-r2")) || got.Enabled ||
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
	st := newStore(t)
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
