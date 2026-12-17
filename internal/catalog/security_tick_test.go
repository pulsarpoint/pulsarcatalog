package catalog_test

import (
	"context"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/security/namekey"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// background gives svc a background context that ends with the test.
func background(t *testing.T, svc *catalog.Service) {
	t.Helper()
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
}

// tickSecurity is the tick's security step, waited for.
func tickSecurity(svc *catalog.Service) {
	svc.StartSecuritySet()
	svc.Wait()
}

// lines is the number of lines logged.
func (e *env) lines() int { return strings.Count(e.logged(), "\n") }

func TestTheTickMakesThenPushes(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	now := securityMadeAt
	svc := e.pushSvc(&now)
	e.addSecurity(svc, "r2")
	background(t, svc)
	tickSecurity(svc) // no set is stored: the make stores one, then the push writes it
	set := e.storedSecurity()
	e.holdsSet("r2", set.Pointer, set.Raw)
	if s := e.securityTarget("r2"); s.pointer != set.Raw || s.err != "" {
		t.Fatalf("%+v", s)
	}

	before, beforeParts := e.securityRows()
	rec := e.record("r2")
	logged := e.logged()
	now = now.Add(time.Hour)
	tickSecurity(svc)
	if after, afterParts := e.securityRows(); after != before || !maps.Equal(afterParts, beforeParts) {
		t.Error("the second tick made the set again")
	}
	if ops := rec.take(); !slices.Equal(ops, []string{"read " + publish.SecurityLatestKey}) {
		t.Errorf("the second tick's calls: %v", ops)
	}
	if after := e.logged(); after != logged {
		t.Errorf("the second tick logged %q", strings.TrimPrefix(after, logged))
	}
}

// A make that fails does not hold back the pushes: the set stored before is pushed in the same
// round, and the page's view carries the make's error until a make returns without one.
func TestTheTickPushesTheStoredSetWhenTheMakeFails(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now) // set A is stored: a push writes it
	stored := e.storedSecurity()
	e.addSecurity(svc, "r2")
	background(t, svc)
	if err := e.st.ReplaceEPSS(t.Context(), "2026-12-15", fixtureEPSS[:2], securityAt.Add(time.Hour)); err != nil { // a make is needed
		t.Fatal(err)
	}
	reset := catalog.SetSecurityAfterPart(func(int) error { return errors.New("the disk is full") })
	defer reset()
	now = now.Add(time.Hour)
	before := e.logged()
	tickSecurity(svc)
	if e.storedSecurity().Raw != stored.Raw {
		t.Fatal("the stored set changed")
	}
	e.holdsSet("r2", stored.Pointer, stored.Raw)
	if s := e.securityTarget("r2"); s.err != "" || s.pointer != stored.Raw {
		t.Errorf("%+v", s)
	}
	const said = "security set: the make failed; the set stored before, if any, is still pushed, and the make is tried again at the next tick: "
	if l := strings.TrimPrefix(e.logged(), before); !strings.Contains(l, said) || !strings.Contains(l, "the disk is full") {
		t.Errorf("the log: %q", l)
	}
	rows, _, err := e.st.PublishTargets(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	v, _, err := svc.SecurityDelivery(t.Context(), rows)
	if err != nil || !strings.Contains(v.Error, "the disk is full") || v.MadeAt.IsZero() || !v.Due {
		t.Fatalf("after the failed make: %+v %v", v, err)
	}

	// the next make succeeds: the error is gone
	reset()
	now = now.Add(time.Hour)
	tickSecurity(svc)
	if e.storedSecurity().Raw == stored.Raw {
		t.Fatal("the second make stored nothing")
	}
	if v, _, err = svc.SecurityDelivery(t.Context(), rows); err != nil || v.Error != "" {
		t.Fatalf("after a make that succeeded: %+v %v", v, err)
	}
}

// A make whose service is stopping (its context ended) pushes nothing and records no error.
func TestATickStoppedDuringTheMakePushesNothing(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	e.addSecurity(svc, "r2")
	bg, stop := context.WithCancel(t.Context())
	svc.Background(bg)
	t.Cleanup(func() { stop(); svc.Wait() })
	if err := e.st.ReplaceEPSS(t.Context(), "2026-12-15", fixtureEPSS[:2], securityAt.Add(time.Hour)); err != nil { // a make is needed
		t.Fatal(err)
	}
	defer catalog.SetSecurityBeforeNeeded(stop)()
	now = now.Add(time.Hour)
	tickSecurity(svc)
	if raw, parts := e.securityIn("r2"); raw != "" || len(parts) != 0 {
		t.Errorf("the target was written by a tick that stopped: %q %v", raw, parts)
	}
	v, _, err := svc.SecurityDelivery(t.Context(), nil)
	if err != nil || v.Error != "" {
		t.Fatalf("%+v %v", v, err)
	}
	if strings.Contains(e.logged(), "the make failed") {
		t.Errorf("the log: %q", e.logged())
	}
}

func TestASetThatWaitsIsSaidOnce(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	fillSecurity(t, e, securityAt)
	now := securityMadeAt
	svc := e.pushSvc(&now)
	background(t, svc)
	reason := func() string {
		t.Helper()
		in, err := e.st.SecuritySetInputs(ctx, namekey.Version)
		if err != nil || in.NotReady == "" {
			t.Fatalf("%+v %v", in, err)
		}
		return in.NotReady
	}
	e.exec(`UPDATE sec_feeds SET version = '' WHERE name = 'cvelist'`)
	first := reason()
	for range 3 {
		tickSecurity(svc)
	}
	if n := strings.Count(e.logged(), first); n != 1 || e.lines() != 1 {
		t.Fatalf("%d lines say %q: %q", n, first, e.logged())
	}

	// another reason: said once more
	e.exec(`UPDATE sec_feeds SET version = '2026-12-15_all_CVEs_at_midnight.zip.zip' WHERE name = 'cvelist'`)
	if err := e.st.OpenSecImport(ctx, "nvd", securityAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	second := reason()
	if second == first {
		t.Fatal("the reason did not change")
	}
	for range 3 {
		tickSecurity(svc)
	}
	if n := strings.Count(e.logged(), second); n != 1 || e.lines() != 2 {
		t.Fatalf("%d lines say %q: %q", n, second, e.logged())
	}

	// nothing waits and the make runs: the reason is forgotten, and said again when it comes back
	if err := e.st.SaveSecFeed(ctx, store.SecFeed{Name: "nvd", Version: "2026-12-14T23:00:00.000Z", ImportedAt: securityAt.Add(time.Minute)}); err != nil {
		t.Fatal(err)
	}
	tickSecurity(svc)
	if _, ok, err := e.st.SecuritySet(ctx); err != nil || !ok {
		t.Fatalf("no set was made: %v %v; %q", ok, err, e.logged())
	}
	if err := e.st.OpenSecImport(ctx, "nvd", securityAt.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	tickSecurity(svc)
	tickSecurity(svc)
	if n := strings.Count(e.logged(), second); n != 2 || e.lines() != 4 { // the make's own line is the third
		t.Fatalf("%d lines say %q: %q", n, second, e.logged())
	}
}

func TestDeliverySaysWhatWaits(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	now := securityMadeAt
	svc := e.pushSvc(&now)
	v, pending, err := svc.SecurityDelivery(ctx, nil)
	if err != nil || v != (catalog.SecuritySetView{Waits: "the list cvelist was never imported"}) || len(pending) != 0 {
		t.Fatalf("before anything: %+v %v %v", v, pending, err)
	}

	fillSecurity(t, e, securityAt)
	makeSecurity(t, svc, true)
	set := e.storedSecurity()
	older := e.addSecurity(svc, "older")
	same := e.addSecurity(svc, "same")
	without := e.add(svc, "without", "")
	off := e.addSecurity(svc, "off") // takes the set, its catalogue is off: the set is pushed to it, so it is pending
	e.exec(`UPDATE publish_targets SET enabled = false WHERE id = $1`, off)
	e.exec(`UPDATE publish_targets SET security_pointer = 'an older pointer' WHERE id IN ($1, $2, $3)`, older, without, off)
	e.exec(`UPDATE publish_targets SET security_pointer = $1 WHERE id = $2`, set.Raw, same)
	// a part kept beside the set that the pointer does not name (as a failed make leaves): the
	// sizes are the pointer's, never a sum over the kept parts
	w := secset.NewPartWriter("cves-2098")
	if err := w.Add(secset.CVE{ID: "CVE-2098-0001", State: "PUBLISHED", CWEs: []string{}}); err != nil {
		t.Fatal(err)
	}
	ref, data, err := w.Finish()
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.KeepSecurityPart(ctx, ref, data, securityMadeAt); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM sec_set_parts`); n != len(set.Pointer.Parts)+1 {
		t.Fatalf("%d parts kept, want the set's %d and one more", n, len(set.Pointer.Parts))
	}
	rows, _, err := e.st.PublishTargets(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	var bytes, nrows int64
	for _, p := range set.Pointer.Parts {
		bytes, nrows = bytes+p.Bytes, nrows+p.Rows
	}
	want := catalog.SecuritySetView{MadeAt: securityMadeAt, Parts: len(set.Pointer.Parts), Bytes: bytes, Rows: nrows,
		LeftOutRecords: set.LeftOutRecords, LeftOutNVD: set.LeftOutNVD}
	if want.LeftOutRecords == 0 || want.LeftOutNVD == 0 {
		t.Fatalf("the fixture leaves nothing out: %+v", set)
	}
	v, pending, err = svc.SecurityDelivery(ctx, rows)
	if err != nil || !v.MadeAt.Equal(want.MadeAt) {
		t.Fatalf("%+v %v", v, err)
	}
	v.MadeAt = want.MadeAt
	if v != want {
		t.Fatalf("got  %+v\nwant %+v", v, want)
	}
	if !pending[older] || pending[same] || pending[without] || !pending[off] {
		t.Fatalf("pending %v (older %d, same %d, without %d, off %d)", pending, older, same, without, off)
	}

	// an import of the CVE list is open: the make waits, the stored set is still shown
	if err := e.st.OpenSecImport(ctx, "cvelist", securityAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if v, _, err = svc.SecurityDelivery(ctx, rows); err != nil || v.Waits != "an import of the list cvelist is running or did not finish" ||
		v.Due || v.Parts != want.Parts {
		t.Fatalf("an import open: %+v %v", v, err)
	}
	// it ended, and the names were built again: a make is due
	if err := e.st.SaveSecFeed(ctx, store.SecFeed{Name: "cvelist", Version: "2026-12-16_all_CVEs_at_midnight.zip.zip",
		ImportedAt: securityAt.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.BuildSecNames(ctx, securityAt.Add(70*time.Minute), nil); err != nil {
		t.Fatal(err)
	}
	if v, _, err = svc.SecurityDelivery(ctx, rows); err != nil || v.Waits != "" || !v.Due || v.Parts != want.Parts {
		t.Fatalf("an import ended: %+v %v", v, err)
	}
}

// A stored set that cannot be read is said in Waits, with no made_at, and is no error; an error
// of the database is.
func TestDeliveryOfAStoredSetThatCannotBeRead(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	now := securityMadeAt
	svc := e.pushSvc(&now)
	makeSecurity(t, svc, true)
	on := e.addSecurity(svc, "on")
	e.exec(`UPDATE sec_set SET pointer = replace(pointer, '"format":', '"format" :')`)
	rows, _, err := e.st.PublishTargets(t.Context(), 1)
	if err != nil {
		t.Fatal(err)
	}
	v, pending, err := svc.SecurityDelivery(t.Context(), rows)
	if err != nil || v != (catalog.SecuritySetView{Waits: "the stored security set cannot be read; it is made again at the next make", Due: true}) ||
		pending[on] {
		t.Fatalf("%+v %v %v", v, pending, err)
	}
	// a list's import is open as well: the reason follows, and no make is due
	if err := e.st.OpenSecImport(t.Context(), "cvelist", securityAt.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	v, _, err = svc.SecurityDelivery(t.Context(), rows)
	if want := (catalog.SecuritySetView{Waits: "the stored security set cannot be read; it is made again at the next make; " +
		"an import of the list cvelist is running or did not finish"}); err != nil || v != want {
		t.Fatalf("got  %+v (%v)\nwant %+v", v, err, want)
	}
	// an error of the database in the read of the stored set itself is returned, not said as a set
	// that cannot be read
	ctx, cancel := context.WithCancel(t.Context())
	defer catalog.SetSecurityBeforeDeliveryRead(cancel)()
	v, _, err = svc.SecurityDelivery(ctx, rows)
	if err == nil || strings.Contains(v.Waits, "cannot be read") {
		t.Fatalf("%+v %v", v, err)
	}
}

// The switch is its own request (SwitchTarget), not the form's: a new location has it off, a save
// keeps it as stored, on or off. Switching it from off to on starts a push of the set; a save of a
// location whose switch is on starts one too, and one whose switch is off starts none.
func TestTheSecuritySwitchIsNotTheFormsToChange(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	set := e.storedSecurity()
	background(t, svc)
	input := func(name string) catalog.TargetInput {
		return catalog.TargetInput{Name: name, Endpoint: "https://s3.example", Region: "auto", Bucket: name,
			AccessKey: "access-" + name, SecretKey: "secret-" + name}
	}
	switchOf := func(id int32) bool {
		t.Helper()
		g, err := e.st.PublishTarget(t.Context(), id)
		if err != nil {
			t.Fatal(err)
		}
		return g.Security
	}
	plain, err := svc.AddTarget(t.Context(), input("plain"), "owner")
	if err != nil {
		t.Fatal(err)
	}
	svc.Wait()
	if switchOf(plain) {
		t.Fatal("a new location takes the set")
	}
	if raw, _ := e.securityIn("plain"); raw != "" {
		t.Fatal("a target that does not take the set was written")
	}
	for _, step := range []struct {
		do     string
		want   bool
		pushed bool
	}{{"save", false, false}, {"on", true, true}, {"save", true, true}, {"off", false, false}, {"save", false, false}} {
		if raw, _ := e.securityIn("plain"); raw != "" { // each step starts from a bucket without the pointer
			if err := e.bucket("plain").Delete(t.Context(), publish.SecurityLatestKey); err != nil {
				t.Fatal(err)
			}
		}
		switch step.do {
		case "save":
			err = svc.EditTarget(t.Context(), plain, input("plain"), "owner")
		default:
			err = svc.SwitchTarget(t.Context(), plain, store.KindSecurity, step.do == "on", "owner")
		}
		if err != nil {
			t.Fatal(err)
		}
		svc.Wait()
		if got := switchOf(plain); got != step.want {
			t.Fatalf("after %s: %v, want %v", step.do, got, step.want)
		}
		raw, _ := e.securityIn("plain")
		if (raw != "") != step.pushed {
			t.Fatalf("after %s: the pointer is held: %v, want %v", step.do, raw != "", step.pushed)
		}
		if step.pushed {
			e.holdsSet("plain", set.Pointer, set.Raw)
		}
	}
}
