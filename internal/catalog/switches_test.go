package catalog_test

import (
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// addOff adds a location named name on the bucket of the same name, with all three switches off
// (as AddTarget leaves a new one).
func (e *env) addOff(svc *catalog.Service, name string) int32 {
	e.t.Helper()
	id, err := svc.AddTarget(e.t.Context(), catalog.TargetInput{Name: name, Endpoint: "https://s3.example", Region: "auto", Bucket: name,
		AccessKey: "access-" + name, SecretKey: "secret-" + name}, "owner")
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

// switches reads a target's three switches: the catalogue's, the templates', the security data's.
func (e *env) switches(id int32) [3]bool {
	e.t.Helper()
	g, err := e.st.PublishTarget(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return [3]bool{g.Enabled, g.Nuclei, g.Security}
}

func (e *env) switchTo(svc *catalog.Service, id int32, kind store.TargetKind, on bool) {
	e.t.Helper()
	if err := svc.SwitchTarget(e.t.Context(), id, kind, on, "owner"); err != nil {
		e.t.Fatal(err)
	}
}

// The security data goes to a location whose catalogue is off.
func TestTheSecurityDataIsPushedWhileTheCatalogueIsOff(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	id := e.addOff(svc, "r2")
	e.switchTo(svc, id, store.KindSecurity, true)
	if got := e.switches(id); got != [3]bool{false, false, true} {
		t.Fatalf("switches %v", got)
	}
	e.pushSecurity(svc, id, false, catalog.Pushed)
	set := e.storedSecurity()
	e.holdsSet("r2", set.Pointer, set.Raw)
	if r := svc.Push(t.Context(), id); r.Outcome != catalog.Off {
		t.Fatalf("the catalogue's push: %+v", r)
	}
	if ok, _ := e.bucket("r2").Exists(t.Context(), publish.LatestKey); ok {
		t.Fatal("the catalogue was written")
	}
	refs, err := e.st.SecurityTargets(t.Context())
	if err != nil || len(refs) != 1 || refs[0].ID != id {
		t.Fatalf("%+v %v", refs, err)
	}
	// the delivery counts it: its set is pending until pushed
	_, pending, err := svc.SecurityDelivery(t.Context(), mustTargets(t, e, id))
	if err != nil || pending[id] {
		t.Fatalf("after the push: %v %v", pending, err)
	}
}

func mustTargets(t *testing.T, e *env, id int32) []store.PublishTarget {
	t.Helper()
	g, err := e.st.PublishTarget(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	return []store.PublishTarget{g}
}

// The templates go to a location whose catalogue is off.
func TestTheTemplatesArePushedWhileTheCatalogueIsOff(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	e.storeImport(batch("a", "Nginx"))
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	id := e.addOff(svc, "r2")
	e.switchTo(svc, id, store.KindNuclei, true)
	e.pushNuclei(svc, id, catalog.Pushed)
	if _, raw := e.nucleiPointerIn("r2"); raw == "" {
		t.Fatal("no templates' pointer")
	}
	if r := svc.Push(t.Context(), id); r.Outcome != catalog.Off {
		t.Fatalf("the catalogue's push: %+v", r)
	}
	if res, err := svc.PushAll(t.Context(), false); err != nil || len(res) != 0 {
		t.Fatalf("the catalogue's push to all: %+v %v", res, err)
	}
	if ok, _ := e.bucket("r2").Exists(t.Context(), publish.LatestKey); ok {
		t.Fatal("the catalogue was written")
	}
	refs, err := e.st.NucleiTargets(t.Context())
	if err != nil || len(refs) != 1 || refs[0].ID != id {
		t.Fatalf("%+v %v", refs, err)
	}
}

// Switching a kind from off to on starts that kind's push and no other; from on to on, and to off,
// none runs. A push that runs writes to the bucket: the kind's pointer is deleted before each
// switch, so a push that ran would bring it back.
func TestSwitchingAKindOnStartsItsPush(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	background(t, svc)
	e.seedArchive()
	e.storeImport(batch("a", "Nginx"))
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	svc.Wait()
	for _, c := range []struct {
		kind    store.TargetKind
		pointer string
	}{{store.KindCatalogue, publish.LatestKey}, {store.KindNuclei, publish.NucleiLatestKey}, {store.KindSecurity, publish.SecurityLatestKey}} {
		t.Run(string(c.kind), func(t *testing.T) {
			name := string(c.kind)
			id := e.addOff(svc, name)
			svc.Wait()
			var writes atomic.Int32
			e.hook(name).set(func(string) error { writes.Add(1); return nil }, nil)
			holds := func() bool { ok, _ := e.bucket(name).Exists(t.Context(), c.pointer); return ok }
			if holds() || writes.Load() != 0 {
				t.Fatalf("a new location was pushed to: %d writes", writes.Load())
			}
			e.switchTo(svc, id, c.kind, true)
			svc.Wait()
			if !holds() {
				t.Fatalf("off to on: %s was not pushed", c.pointer)
			}
			for _, step := range []struct {
				on   bool
				what string
			}{{true, "on to on"}, {false, "on to off"}, {false, "off to off"}} {
				if holds() {
					if err := e.bucket(name).Delete(t.Context(), c.pointer); err != nil {
						t.Fatal(err)
					}
				}
				writes.Store(0)
				e.switchTo(svc, id, c.kind, step.on)
				svc.Wait()
				if holds() || writes.Load() != 0 {
					t.Fatalf("%s: a push ran (%d writes)", step.what, writes.Load())
				}
			}
			want := [3]bool{}
			if got := e.switches(id); got != want {
				t.Fatalf("switches %v, want %v", got, want)
			}
		})
	}
}

// A switch is refused without the machine's key when it switches on, and never when it switches
// off; no such target is store.ErrNotFound; a kind that is none is an error.
func TestASwitchNeedsTheKeyToSwitchOnOnly(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.addOff(svc, "r2")
	e.switchTo(svc, id, store.KindNuclei, true)
	none := catalog.New(e.st, clock, catalog.WithOpener(e.opener), catalog.WithLog(e.logf))
	if err := none.SwitchTarget(t.Context(), id, store.KindSecurity, true, "owner"); !errors.Is(err, catalog.ErrNoSecretKey) {
		t.Fatalf("on without the key: %v", err)
	}
	if got := e.switches(id); got != [3]bool{false, true, false} {
		t.Fatalf("switches %v", got)
	}
	if err := none.SwitchTarget(t.Context(), id, store.KindNuclei, false, "owner"); err != nil {
		t.Fatalf("off without the key: %v", err)
	}
	if got := e.switches(id); got != [3]bool{} {
		t.Fatalf("switches %v", got)
	}
	if err := svc.SwitchTarget(t.Context(), id+1000, store.KindNuclei, true, "owner"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("no such target: %v", err)
	}
	if err := svc.SwitchTarget(t.Context(), id, store.TargetKind("icons"), true, "owner"); err == nil {
		t.Fatal("a kind that is none was switched")
	}
}

// AddTarget leaves all three switches off, starts no push, and a save of the location (EditTarget)
// changes none of them.
func TestANewLocationPushesNothing(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	background(t, svc)
	e.storeImport(batch("a", "Nginx"))
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	svc.Wait()
	var writes atomic.Int32
	e.hook("r2").set(func(string) error { writes.Add(1); return nil }, nil)
	id := e.addOff(svc, "r2")
	svc.Wait()
	if got := e.switches(id); got != [3]bool{} {
		t.Fatalf("switches %v", got)
	}
	if n := writes.Load(); n != 0 || len(keys(t, e.bucket("r2"))) != 0 {
		t.Fatalf("a new location was pushed to: %d writes", n)
	}
	if err := svc.EditTarget(t.Context(), id, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "r2", Region: "eu"}, "owner"); err != nil {
		t.Fatal(err)
	}
	svc.Wait()
	if got := e.switches(id); got != [3]bool{} || writes.Load() != 0 {
		t.Fatalf("after a save: switches %v, %d writes", got, writes.Load())
	}
}

// A save starts a push of each kind that is on, and of none that is off.
func TestASavePushesEachKindThatIsOn(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	e.seedArchive()
	e.storeImport(batch("a", "Nginx"))
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	id := e.addOff(svc, "r2")
	e.switchTo(svc, id, store.KindNuclei, true)
	e.switchTo(svc, id, store.KindSecurity, true)
	background(t, svc)
	if err := svc.EditTarget(t.Context(), id, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "r2"}, "owner"); err != nil {
		t.Fatal(err)
	}
	svc.Wait()
	ks := keys(t, e.bucket("r2"))
	if slices.Contains(ks, publish.LatestKey) || !slices.Contains(ks, publish.NucleiLatestKey) || !slices.Contains(ks, publish.SecurityLatestKey) {
		t.Fatalf("the bucket holds %v", ks)
	}
	if got := e.switches(id); got != [3]bool{false, true, true} {
		t.Fatalf("switches %v", got)
	}
}

// The first make waits for the check of a location whose catalogue is on, not for one whose
// catalogue is off, whatever its other switches say.
func TestTheFirstMakeDoesNotWaitForALocationWhoseCatalogueIsOff(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	hangs := e.addOff(svc, "hangs")
	e.switchTo(svc, hangs, store.KindNuclei, true)
	e.switchTo(svc, hangs, store.KindSecurity, true)
	e.hook("hangs").set(nil, func(ctx context.Context, _ string) error { <-ctx.Done(); return ctx.Err() })
	s := e.svc()
	bg, stop := context.WithCancel(t.Context())
	s.Background(bg)
	t.Cleanup(func() { stop(); s.Wait() })
	s.CheckFirst(bg)
	e.storeImport(batch("a", "Nginx"))
	// the hold is released once the checks have returned, and the first make runs by itself: none
	// waits for the hanging location
	waitFor(t, "the first make", func() bool { return e.count(`SELECT count(*) FROM published_versions`) == 1 })
	if w := s.WaitingFor(); len(w) != 0 {
		t.Fatalf("waiting for %v", w)
	}
}
