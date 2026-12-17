package catalog_test

import (
	"slices"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
)

// holdsThree says whether the bucket named name holds the three pointers: the catalogue's, the
// templates' and the security data's.
func (e *env) holdsThree(name string) bool {
	e.t.Helper()
	ks := keys(e.t, e.bucket(name))
	return slices.Contains(ks, publish.LatestKey) && slices.Contains(ks, publish.NucleiLatestKey) && slices.Contains(ks, publish.SecurityLatestKey)
}

// withEverythingMade is a service that has a version, an archive of templates and a security set
// to push, and runs pushes in the background.
func withEverythingMade(t *testing.T, e *env) *catalog.Service {
	t.Helper()
	var now time.Time
	svc := securitySet(t, e, &now)
	e.seedArchive()
	e.storeImport(batch("a", "Nginx"))
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	background(t, svc)
	return svc
}

// AddTarget starts a push of each of the three kinds, in the background: the new location holds
// the catalogue, the templates and the security data.
func TestANewLocationIsPushedAllThree(t *testing.T) {
	e := newEnv(t)
	svc := withEverythingMade(t, e)
	e.addTarget(svc, "r2")
	svc.Wait()
	if !e.holdsThree("r2") {
		t.Fatalf("the bucket holds %v", keys(t, e.bucket("r2")))
	}
}

// A save starts a push of each of the three kinds too.
func TestASavePushesAllThree(t *testing.T) {
	e := newEnv(t)
	svc := withEverythingMade(t, e)
	id := e.addTarget(svc, "r2")
	svc.Wait()
	for _, k := range []string{publish.LatestKey, publish.NucleiLatestKey, publish.SecurityLatestKey} {
		if err := e.bucket("r2").Delete(t.Context(), k); err != nil {
			t.Fatal(err)
		}
	}
	// a save that moves it to another place: the kinds are pushed there
	if err := svc.EditTarget(t.Context(), id, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Bucket: "r2", Prefix: "moved"}, "owner"); err != nil {
		t.Fatal(err)
	}
	svc.Wait()
	ks := keys(t, e.bucket("r2"))
	for _, k := range []string{"moved/" + publish.LatestKey, "moved/" + publish.NucleiLatestKey, "moved/" + publish.SecurityLatestKey} {
		if !slices.Contains(ks, k) {
			t.Fatalf("the bucket holds %v, not %s", ks, k)
		}
	}
}

// A tick of each kind publishes to every location: none has a switch to be on.
func TestEachTickPushesToEveryLocation(t *testing.T) {
	e := newEnv(t)
	var now time.Time
	svc := securitySet(t, e, &now)
	e.seedArchive()
	e.storeImport(batch("a", "Nginx"))
	if _, err := svc.Make(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.addTarget(svc, "a")
	e.addTarget(svc, "b")
	background(t, svc) // after the adds: nothing was pushed by them
	if res, err := svc.PushAll(t.Context(), false, "test"); err != nil || len(res) != 2 {
		t.Fatalf("the catalogue's push to all: %+v %v", res, err)
	}
	for _, name := range []string{"a", "b"} {
		if ks := keys(t, e.bucket(name)); !slices.Contains(ks, publish.LatestKey) || slices.Contains(ks, publish.NucleiLatestKey) || slices.Contains(ks, publish.SecurityLatestKey) {
			t.Fatalf("%s holds %v after the catalogue's push", name, ks)
		}
	}
	svc.StartNucleiPushAll(catalog.BySchedule)
	svc.Wait()
	svc.StartSecurityPushAll(catalog.BySchedule)
	svc.Wait()
	for _, name := range []string{"a", "b"} {
		if !e.holdsThree(name) {
			t.Fatalf("%s holds %v", name, keys(t, e.bucket(name)))
		}
	}
}

// addTarget adds a location named name on the bucket of the same name.
func (e *env) addTarget(svc *catalog.Service, name string) int32 {
	e.t.Helper()
	return e.add(svc, name, "")
}
