package catalog_test

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// tasksOf is the tasks of one kind, newest first.
func (e *env) tasksOf(kind store.TaskKind) []store.Task {
	e.t.Helper()
	return e.tasks(store.TaskFilter{Kind: kind})
}

// kit is one kind of publish with content to publish to location "r2".
type kit struct {
	kind    store.TaskKind
	svc     *catalog.Service
	id      int32
	publish func(by string) catalog.PushResult
	prefix  string // the keys the publish writes its files under
	step    string // the step it reports while it writes them
	total   func() int64
}

func newKit(t *testing.T, kind store.TaskKind) (*env, *kit) {
	t.Helper()
	e := newEnv(t)
	k := &kit{kind: kind}
	switch kind {
	case store.TaskPublishCatalogue:
		k.svc = e.svc()
		k.id = e.add(k.svc, "r2", "")
		if _, _, v, err := k.svc.Import(t.Context(), withIcons("a", map[string]string{"A.svg": svgOf("a"), "B.png": pngData, "C.svg": svgOf("c")}), nil, "test"); err != nil || v != 1 {
			t.Fatalf("made %d: %v", v, err)
		}
		k.publish = func(by string) catalog.PushResult { return k.svc.PushNow(t.Context(), k.id, by) }
		k.prefix, k.step = "v1/icons/", "Icons"
		k.total = func() int64 { return 3 }
	case store.TaskPublishTemplates:
		k.svc = e.svc()
		e.seedArchive()
		k.id = e.add(k.svc, "r2", "")
		k.publish = func(by string) catalog.PushResult { return k.svc.PushNuclei(t.Context(), k.id, by) }
		k.prefix, k.step = publish.NucleiArchivesPrefix, "Archives"
		k.total = func() int64 { return int64(len(e.archivesIn("r2"))) }
	case store.TaskPublishSecurity:
		var at time.Time
		k.svc = securitySet(t, e, &at)
		k.id = e.add(k.svc, "r2", "")
		k.publish = func(by string) catalog.PushResult { return k.svc.PushSecurity(t.Context(), k.id, true, by) }
		k.prefix, k.step = publish.SecurityPartsPrefix, "Parts"
		k.total = func() int64 { return int64(len(e.storedSecurity().Pointer.Parts)) }
	}
	return e, k
}

// blockWrites makes the first write under prefix to bucket wait until release is called.
func blockWrites(e *env, bucket, prefix string) (entered <-chan struct{}, release func()) {
	in, gate := make(chan struct{}), make(chan struct{})
	var once, free sync.Once
	e.hook(bucket).set(func(key string) error {
		if strings.HasPrefix(key, prefix) {
			once.Do(func() { close(in) })
			<-gate
		}
		return nil
	}, nil)
	return in, func() { free.Do(func() { close(gate) }) }
}

var publishKinds = []store.TaskKind{store.TaskPublishCatalogue, store.TaskPublishTemplates, store.TaskPublishSecurity}

func TestPublishingByAPersonIsATask(t *testing.T) {
	for _, kind := range publishKinds {
		t.Run(string(kind), func(t *testing.T) {
			e, k := newKit(t, kind)
			entered, release := blockWrites(e, "r2", k.prefix)
			defer release()
			res := make(chan catalog.PushResult, 1)
			go func() { res <- k.publish("owner") }()
			<-entered
			waitFor(t, "the task to show its step", func() bool {
				got := e.tasksOf(kind)
				return len(got) == 1 && got[0].Step == k.step && got[0].Total > 0
			})
			got := e.tasksOf(kind)[0]
			if got.Status != store.TaskRunning || !got.FinishedAt.IsZero() || got.StartedBy != "owner" || got.TargetID != k.id ||
				got.TargetName != "r2" {
				t.Fatalf("while it runs: %+v", got)
			}
			total := got.Total
			release()
			if r := <-res; r.Outcome != catalog.Pushed {
				t.Fatalf("%+v", r)
			}
			if total != k.total() {
				t.Fatalf("the step's total was %d, the files published are %d", total, k.total())
			}
			all := e.tasksOf(kind)
			if len(all) != 1 {
				t.Fatalf("%+v", all)
			}
			got = all[0]
			if got.Status != store.TaskDone || got.FinishedAt.IsZero() || got.StartedBy != "owner" || got.Error != "" {
				t.Fatalf("after it: %+v", got)
			}
			want := map[store.TaskKind]string{store.TaskPublishCatalogue: "version 1", store.TaskPublishTemplates: "revision",
				store.TaskPublishSecurity: "2026-12-15T00:30:00.000Z"}[kind]
			if !strings.Contains(got.Result, want) || strings.Contains(got.Result, "push") {
				t.Fatalf("result %q, want it to name %q and to say publish", got.Result, want)
			}
		})
	}
}

func TestPublishingAgainByAPersonSaysNothingToDo(t *testing.T) {
	for _, kind := range publishKinds {
		t.Run(string(kind), func(t *testing.T) {
			e, k := newKit(t, kind)
			k.publish("owner")
			if r := k.publish("owner"); r.Outcome != catalog.UpToDate {
				t.Fatalf("%+v", r)
			}
			got := e.tasksOf(kind)
			if len(got) != 2 || got[0].Status != store.TaskNothing || !strings.Contains(got[0].Result, "already") || got[1].Status != store.TaskDone {
				t.Fatalf("%+v", got)
			}
		})
	}
}

// allKinds is a service with a version, a template set and a security set, all three published
// to "r2" by "owner" (no background yet).
func allKinds(t *testing.T) (*env, *catalog.Service, int32, *time.Time) {
	t.Helper()
	e := newEnv(t)
	var at time.Time
	svc := securitySet(t, e, &at)
	e.seedArchive()
	id := e.add(svc, "r2", "")
	if _, _, v, err := svc.Import(t.Context(), withIcons("a", map[string]string{"A.svg": svgOf("a")}), nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	for _, r := range []catalog.PushResult{svc.PushNow(t.Context(), id, "owner"), svc.PushNuclei(t.Context(), id, "owner"),
		svc.PushSecurity(t.Context(), id, true, "owner")} {
		if r.Outcome != catalog.Pushed {
			t.Fatalf("%+v", r)
		}
	}
	return e, svc, id, &at
}

func (e *env) taskCount() int {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM tasks`)
}

func tick(svc *catalog.Service) {
	svc.StartPushAll(true, catalog.BySchedule)
	svc.StartSecuritySet(catalog.BySchedule)
	svc.StartNucleiPushAll(catalog.BySchedule)
	svc.Wait()
}

func TestAScheduledPublishWithNothingToDoRecordsNothing(t *testing.T) {
	e, svc, _, _ := allKinds(t)
	before := e.taskCount()
	// the three publishes, and the makes they and the fixtures started
	if n := e.count(`SELECT count(*) FROM tasks WHERE kind LIKE 'publish-%'`); n != 3 {
		t.Fatalf("%d publish tasks after three publishes", n)
	}
	background(t, svc)
	for range 3 {
		tick(svc)
	}
	if n := e.taskCount(); n != before {
		t.Fatalf("%d tasks after three ticks that had nothing to do, was %d: %+v", n, before, e.tasks(store.TaskFilter{}))
	}
}

func TestAScheduledPublishThatWorksIsATask(t *testing.T) {
	e, svc, id, _ := allKinds(t)
	background(t, svc)
	// a new version (its follow-up publish is the schedule's), a new revision, a new set
	if _, _, v, err := svc.Import(t.Context(), withIcons("b", map[string]string{"A.svg": svgOf("a"), "D.svg": svgOf("d")}), nil, "test"); err != nil || v != 2 {
		t.Fatalf("made %d: %v", v, err)
	}
	svc.Wait()
	e.decideNuclei("cves/b.yaml", "disallow")
	e.remakeSecurity(svc, 1)
	tick(svc)
	for _, kind := range publishKinds {
		got := e.tasksOf(kind)
		if len(got) != 2 || got[0].StartedBy != catalog.BySchedule || got[0].Status != store.TaskDone || got[0].TargetID != id ||
			got[1].StartedBy != "owner" {
			t.Errorf("%s: %+v", kind, got)
		}
	}
}

func TestAFailingScheduledPublishFoldsItsRepeats(t *testing.T) {
	for _, kind := range publishKinds {
		t.Run(string(kind), func(t *testing.T) {
			e, k := newKit(t, kind)
			background(t, k.svc)
			e.hook("r2").set(func(string) error { return errDenied }, nil)
			if kind == store.TaskPublishCatalogue {
				// the follow-up of a new version is the first failure
				if _, _, v, err := k.svc.Import(t.Context(), withIcons("b", map[string]string{"A.svg": svgOf("a")}), nil, "test"); err != nil || v != 2 {
					t.Fatalf("made %d: %v", v, err)
				}
				k.svc.Wait()
				tick(k.svc)
				tick(k.svc)
			} else {
				tick(k.svc)
				tick(k.svc)
				tick(k.svc)
			}
			got := e.tasksOf(kind)
			if len(got) != 1 || got[0].Status != store.TaskFailed || got[0].Repeats != 2 || got[0].Error == "" || got[0].StartedBy != catalog.BySchedule {
				t.Fatalf("after three failures: %+v", got)
			}
			e.hook("r2").set(nil, nil)
			tick(k.svc)
			got = e.tasksOf(kind)
			if len(got) != 2 || got[0].Status != store.TaskDone || got[1].Status != store.TaskFailed || got[1].Repeats != 2 {
				t.Fatalf("after the writes work: %+v", got)
			}
		})
	}
}

func TestAPublishWhileOneRunsIsRecordedAsNothing(t *testing.T) {
	for _, kind := range publishKinds {
		t.Run(string(kind), func(t *testing.T) {
			e, k := newKit(t, kind)
			entered, release := blockWrites(e, "r2", k.prefix)
			defer release()
			res := make(chan catalog.PushResult, 1)
			go func() { res <- k.publish("owner") }()
			<-entered
			if r := k.publish("ann"); r.Outcome != catalog.Busy {
				t.Fatalf("%+v", r)
			}
			if r := k.publish(catalog.BySchedule); r.Outcome != catalog.Busy {
				t.Fatalf("%+v", r)
			}
			got := e.tasksOf(kind)
			if len(got) != 2 {
				t.Fatalf("%+v", got)
			}
			if busy := got[1]; busy.StartedBy != "ann" || busy.Status != store.TaskNothing || busy.Result != "A publish or a check of it runs now; press Publish again" {
				t.Fatalf("the busy one: %+v", busy)
			}
			if running := got[0]; running.StartedBy != "owner" || running.Status != store.TaskRunning {
				t.Fatalf("the running one: %+v", running)
			}
			release()
			<-res
		})
	}
}

func TestTheTemplatesAheadRefusalIsAFailedTask(t *testing.T) {
	e, k := newKit(t, store.TaskPublishTemplates)
	if r := k.publish("owner"); r.Outcome != catalog.Pushed {
		t.Fatalf("%+v", r)
	}
	backup := e.revision()
	e.decideNuclei("cves/a.yaml", "disallow")
	if r := k.publish("owner"); r.Outcome != catalog.Pushed {
		t.Fatalf("%+v", r)
	}
	e.decideNuclei("cves/a.yaml", "allow")
	e.exec(`UPDATE nuclei_state SET revision = $1`, backup)
	r := k.publish("ann")
	if r.Outcome != catalog.Ahead {
		t.Fatalf("%+v", r)
	}
	got := e.tasksOf(store.TaskPublishTemplates)[0]
	if got.Status != store.TaskFailed || got.StartedBy != "ann" || got.Error == "" || !strings.Contains(got.Error, "above this database's") {
		t.Fatalf("%+v", got)
	}
}

func TestSavingALocationRecordsItsThreePublishesUnderTheUser(t *testing.T) {
	e, svc, id, _ := allKinds(t)
	background(t, svc)
	before := e.count(`SELECT count(*) FROM tasks WHERE kind LIKE 'publish-%'`)
	in := catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Region: "auto", Bucket: "r2"}
	if err := svc.EditTarget(t.Context(), id, in, "ann"); err != nil {
		t.Fatal(err)
	}
	svc.Wait()
	var got []store.Task
	for _, kind := range publishKinds {
		got = append(got, e.tasksOf(kind)[0])
	}
	if n := e.count(`SELECT count(*) FROM tasks WHERE kind LIKE 'publish-%'`); n != before+3 {
		t.Fatalf("%d publish tasks, want %d", n, before+3)
	}
	kinds := map[store.TaskKind]bool{}
	for _, k := range got {
		kinds[k.Kind] = true
		if k.StartedBy != "ann" || k.TargetID != id || k.Status == store.TaskRunning {
			t.Errorf("%+v", k)
		}
	}
	if len(kinds) != 3 {
		t.Fatalf("kinds %v", kinds)
	}
}

func TestAddingALocationRecordsItsThreePublishesUnderTheUser(t *testing.T) {
	e, svc, _, _ := allKinds(t)
	background(t, svc)
	id, err := svc.AddTarget(t.Context(), catalog.TargetInput{Name: "r3", Endpoint: "https://s3.example", Region: "auto", Bucket: "r3",
		AccessKey: "a", SecretKey: "s"}, "ann")
	if err != nil {
		t.Fatal(err)
	}
	svc.Wait()
	got := e.tasks(store.TaskFilter{TargetID: id})
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	for _, k := range got {
		if k.StartedBy != "ann" || k.TargetName != "r3" || k.Status != store.TaskDone {
			t.Errorf("%+v", k)
		}
	}
}

// The three kinds are independent: a catalogue publish that fails leaves the templates' and the
// security data's publishes to the same location, and its error is the catalogue's alone.
func TestTheOtherKindsArePublishedWhileTheCataloguesPublishFails(t *testing.T) {
	e := newEnv(t)
	var at time.Time
	svc := securitySet(t, e, &at)
	e.seedArchive()
	id := e.add(svc, "r2", "")
	if _, _, v, err := svc.Import(t.Context(), withIcons("a", map[string]string{"A.svg": svgOf("a")}), nil, "test"); err != nil || v != 1 {
		t.Fatalf("made %d: %v", v, err)
	}
	e.hook("r2").set(func(key string) error {
		if key == publish.LatestKey {
			return errDenied
		}
		return nil
	}, nil)
	if r := svc.PushNow(t.Context(), id, "owner"); r.Outcome != catalog.Failed {
		t.Fatalf("the catalogue: %+v", r)
	}
	if r := svc.PushNuclei(t.Context(), id, "owner"); r.Outcome != catalog.Pushed {
		t.Fatalf("the templates: %+v", r)
	}
	if r := svc.PushSecurity(t.Context(), id, true, "owner"); r.Outcome != catalog.Pushed {
		t.Fatalf("the security data: %+v", r)
	}
	if _, raw := e.nucleiPointerIn("r2"); raw == "" {
		t.Error("the bucket holds no templates pointer")
	}
	set := e.storedSecurity()
	e.holdsSet("r2", set.Pointer, set.Raw)
	if _, last := e.pushed("r2"); last == "" {
		t.Error("the catalogue's failure is not on the location")
	}
	if n := e.nucleiTarget("r2"); n.err != "" {
		t.Errorf("the templates carry the catalogue's failure: %q", n.err)
	}
	if s := e.securityTarget("r2"); s.err != "" || s.pointer != set.Raw {
		t.Errorf("the security data: %+v", s)
	}
}
