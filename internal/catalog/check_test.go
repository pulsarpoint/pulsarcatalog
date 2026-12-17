package catalog_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// checkOf is the last check recorded of one kind of location id; the test fails when there is none.
func (e *env) checkOf(id int32, kind store.CheckKind) store.TargetCheck {
	e.t.Helper()
	got, err := e.st.TargetChecks(e.t.Context(), []int32{id})
	if err != nil {
		e.t.Fatal(err)
	}
	c, ok := got[id][kind]
	if !ok {
		e.t.Fatalf("no check of the %s is recorded", kind)
	}
	return c
}

// checks counts the checks recorded of location id.
func (e *env) checks(id int32) int {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM target_checks WHERE target_id = $1`, id)
}

// statusOf is the state of one kind of location id as the list works it out.
func (e *env) statusOf(svc *catalog.Service, id int32, kind store.CheckKind) catalog.KindStatus {
	e.t.Helper()
	t, err := e.st.PublishTarget(e.t.Context(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	all, err := svc.TargetStatuses(e.t.Context(), []store.PublishTarget{t})
	if err != nil {
		e.t.Fatal(err)
	}
	return all[id][kind]
}

var checkKinds = []store.CheckKind{store.CheckCatalogue, store.CheckTemplates, store.CheckSecurity}

// keysUnder lists the keys of the bucket named name under prefix.
func (e *env) keysUnder(name, prefix string) []string {
	var out []string
	for _, k := range keys(e.t, e.bucket(name)) {
		if strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	return out
}

func TestACheckAfterAPublishSaysInSync(t *testing.T) {
	cases := []struct {
		kind  store.TaskKind
		check store.CheckKind
		extra int // files besides the kit's total: the catalogue's version file
	}{
		{store.TaskPublishCatalogue, store.CheckCatalogue, 1},
		{store.TaskPublishTemplates, store.CheckTemplates, 0},
		{store.TaskPublishSecurity, store.CheckSecurity, 0},
	}
	for _, c := range cases {
		t.Run(string(c.check), func(t *testing.T) {
			e, k := newKit(t, c.kind)
			if r := k.publish("owner"); r.Outcome != catalog.Pushed {
				t.Fatalf("%+v", r)
			}
			svc := k.svc
			svc.CheckTarget(t.Context(), k.id, "owner")
			got := e.checkOf(k.id, c.check)
			if got.Found != store.FoundPointer || got.Files != int(k.total())+c.extra || got.Missing != 0 || got.Error != "" {
				t.Fatalf("%+v, want %d files", got, k.total()+int64(c.extra))
			}
			if st := e.statusOf(svc, k.id, c.check); st.State != catalog.StateInSync || st.Remote == nil {
				t.Fatalf("%+v", st)
			}
			tasks := e.tasksOf(store.TaskCheck)
			if len(tasks) != 1 || tasks[0].Status != store.TaskDone || tasks[0].StartedBy != "owner" || tasks[0].TargetID != k.id {
				t.Fatalf("%+v", tasks)
			}
			for _, word := range []string{"catalogue: ", "templates: ", "security: ", string(c.check) + ": in sync"} {
				if !strings.Contains(tasks[0].Result, word) {
					t.Errorf("the result %q does not say %q", tasks[0].Result, word)
				}
			}
		})
	}
}

func TestACheckFindsAMissingFile(t *testing.T) {
	t.Run("an icon", func(t *testing.T) {
		e, svc, id, _ := allKinds(t)
		icons := e.keysUnder("r2", publish.IconsPrefix)
		if len(icons) == 0 {
			t.Fatal("no icon was published")
		}
		if err := e.bucket("r2").Delete(t.Context(), icons[0]); err != nil {
			t.Fatal(err)
		}
		svc.CheckTarget(t.Context(), id, "owner")
		if c := e.checkOf(id, store.CheckCatalogue); c.Missing != 1 || c.Files != len(icons)+1 {
			t.Fatalf("%+v", c)
		}
		if st := e.statusOf(svc, id, store.CheckCatalogue); st.State != catalog.StateIncomplete || st.Missing != 1 {
			t.Fatalf("%+v", st)
		}
		for _, k := range []store.CheckKind{store.CheckTemplates, store.CheckSecurity} {
			if st := e.statusOf(svc, id, k); st.State != catalog.StateInSync {
				t.Errorf("%s: %+v", k, st)
			}
		}
	})
	t.Run("an archive", func(t *testing.T) {
		e, svc, id, _ := allKinds(t)
		archives := e.archivesIn("r2")
		if err := e.bucket("r2").Delete(t.Context(), archives[0]); err != nil {
			t.Fatal(err)
		}
		svc.CheckTarget(t.Context(), id, "owner")
		if c := e.checkOf(id, store.CheckTemplates); c.Missing != 1 || c.Files != len(archives) {
			t.Fatalf("%+v", c)
		}
		if st := e.statusOf(svc, id, store.CheckTemplates); st.State != catalog.StateIncomplete {
			t.Fatalf("%+v", st)
		}
	})
	t.Run("a part", func(t *testing.T) {
		e, svc, id, _ := allKinds(t)
		set := e.storedSecurity()
		if err := e.bucket("r2").Delete(t.Context(), publish.SecurityPartKey(set.Pointer.Parts[0].SHA256)); err != nil {
			t.Fatal(err)
		}
		svc.CheckTarget(t.Context(), id, "owner")
		if c := e.checkOf(id, store.CheckSecurity); c.Missing != 1 || c.Files != len(set.Pointer.Parts) {
			t.Fatalf("%+v", c)
		}
		if st := e.statusOf(svc, id, store.CheckSecurity); st.State != catalog.StateIncomplete {
			t.Fatalf("%+v", st)
		}
	})
}

func TestACheckFindsAFileOfAnotherSize(t *testing.T) {
	e, svc, id, _ := allKinds(t)
	set := e.storedSecurity()
	key := publish.SecurityPartKey(set.Pointer.Parts[0].SHA256)
	data, err := e.bucket("r2").ReadAll(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.bucket("r2").WriteAll(t.Context(), key, data[:len(data)-1], nil); err != nil {
		t.Fatal(err)
	}
	svc.CheckTarget(t.Context(), id, "owner")
	if c := e.checkOf(id, store.CheckSecurity); c.Missing != 1 {
		t.Fatalf("%+v", c)
	}
	if st := e.statusOf(svc, id, store.CheckSecurity); st.State != catalog.StateIncomplete {
		t.Fatalf("%+v", st)
	}
}

func TestACheckOfAnEmptyBucketSaysNever(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	svc.CheckTarget(t.Context(), id, "owner")
	for _, k := range checkKinds {
		if c := e.checkOf(id, k); c.Found != store.FoundNone || c.Files != 0 {
			t.Errorf("%s: %+v", k, c)
		}
		if st := e.statusOf(svc, id, k); st.State != catalog.StateNever || st.Remote != nil {
			t.Errorf("%s: %+v", k, st)
		}
	}
	if tasks := e.tasksOf(store.TaskCheck); len(tasks) != 1 || tasks[0].Status != store.TaskDone || !strings.Contains(tasks[0].Result, "never published") {
		t.Fatalf("%+v", tasks)
	}
}

func TestACheckThatCannotListSaysSo(t *testing.T) {
	e, svc, id, _ := allKinds(t)
	h := e.hook("r2")
	h.mu.Lock()
	h.list = func() error { return errDenied }
	h.mu.Unlock()
	svc.CheckTarget(t.Context(), id, "owner")
	for _, k := range checkKinds {
		c := e.checkOf(id, k)
		if c.Found != store.FoundError || !strings.Contains(c.Error, "may lack the list permission") {
			t.Errorf("%s: %+v", k, c)
		}
		st := e.statusOf(svc, id, k)
		if st.State != catalog.StateCheckFailed || !strings.Contains(st.Reason, "list permission") {
			t.Errorf("%s: %+v", k, st)
		}
	}
	tasks := e.tasksOf(store.TaskCheck)
	if len(tasks) != 1 || tasks[0].Status != store.TaskFailed || !strings.Contains(tasks[0].Error, "list permission") {
		t.Fatalf("%+v", tasks)
	}
}

func TestACheckThatCannotReadSaysSo(t *testing.T) {
	e, svc, id, _ := allKinds(t)
	h := e.hook("r2")
	h.mu.Lock()
	h.read = func(context.Context, string) error { return errDenied }
	h.mu.Unlock()
	svc.CheckTarget(t.Context(), id, "owner")
	for _, k := range checkKinds {
		if st := e.statusOf(svc, id, k); st.State != catalog.StateCheckFailed || st.Reason == "" {
			t.Errorf("%s: %+v", k, st)
		}
	}
	if tasks := e.tasksOf(store.TaskCheck); len(tasks) != 1 || tasks[0].Status != store.TaskFailed {
		t.Fatalf("%+v", tasks)
	}
	for _, s := range []string{"access-r2", "secret-r2"} {
		if strings.Contains(e.logged(), s) {
			t.Errorf("the log holds %q", s)
		}
	}
}

func TestACheckWritesNothing(t *testing.T) {
	prepare := map[string]func(t *testing.T) (*env, *catalog.Service, int32){
		"in sync": func(t *testing.T) (*env, *catalog.Service, int32) {
			e, svc, id, _ := allKinds(t)
			return e, svc, id
		},
		"behind": func(t *testing.T) (*env, *catalog.Service, int32) {
			e, svc, id, _ := allKinds(t)
			if _, _, v, err := svc.Import(t.Context(), withIcons("b", map[string]string{"A.svg": svgOf("a"), "D.svg": svgOf("d")}), nil, "test"); err != nil || v != 2 {
				t.Fatalf("made %d: %v", v, err)
			}
			e.decideNuclei("cves/b.yaml", "disallow")
			return e, svc, id
		},
		"incomplete": func(t *testing.T) (*env, *catalog.Service, int32) {
			e, svc, id, _ := allKinds(t)
			for _, prefix := range []string{publish.IconsPrefix, publish.NucleiArchivesPrefix, publish.SecurityPartsPrefix} {
				if err := e.bucket("r2").Delete(t.Context(), e.keysUnder("r2", prefix)[0]); err != nil {
					t.Fatal(err)
				}
			}
			return e, svc, id
		},
		"empty": func(t *testing.T) (*env, *catalog.Service, int32) {
			e := newEnv(t)
			svc := e.svc()
			return e, svc, e.add(svc, "r2", "")
		},
	}
	for name, prep := range prepare {
		t.Run(name, func(t *testing.T) {
			e, svc, id := prep(t)
			rec := e.record("r2")
			svc.CheckTarget(t.Context(), id, "owner")
			ops := rec.take()
			if len(ops) == 0 || count(ops, "put ") != 0 || count(ops, "delete ") != 0 {
				t.Fatalf("calls %v", ops)
			}
		})
	}
}

func TestACheckLeavesOutAKindThatIsBeingPublished(t *testing.T) {
	e, svc, id, _ := allKinds(t)
	e.exec(`DELETE FROM target_checks WHERE target_id = $1`, id)
	lock, taken, err := e.st.TryLockSecurityPush(t.Context(), id)
	if err != nil || !taken {
		t.Fatalf("%v %v", taken, err)
	}
	svc.CheckTarget(t.Context(), id, "owner")
	got, err := e.st.TargetChecks(t.Context(), []int32{id})
	if err != nil {
		t.Fatal(err)
	}
	if _, there := got[id][store.CheckSecurity]; there || len(got[id]) != 2 {
		t.Fatalf("%+v", got[id])
	}
	tasks := e.tasksOf(store.TaskCheck)
	if len(tasks) != 1 || tasks[0].Status != store.TaskDone || !strings.Contains(tasks[0].Result, "security: being published") {
		t.Fatalf("%+v", tasks)
	}
	lock.Release()
	svc.CheckTarget(t.Context(), id, "owner")
	if c := e.checkOf(id, store.CheckSecurity); c.Found != store.FoundPointer {
		t.Fatalf("%+v", c)
	}
}

func TestACheckWhenEveryKindIsBeingPublishedRecordsNothingOnTheSchedule(t *testing.T) {
	e, svc, id, _ := allKinds(t)
	before := e.taskCount()
	for _, try := range []func(context.Context, int32) (*store.SessionLock, bool, error){e.st.TryLockPushTarget, e.st.TryLockNucleiPush, e.st.TryLockSecurityPush} {
		l, taken, err := try(t.Context(), id)
		if err != nil || !taken {
			t.Fatalf("%v %v", taken, err)
		}
		defer l.Release()
	}
	svc.CheckTarget(t.Context(), id, catalog.BySchedule)
	if n := e.taskCount(); n != before {
		t.Fatalf("%d tasks, was %d: %+v", n, before, e.tasksOf(store.TaskCheck))
	}
}

// captureStepsAfter records, at each listing made after the pointer key is written, the step
// of the newest task of kind: the publish's own listings come first, and its check's after.
func captureStepsAfter(e *env, bucket, pointerKey string, kind store.TaskKind) (steps func() []string) {
	var mu sync.Mutex
	var seen []string
	wrote := false
	h := e.hook(bucket)
	h.mu.Lock()
	h.write = func(key string) error {
		if key == pointerKey {
			mu.Lock()
			wrote = true
			mu.Unlock()
		}
		return nil
	}
	h.list = func() error {
		mu.Lock()
		w := wrote
		mu.Unlock()
		if w {
			if got := e.tasksOf(kind); len(got) > 0 {
				mu.Lock()
				seen = append(seen, got[0].Step)
				mu.Unlock()
			}
		}
		return nil
	}
	h.mu.Unlock()
	return func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

var pointerKeys = map[store.TaskKind]string{store.TaskPublishCatalogue: publish.LatestKey, store.TaskPublishTemplates: publish.NucleiLatestKey,
	store.TaskPublishSecurity: publish.SecurityLatestKey}

func TestAPublishEndsWithItsCheck(t *testing.T) {
	cases := map[store.TaskKind]store.CheckKind{store.TaskPublishCatalogue: store.CheckCatalogue, store.TaskPublishTemplates: store.CheckTemplates,
		store.TaskPublishSecurity: store.CheckSecurity}
	for _, kind := range publishKinds {
		t.Run(string(kind), func(t *testing.T) {
			e, k := newKit(t, kind)
			steps := captureStepsAfter(e, "r2", pointerKeys[kind], kind)
			if r := k.publish("owner"); r.Outcome != catalog.Pushed {
				t.Fatalf("%+v", r)
			}
			c := e.checkOf(k.id, cases[kind])
			if c.Found != store.FoundPointer || c.Missing != 0 || c.Files == 0 {
				t.Fatalf("%+v", c)
			}
			if st := e.statusOf(k.svc, k.id, cases[kind]); st.State != catalog.StateInSync {
				t.Fatalf("%+v", st)
			}
			found := false
			for _, s := range steps() {
				found = found || s == "Checking what the target holds"
			}
			if !found {
				t.Errorf("the task's steps at the listings after the pointer: %q", steps())
			}
			if got := e.tasksOf(kind); len(got) != 1 || got[0].Status != store.TaskDone {
				t.Fatalf("%+v", got)
			}
			if n := len(e.tasksOf(store.TaskCheck)); n != 0 {
				t.Errorf("%d check tasks: the check of a publish is a step of it", n)
			}
		})
	}
}

func TestAPublishWhoseCheckFailsIsStillDone(t *testing.T) {
	cases := map[store.TaskKind]store.CheckKind{store.TaskPublishCatalogue: store.CheckCatalogue, store.TaskPublishTemplates: store.CheckTemplates,
		store.TaskPublishSecurity: store.CheckSecurity}
	for _, kind := range publishKinds {
		t.Run(string(kind), func(t *testing.T) {
			e, k := newKit(t, kind)
			var mu sync.Mutex
			wrote := false
			h := e.hook("r2")
			h.mu.Lock()
			h.write = func(key string) error {
				if key == pointerKeys[kind] {
					mu.Lock()
					wrote = true
					mu.Unlock()
				}
				return nil
			}
			h.list = func() error {
				mu.Lock()
				defer mu.Unlock()
				if wrote {
					return errDenied
				}
				return nil
			}
			h.mu.Unlock()
			if r := k.publish("owner"); r.Outcome != catalog.Pushed {
				t.Fatalf("%+v", r)
			}
			if got := e.tasksOf(kind); len(got) != 1 || got[0].Status != store.TaskDone || got[0].Error != "" {
				t.Fatalf("%+v", got)
			}
			if st := e.statusOf(k.svc, k.id, cases[kind]); st.State != catalog.StateCheckFailed || !strings.Contains(st.Reason, "list permission") {
				t.Fatalf("%+v", st)
			}
		})
	}
}

func TestAScheduledPublishThatHadNothingToDoMakesNoCheck(t *testing.T) {
	e, svc, id, _ := allKinds(t)
	e.exec(`DELETE FROM target_checks WHERE target_id = $1`, id)
	background(t, svc)
	tick(svc)
	if n := e.checks(id); n != 0 {
		t.Fatalf("%d checks after a tick that published nothing", n)
	}
}

func TestChecksDueOnTheTick(t *testing.T) {
	e := newEnv(t)
	at := now
	svc := e.pushSvc(&at)
	id := e.add(svc, "r2", "")
	background(t, svc)
	svc.StartChecksDue()
	svc.Wait()
	if n := e.checks(id); n != 3 {
		t.Fatalf("%d checks", n)
	}
	tasks := e.tasksOf(store.TaskCheck)
	if len(tasks) != 1 || tasks[0].StartedBy != catalog.BySchedule || tasks[0].TargetID != id || tasks[0].Status != store.TaskDone {
		t.Fatalf("%+v", tasks)
	}
	svc.StartChecksDue()
	svc.Wait()
	if got := e.tasksOf(store.TaskCheck); len(got) != 1 {
		t.Fatalf("a second tick at once: %+v", got)
	}
	at = at.Add(25 * time.Hour)
	svc.StartChecksDue()
	svc.Wait()
	if got := e.tasksOf(store.TaskCheck); len(got) != 2 {
		t.Fatalf("25 hours on: %+v", got)
	}
	if c := e.checkOf(id, store.CheckSecurity); !c.CheckedAt.Equal(at.Truncate(time.Millisecond)) {
		t.Fatalf("checked at %v, the clock is %v", c.CheckedAt, at)
	}
}

func TestACheckOfAMovedLocationIsNotRecordedAndTheOldChecksGo(t *testing.T) {
	e, svc, id, _ := allKinds(t)
	if n := e.checks(id); n != 3 {
		t.Fatalf("%d checks after three publishes", n)
	}
	if err := svc.EditTarget(t.Context(), id, catalog.TargetInput{Name: "r2", Endpoint: "https://s3.example", Region: "auto", Bucket: "r3", Prefix: ""}, "owner"); err != nil {
		t.Fatal(err)
	}
	if n := e.checks(id); n != 0 {
		t.Fatalf("%d checks after the move", n)
	}
	if st := e.statusOf(svc, id, store.CheckCatalogue); st.State != catalog.StateUnchecked {
		t.Fatalf("%+v", st)
	}
}

// A bucket that does not exist reads every object as absent; the one listing a check makes before it
// says "never published" is what tells the two apart.
func TestACheckOfABucketThatCannotBeListedIsNeverNever(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	h := e.hook("r2")
	h.mu.Lock()
	h.list = func() error { return errDenied }
	h.mu.Unlock()
	svc.CheckTarget(t.Context(), id, "owner")
	for _, k := range checkKinds {
		c := e.checkOf(id, k)
		if c.Found != store.FoundError || c.Error == "" {
			t.Errorf("%s: %+v", k, c)
		}
		if st := e.statusOf(svc, id, k); st.State != catalog.StateCheckFailed || st.State == catalog.StateNever {
			t.Errorf("%s: %+v", k, st)
		}
	}
}

// A person's security publish that finds no set still checks the location.
func TestAPersonsSecurityPublishWithNoSetChecksTheLocation(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	id := e.add(svc, "r2", "")
	if r := svc.PushSecurity(t.Context(), id, true, catalog.BySchedule); r.Outcome != catalog.NoSet {
		t.Fatalf("%+v", r)
	}
	if n := e.checks(id); n != 0 {
		t.Fatalf("the schedule's publish recorded %d checks", n)
	}
	if r := svc.PushSecurity(t.Context(), id, true, "owner"); r.Outcome != catalog.NoSet {
		t.Fatalf("%+v", r)
	}
	if c := e.checkOf(id, store.CheckSecurity); c.Found != store.FoundNone {
		t.Fatalf("%+v", c)
	}
	if st := e.statusOf(svc, id, store.CheckSecurity); st.State != catalog.StateNever {
		t.Fatalf("%+v", st)
	}
}

// A check that could record nothing because recording failed is a failed task, not "a publish runs".
func TestACheckThatCannotRecordFails(t *testing.T) {
	e, svc, id, _ := allKinds(t)
	e.exec(`DELETE FROM target_checks WHERE target_id = $1`, id)
	e.exec(`CREATE FUNCTION refuse_checks() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'refused'; END $$`)
	e.exec(`CREATE TRIGGER refuse BEFORE INSERT ON target_checks FOR EACH ROW EXECUTE FUNCTION refuse_checks()`)
	svc.CheckTarget(t.Context(), id, "owner")
	tasks := e.tasksOf(store.TaskCheck)
	if len(tasks) != 1 || tasks[0].Status != store.TaskFailed || !strings.Contains(tasks[0].Error, "nothing was checked") {
		t.Fatalf("%+v", tasks)
	}
}

// A stop in the middle of a publish ends its task interrupted.
func TestAStopInTheMiddleOfAPublishEndsItsTaskInterrupted(t *testing.T) {
	e, k := newKit(t, store.TaskPublishCatalogue)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	e.hook("r2").set(func(string) error { cancel(); return errDenied }, nil)
	if r := k.svc.PushNow(ctx, k.id, "owner"); r.Outcome != catalog.Failed {
		t.Fatalf("%+v", r)
	}
	if got := e.tasksOf(store.TaskPublishCatalogue); len(got) != 1 || got[0].Status != store.TaskInterrupted {
		t.Fatalf("%+v", got)
	}
}
