package catalog_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/secset"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func TestMakingTheSecuritySetIsATask(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.pushSvc(&at)
	background(t, svc)
	entered, gate := make(chan struct{}), make(chan struct{})
	defer catalog.SetSecurityAfterPart(func(kept int) error {
		if kept == 2 {
			close(entered)
			<-gate
		}
		return nil
	})()
	svc.StartSecuritySet(catalog.BySchedule)
	<-entered
	got := e.tasksOf(store.TaskMakeSecuritySet)
	if len(got) != 1 || got[0].Status != store.TaskRunning || got[0].Step != "Parts" || got[0].Done < 1 || got[0].StartedBy != catalog.BySchedule ||
		got[0].TargetID != 0 {
		t.Fatalf("while it runs: %+v", got)
	}
	close(gate)
	svc.Wait()
	got = e.tasksOf(store.TaskMakeSecuritySet)
	set := e.storedSecurity()
	if len(got) != 1 || got[0].Status != store.TaskDone || got[0].StartedBy != catalog.BySchedule || got[0].FinishedAt.IsZero() ||
		!strings.HasPrefix(got[0].Result, "Set of "+set.Pointer.MadeAt+": ") || !strings.Contains(got[0].Result, " parts, ") {
		t.Fatalf("after it: %+v", got)
	}
}

func TestAMakeThatWaitsRecordsOnlyForAPerson(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	e.exec(`UPDATE sec_feeds SET version = '' WHERE name = 'cvelist'`)
	made, waits, err := svc.MakeSecuritySet(t.Context(), "owner")
	if err != nil || made || waits == "" {
		t.Fatalf("%v %q %v", made, waits, err)
	}
	got := e.tasksOf(store.TaskMakeSecuritySet)
	if len(got) != 1 || got[0].Status != store.TaskNothing || got[0].StartedBy != "owner" || got[0].Result != "Not made: "+waits {
		t.Fatalf("by a person: %+v", got)
	}
	if _, _, err := svc.MakeSecuritySet(t.Context(), catalog.BySchedule); err != nil {
		t.Fatal(err)
	}
	if got = e.tasksOf(store.TaskMakeSecuritySet); len(got) != 1 {
		t.Fatalf("by the schedule: %+v", got)
	}
}

func TestACurrentSetMakesNoTaskOnTheTick(t *testing.T) {
	e := newEnv(t)
	var at = securityMadeAt
	svc := securitySet(t, e, &at)
	background(t, svc)
	before := len(e.tasksOf(store.TaskMakeSecuritySet))
	tickSecurity(svc)
	tickSecurity(svc)
	if got := e.tasksOf(store.TaskMakeSecuritySet); len(got) != before {
		t.Fatalf("a tick over a current set: %+v", got)
	}
	if _, err := svc.MakeNucleiIfPending(t.Context(), catalog.BySchedule); err != nil {
		t.Fatal(err)
	}
	if made, waits, err := svc.MakeSecuritySet(t.Context(), "owner"); err != nil || made || waits != "" {
		t.Fatalf("%v %q %v", made, waits, err)
	}
	got := e.tasksOf(store.TaskMakeSecuritySet)
	if len(got) != before+1 || got[0].Status != store.TaskNothing || got[0].Result != "The stored set is current" {
		t.Fatalf("by a person: %+v", got)
	}
}

func TestASecurityPublishMakesTheSetFirst(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.pushSvc(&at)
	id := e.add(svc, "r2", "")
	background(t, svc)
	svc.StartSecurityPush(id, "owner")
	svc.Wait()
	made := e.tasksOf(store.TaskMakeSecuritySet)
	pub := e.tasksOf(store.TaskPublishSecurity)
	if len(made) != 1 || made[0].Status != store.TaskDone || made[0].StartedBy != "owner" || len(pub) != 1 || pub[0].Status != store.TaskDone ||
		pub[0].StartedBy != "owner" || made[0].ID > pub[0].ID {
		t.Fatalf("make %+v, publish %+v", made, pub)
	}
	set := e.storedSecurity()
	e.holdsSet("r2", set.Pointer, set.Raw)
}

func TestASecurityPublishOfAnOlderFormatSetMakesItAgain(t *testing.T) {
	e := newEnv(t)
	var at = securityMadeAt
	svc := securitySet(t, e, &at)
	id := e.add(svc, "r2", "")
	v2 := e.storedSecurity()
	v1 := strings.Replace(v2.Raw, secset.Format, secset.FormatV1, 1)
	if v1 == v2.Raw {
		t.Fatalf("no format in %.80s", v2.Raw)
	}
	e.exec(`UPDATE sec_set SET pointer = $1`, v1)
	if err := e.bucket("r2").WriteAll(t.Context(), "v1/security/latest.json", []byte(v1), nil); err != nil {
		t.Fatal(err)
	}
	before := len(e.tasksOf(store.TaskMakeSecuritySet))
	background(t, svc)
	svc.StartSecurityPush(id, "owner")
	svc.Wait()
	made := e.tasksOf(store.TaskMakeSecuritySet)
	pub := e.tasksOf(store.TaskPublishSecurity)
	if len(made) != before+1 || made[0].Status != store.TaskDone || made[0].StartedBy != "owner" || len(pub) != 1 || pub[0].Status != store.TaskDone {
		t.Fatalf("make %+v, publish %+v", made, pub)
	}
	set := e.storedSecurity()
	if set.Pointer.Format != secset.Format {
		t.Fatalf("stored %s", set.Pointer.Format)
	}
	e.holdsSet("r2", set.Pointer, set.Raw)
}

func TestMakingTheTemplatesIsATask(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	e.seedArchive()
	id := e.add(svc, "r2", "")
	sources, err := e.st.NucleiSources(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if r := svc.PushNuclei(t.Context(), id, "owner"); r.Outcome != catalog.Pushed {
		t.Fatalf("%+v", r)
	}
	made := e.tasksOf(store.TaskMakeTemplates)
	pub := e.tasksOf(store.TaskPublishTemplates)
	if len(made) != 1 || made[0].Status != store.TaskDone || made[0].StartedBy != "owner" || made[0].Step != "Sources" ||
		made[0].Total != int64(len(sources)) || made[0].Result != "1 archives, 2 templates" || len(pub) != 1 || pub[0].Status != store.TaskDone {
		t.Fatalf("make %+v, publish %+v (%d sources)", made, pub, len(sources))
	}
	// the schedule's tick has nothing to make: no task
	background(t, svc)
	if _, err := svc.MakeNucleiIfPending(t.Context(), catalog.BySchedule); err != nil {
		t.Fatal(err)
	}
	if got := e.tasksOf(store.TaskMakeTemplates); len(got) != 1 {
		t.Fatalf("%+v", got)
	}
}

func TestAFailedSecurityMakeIsAFailedTask(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.securitySvc(&at)
	defer catalog.SetSecurityRead(func(_ context.Context, _ *store.Store, _ int, _ func(secset.Row) error) (store.SecSetInputs, error) {
		return store.SecSetInputs{}, errors.New("the read is refused")
	})()
	if _, _, err := svc.MakeSecuritySet(t.Context(), catalog.BySchedule); err == nil {
		t.Fatal("no error")
	}
	got := e.tasksOf(store.TaskMakeSecuritySet)
	if len(got) != 1 || got[0].Status != store.TaskFailed || got[0].Error != "the read is refused" || got[0].StartedBy != catalog.BySchedule {
		t.Fatalf("%+v", got)
	}
	if _, _, err := svc.MakeSecuritySet(t.Context(), catalog.BySchedule); err == nil {
		t.Fatal("no error")
	}
	if got = e.tasksOf(store.TaskMakeSecuritySet); len(got) != 1 || got[0].Repeats != 1 {
		t.Fatalf("a repeated failure: %+v", got)
	}
}

func TestAMakeThatIsOnlyAPreconditionRecordsNothingWhenNotNeeded(t *testing.T) {
	e := newEnv(t)
	var at = securityMadeAt
	svc := securitySet(t, e, &at)
	id := e.add(svc, "r2", "")
	background(t, svc)
	before := len(e.tasksOf(store.TaskMakeSecuritySet))
	svc.StartSecurityPush(id, "owner") // a press of Publish
	svc.Wait()
	svc.StartSecuritySet("owner") // "Publish all"
	svc.Wait()
	if got := e.tasksOf(store.TaskMakeSecuritySet); len(got) != before {
		t.Fatalf("a make that was not needed: %+v", got)
	}
	if got := e.tasksOf(store.TaskPublishSecurity); len(got) != 2 || got[1].Status != store.TaskDone || got[0].Status != store.TaskNothing {
		t.Fatalf("the two publishes: %+v", got)
	}
}

func TestAMakeThatWaitsForAPublishIsRecordedForAPerson(t *testing.T) {
	e := newEnv(t)
	fillSecurity(t, e, securityAt)
	at := securityMadeAt
	svc := e.pushSvc(&at)
	id := e.add(svc, "r2", "")
	e.exec(`UPDATE sec_feeds SET version = '' WHERE name = 'cvelist'`)
	background(t, svc)
	svc.StartSecurityPush(id, "owner")
	svc.Wait()
	got := e.tasksOf(store.TaskMakeSecuritySet)
	if len(got) != 1 || got[0].Status != store.TaskNothing || got[0].StartedBy != "owner" || !strings.HasPrefix(got[0].Result, "Not made: ") {
		t.Fatalf("%+v", got)
	}
	svc.StartSecuritySet(catalog.BySchedule)
	svc.Wait()
	if got = e.tasksOf(store.TaskMakeSecuritySet); len(got) != 1 {
		t.Fatalf("the schedule's wait: %+v", got)
	}
}
