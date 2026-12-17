package catalog_test

import (
	"errors"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/catalog"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func (e *env) tasks(f store.TaskFilter) []store.Task {
	e.t.Helper()
	got, _, err := e.st.Tasks(e.t.Context(), f, 1)
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

func TestAPersonsRunIsRecordedAtOnce(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	run := svc.Begin(t.Context(), store.TaskPublishSecurity, 4, "r2", "owner")
	got := e.tasks(store.TaskFilter{})
	if len(got) != 1 || got[0].Status != store.TaskRunning || got[0].StartedBy != "owner" || got[0].TargetName != "r2" ||
		got[0].TargetID != 4 || got[0].Kind != store.TaskPublishSecurity {
		t.Fatalf("after begin: %+v", got)
	}
	run.End(store.TaskDone, "set of today", nil)
	if got = e.tasks(store.TaskFilter{}); got[0].Status != store.TaskDone || got[0].Result != "set of today" || got[0].FinishedAt.IsZero() {
		t.Fatalf("after end: %+v", got)
	}
}

func TestAScheduledRunRecordsNothingUntilItWorks(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	run := svc.Begin(t.Context(), store.TaskPublishCatalogue, 1, "a", catalog.BySchedule)
	run.End(store.TaskNothing, "holds it already", nil)
	if got := e.tasks(store.TaskFilter{}); len(got) != 0 {
		t.Fatalf("a run that found nothing: %+v", got)
	}
	run = svc.Begin(t.Context(), store.TaskPublishCatalogue, 1, "a", catalog.BySchedule)
	if got := e.tasks(store.TaskFilter{}); len(got) != 0 {
		t.Fatalf("a run that has not stepped: %+v", got)
	}
	run.Step("Icons", 1, 10)
	if got := e.tasks(store.TaskFilter{}); len(got) != 1 || got[0].Status != store.TaskRunning || got[0].StartedBy != catalog.BySchedule || got[0].Step != "Icons" {
		t.Fatalf("a run that stepped: %+v", got)
	}
	run.End(store.TaskDone, "version 2", nil)

	run = svc.Begin(t.Context(), store.TaskPublishSecurity, 2, "b", catalog.BySchedule)
	run.End(store.TaskFailed, "", errors.New("denied"))
	got := e.tasks(store.TaskFilter{TargetID: 2})
	if len(got) != 1 || got[0].Status != store.TaskFailed || got[0].Error != "denied" || got[0].FinishedAt.IsZero() {
		t.Fatalf("a failing run: %+v", got)
	}
}

func TestAScheduledFailureThatRepeatsFolds(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	for range 3 {
		run := svc.Begin(t.Context(), store.TaskPublishTemplates, 1, "a", catalog.BySchedule)
		run.End(store.TaskFailed, "", errors.New("denied"))
	}
	got := e.tasks(store.TaskFilter{})
	if len(got) != 1 || got[0].Repeats != 2 || got[0].Error != "denied" {
		t.Fatalf("three failures: %+v", got)
	}
	// one that stepped before it failed folds as well, and leaves no row of its own
	run := svc.Begin(t.Context(), store.TaskPublishTemplates, 1, "a", catalog.BySchedule)
	run.Step("Archives", 0, 2)
	run.End(store.TaskFailed, "", errors.New("denied"))
	if got = e.tasks(store.TaskFilter{}); len(got) != 1 || got[0].Repeats != 3 {
		t.Fatalf("a failure after a step: %+v", got)
	}
	// another error is a row of its own
	run = svc.Begin(t.Context(), store.TaskPublishTemplates, 1, "a", catalog.BySchedule)
	run.End(store.TaskFailed, "", errors.New("timeout"))
	if got = e.tasks(store.TaskFilter{}); len(got) != 2 {
		t.Fatalf("another error: %+v", got)
	}
}

func TestProgressIsWrittenAtMostOnceASecond(t *testing.T) {
	e := newEnv(t)
	at := now
	svc := catalog.New(e.st, func() time.Time { return at }, catalog.WithLog(e.logf))
	writes := 0
	defer catalog.SetTaskStepHook(func() { writes++ })()
	run := svc.Begin(t.Context(), store.TaskPublishCatalogue, 1, "a", "owner")
	for i := range 7000 {
		at = at.Add(time.Millisecond)
		run.Step("Icons", int64(i), 7000)
	}
	if writes > 8 {
		t.Fatalf("%d writes for 7,000 steps", writes)
	}
	before := writes
	run.End(store.TaskDone, "done", nil)
	got := e.tasks(store.TaskFilter{})
	if got[0].Done != 6999 || got[0].Total != 7000 || got[0].Step != "Icons" || got[0].Status != store.TaskDone {
		t.Fatalf("the last step is lost: %+v", got[0])
	}
	if writes > 8 || writes < before {
		t.Fatalf("%d writes with the end's", writes)
	}
	// a change of text is written at once
	run = svc.Begin(t.Context(), store.TaskPublishCatalogue, 1, "a", "owner")
	run.Step("Icons", 1, 2)
	run.Step("Pointer", 0, 0)
	if got = e.tasks(store.TaskFilter{Status: store.TaskRunning}); len(got) != 1 || got[0].Step != "Pointer" {
		t.Fatalf("a change of text: %+v", got)
	}
}

func TestANilRunDoesNothing(t *testing.T) {
	var run *catalog.Run
	run.Step("Icons", 1, 2)
	run.End(store.TaskDone, "", nil)
}

func TestStartMarksRunningTasksInterrupted(t *testing.T) {
	e := newEnv(t)
	svc := e.svc()
	svc.Begin(t.Context(), store.TaskPublishCatalogue, 1, "a", "owner")
	done := svc.Begin(t.Context(), store.TaskCheck, 1, "a", "owner")
	done.End(store.TaskDone, "", nil)
	if err := svc.InterruptRunningTasks(t.Context()); err != nil {
		t.Fatal(err)
	}
	got := e.tasks(store.TaskFilter{})
	if len(got) != 2 || got[1].Status != store.TaskInterrupted || got[1].FinishedAt.IsZero() || got[0].Status != store.TaskDone {
		t.Fatalf("after the start: %+v", got)
	}
	if err := svc.PruneTasks(t.Context()); err != nil {
		t.Fatal(err)
	}
}
