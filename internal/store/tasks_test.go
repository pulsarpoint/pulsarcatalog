package store_test

import (
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

var taskAt = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func mustStart(t *testing.T, st *store.Store, kind store.TaskKind, target int32, name, by string, at time.Time) int64 {
	t.Helper()
	id, err := st.StartTask(t.Context(), kind, target, name, by, at)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func mustFinish(t *testing.T, st *store.Store, id int64, status store.TaskStatus, result, errText string, at time.Time) {
	t.Helper()
	if err := st.FinishTask(t.Context(), id, status, result, errText, at); err != nil {
		t.Fatal(err)
	}
}

func taskOf(t *testing.T, st *store.Store, id int64) store.Task {
	t.Helper()
	all, _, err := st.Tasks(t.Context(), store.TaskFilter{}, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range all {
		if k.ID == id {
			return k
		}
	}
	t.Fatalf("task %d is not listed", id)
	return store.Task{}
}

func TestATaskIsStartedSteppedAndFinished(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	id := mustStart(t, st, store.TaskPublishCatalogue, 3, "r2", "owner", taskAt)
	got := taskOf(t, st, id)
	if got.Status != store.TaskRunning || !got.FinishedAt.IsZero() || got.TargetID != 3 || got.TargetName != "r2" ||
		got.StartedBy != "owner" || got.Kind != store.TaskPublishCatalogue || !got.StartedAt.Equal(taskAt) {
		t.Fatalf("started: %+v", got)
	}
	if err := st.TaskStep(ctx, id, "Icons", 5, 70); err != nil {
		t.Fatal(err)
	}
	if got = taskOf(t, st, id); got.Step != "Icons" || got.Done != 5 || got.Total != 70 {
		t.Fatalf("stepped: %+v", got)
	}
	end := taskAt.Add(time.Minute)
	mustFinish(t, st, id, store.TaskDone, "version 4", "", end)
	got = taskOf(t, st, id)
	if got.Status != store.TaskDone || got.Result != "version 4" || !got.FinishedAt.Equal(end) {
		t.Fatalf("finished: %+v", got)
	}
	// after the finish nothing changes
	if err := st.TaskStep(ctx, id, "Pointer", 1, 1); err != nil {
		t.Fatal(err)
	}
	mustFinish(t, st, id, store.TaskFailed, "", "late", end.Add(time.Hour))
	if after := taskOf(t, st, id); after != got {
		t.Fatalf("after the finish: %+v, was %+v", after, got)
	}
	// a task of no location
	mk := mustStart(t, st, store.TaskMakeSecuritySet, 0, "", "schedule", taskAt)
	if got = taskOf(t, st, mk); got.TargetID != 0 {
		t.Fatalf("a make: %+v", got)
	}
}

func TestFoldingARepeatedScheduledFailure(t *testing.T) {
	ctx := t.Context()
	kind := store.TaskPublishSecurity
	// setup makes (publish-security, 7)'s last task as asked, and a task to drop
	setup := func(t *testing.T, st *store.Store, by string, status store.TaskStatus, errText string) (last, drop int64) {
		t.Helper()
		last = mustStart(t, st, kind, 7, "r2", by, taskAt)
		mustFinish(t, st, last, status, "", errText, taskAt.Add(time.Minute))
		drop = mustStart(t, st, kind, 7, "r2", "schedule", taskAt.Add(2*time.Minute))
		return last, drop
	}
	t.Run("folded", func(t *testing.T) {
		st := newStore(t)
		last, drop := setup(t, st, "schedule", store.TaskFailed, "denied")
		at := taskAt.Add(time.Hour)
		folded, err := st.FoldTask(ctx, kind, 7, "denied", drop, at)
		if err != nil || !folded {
			t.Fatal(folded, err)
		}
		got := taskOf(t, st, last)
		if got.Repeats != 1 || !got.FinishedAt.Equal(at) {
			t.Fatalf("folded: %+v", got)
		}
		n, _ := st.CountTasks(ctx, store.TaskFilter{})
		if n != 1 {
			t.Fatalf("%d tasks, want the drop gone", n)
		}
	})
	for name, c := range map[string]struct {
		by     string
		status store.TaskStatus
		err    string
		target int32
	}{
		"another error":    {"schedule", store.TaskFailed, "denied", 7},
		"started by owner": {"owner", store.TaskFailed, "denied", 7},
		"last one done":    {"schedule", store.TaskDone, "", 7},
		"another target":   {"schedule", store.TaskFailed, "denied", 8},
	} {
		t.Run("not folded: "+name, func(t *testing.T) {
			st := newStore(t)
			last, drop := setup(t, st, c.by, c.status, c.err)
			ask := "denied"
			if name == "another error" {
				ask = "timeout"
			}
			folded, err := st.FoldTask(ctx, kind, c.target, ask, drop, taskAt.Add(time.Hour))
			if name == "another target" {
				// the pair asked about is (kind, 8): it has no task at all
				if err != nil || folded {
					t.Fatal(folded, err)
				}
			} else if err != nil || folded {
				t.Fatal(folded, err)
			}
			if got := taskOf(t, st, last); got.Repeats != 0 {
				t.Fatalf("changed: %+v", got)
			}
			if n, _ := st.CountTasks(ctx, store.TaskFilter{}); n != 2 {
				t.Fatalf("%d tasks, want both still there", n)
			}
		})
	}
}

func TestInterruptRunningTasks(t *testing.T) {
	st := newStore(t)
	a := mustStart(t, st, store.TaskPublishCatalogue, 1, "a", "owner", taskAt)
	b := mustStart(t, st, store.TaskMakeTemplates, 0, "", "schedule", taskAt)
	c := mustStart(t, st, store.TaskCheck, 1, "a", "owner", taskAt)
	mustFinish(t, st, c, store.TaskDone, "", "", taskAt)
	at := taskAt.Add(time.Hour)
	n, err := st.InterruptRunningTasks(t.Context(), at)
	if err != nil || n != 2 {
		t.Fatal(n, err)
	}
	for _, id := range []int64{a, b} {
		if got := taskOf(t, st, id); got.Status != store.TaskInterrupted || !got.FinishedAt.Equal(at) {
			t.Errorf("task %d: %+v", id, got)
		}
	}
	if got := taskOf(t, st, c); got.Status != store.TaskDone {
		t.Errorf("the done one: %+v", got)
	}
}

func TestPruneTasks(t *testing.T) {
	st := newStore(t)
	now := taskAt
	old := mustStart(t, st, store.TaskCheck, 1, "a", "owner", now.AddDate(0, 0, -32))
	mustFinish(t, st, old, store.TaskDone, "", "", now.AddDate(0, 0, -31))
	recent := mustStart(t, st, store.TaskCheck, 1, "a", "owner", now.AddDate(0, 0, -30))
	mustFinish(t, st, recent, store.TaskDone, "", "", now.AddDate(0, 0, -29))
	running := mustStart(t, st, store.TaskCheck, 2, "b", "owner", now.AddDate(0, 0, -40))
	n, err := st.PruneTasks(t.Context(), now.AddDate(0, 0, -30))
	if err != nil || n != 1 {
		t.Fatal(n, err)
	}
	got, _, _ := st.Tasks(t.Context(), store.TaskFilter{}, 1)
	if len(got) != 2 || got[0].ID != running || got[1].ID != recent {
		t.Fatalf("left: %+v", got)
	}
}

func TestTasksListsRunningFirstAndFilters(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	a := mustStart(t, st, store.TaskPublishCatalogue, 1, "a", "owner", taskAt)
	mustFinish(t, st, a, store.TaskDone, "", "", taskAt)
	b := mustStart(t, st, store.TaskPublishSecurity, 2, "b", "schedule", taskAt)
	mustFinish(t, st, b, store.TaskFailed, "", "denied", taskAt)
	r := mustStart(t, st, store.TaskCheck, 1, "a", "owner", taskAt) // running, older than c
	c := mustStart(t, st, store.TaskPublishCatalogue, 2, "b", "owner", taskAt)
	mustFinish(t, st, c, store.TaskNothing, "", "", taskAt)
	ids := func(f store.TaskFilter) []int64 {
		t.Helper()
		got, _, err := st.Tasks(ctx, f, 1)
		if err != nil {
			t.Fatal(err)
		}
		var out []int64
		for _, k := range got {
			out = append(out, k.ID)
		}
		n, err := st.CountTasks(ctx, f)
		if err != nil || int(n) != len(out) {
			t.Fatalf("count %d (%v) for %d listed", n, err, len(out))
		}
		return out
	}
	same := func(name string, got, want []int64) {
		t.Helper()
		if len(got) != len(want) {
			t.Fatalf("%s: %v, want %v", name, got, want)
		}
		for i := range got {
			if got[i] != want[i] {
				t.Fatalf("%s: %v, want %v", name, got, want)
			}
		}
	}
	same("all", ids(store.TaskFilter{}), []int64{r, c, b, a})
	same("kind", ids(store.TaskFilter{Kind: store.TaskPublishCatalogue}), []int64{c, a})
	same("target", ids(store.TaskFilter{TargetID: 1}), []int64{r, a})
	same("status", ids(store.TaskFilter{Status: store.TaskFailed}), []int64{b})
	same("none", ids(store.TaskFilter{Kind: store.TaskMakeTemplates}), nil)

	for i := 0; i < 47; i++ { // 51 in all
		mustFinish(t, st, mustStart(t, st, store.TaskCheck, 5, "e", "owner", taskAt), store.TaskDone, "", "", taskAt)
	}
	p1, more1, err := st.Tasks(ctx, store.TaskFilter{}, 1)
	if err != nil || len(p1) != store.PageSize || !more1 {
		t.Fatal(len(p1), more1, err)
	}
	p2, more2, err := st.Tasks(ctx, store.TaskFilter{}, 2)
	if err != nil || len(p2) != 1 || more2 {
		t.Fatal(len(p2), more2, err)
	}
	if p2[0].ID != a {
		t.Errorf("the last: %+v", p2[0])
	}
}

func TestTasksOutliveTheirLocation(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	id, err := st.InsertPublishTarget(ctx, target("r2", "https://r2.example", "catalog", ""))
	if err != nil {
		t.Fatal(err)
	}
	k := mustStart(t, st, store.TaskPublishCatalogue, id, "r2", "owner", taskAt)
	mustFinish(t, st, k, store.TaskDone, "version 1", "", taskAt)
	if err := st.DeletePublishTarget(ctx, id); err != nil {
		t.Fatal(err)
	}
	got, _, err := st.Tasks(ctx, store.TaskFilter{TargetID: id}, 1)
	if err != nil || len(got) != 1 || got[0].TargetName != "r2" || got[0].TargetID != id {
		t.Fatal(got, err)
	}
}

func TestTasksOfTargets(t *testing.T) {
	st := newStore(t)
	ctx := t.Context()
	old := mustStart(t, st, store.TaskPublishCatalogue, 1, "a", "owner", taskAt)
	mustFinish(t, st, old, store.TaskDone, "", "", taskAt)
	newer := mustStart(t, st, store.TaskPublishCatalogue, 1, "a", "owner", taskAt)
	mustFinish(t, st, newer, store.TaskNothing, "", "", taskAt)
	// a running task wins over a newer finished one
	running := mustStart(t, st, store.TaskPublishSecurity, 1, "a", "owner", taskAt)
	later := mustStart(t, st, store.TaskPublishSecurity, 1, "a", "schedule", taskAt)
	mustFinish(t, st, later, store.TaskDone, "", "", taskAt)
	other := mustStart(t, st, store.TaskCheck, 2, "b", "owner", taskAt)
	mk := mustStart(t, st, store.TaskMakeTemplates, 0, "", "owner", taskAt)
	got, err := st.TasksOfTargets(ctx, []int32{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || len(got[1]) != 2 || len(got[2]) != 1 {
		t.Fatalf("shape: %+v", got)
	}
	if got[1][store.TaskPublishCatalogue].ID != newer {
		t.Errorf("catalogue: %+v", got[1][store.TaskPublishCatalogue])
	}
	if got[1][store.TaskPublishSecurity].ID != running {
		t.Errorf("security: %+v", got[1][store.TaskPublishSecurity])
	}
	if _, ok := got[1][store.TaskPublishTemplates]; ok {
		t.Error("templates have no task and must be absent")
	}
	if got[2][store.TaskCheck].ID != other {
		t.Errorf("check: %+v", got[2][store.TaskCheck])
	}
	if empty, err := st.TasksOfTargets(ctx, nil); err != nil || len(empty) != 0 {
		t.Fatal(empty, err)
	}

	makes, err := st.RunningMakes(ctx)
	if err != nil || len(makes) != 1 || makes[store.TaskMakeTemplates].ID != mk {
		t.Fatal(makes, err)
	}
	mustFinish(t, st, mk, store.TaskDone, "", "", taskAt)
	if makes, err = st.RunningMakes(ctx); err != nil || len(makes) != 0 {
		t.Fatal(makes, err)
	}
}
