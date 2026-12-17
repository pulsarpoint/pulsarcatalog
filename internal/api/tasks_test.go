package api_test

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

func TestTasksListAndFilters(t *testing.T) {
	e := newEnv(t)
	c := e.owner()
	at := e.clk.now()
	ctx := t.Context()
	done, err := e.st.StartTask(ctx, store.TaskPublishCatalogue, 3, "r2", "owner", at)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.TaskStep(ctx, done, "Icons", 4, 9); err != nil {
		t.Fatal(err)
	}
	if err := e.st.FinishTask(ctx, done, store.TaskDone, "version 2", "", at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	failed, _ := e.st.StartTask(ctx, store.TaskPublishSecurity, 4, "b", "schedule", at)
	if err := e.st.FinishTask(ctx, failed, store.TaskFailed, "", "denied", at); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.StartTask(ctx, store.TaskMakeTemplates, 0, "", "owner", at); err != nil {
		t.Fatal(err)
	}

	type item struct {
		ID         int64      `json:"id"`
		Kind       string     `json:"kind"`
		TargetID   int32      `json:"target_id"`
		TargetName string     `json:"target_name"`
		StartedBy  string     `json:"started_by"`
		Status     string     `json:"status"`
		Step       string     `json:"step"`
		Done       int64      `json:"done"`
		Total      int64      `json:"total"`
		Result     string     `json:"result"`
		Error      string     `json:"error"`
		Repeats    int        `json:"repeats"`
		StartedAt  time.Time  `json:"started_at"`
		FinishedAt *time.Time `json:"finished_at"`
	}
	get := func(query string) (frame struct {
		Items    []item `json:"items"`
		Page     int    `json:"page"`
		PageSize int    `json:"page_size"`
		HasMore  bool   `json:"has_more"`
		Total    int    `json:"total"`
	}, code int) {
		t.Helper()
		w := e.do("GET", "/api/tasks"+query, "", "", c)
		if w.Code == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &frame); err != nil {
				t.Fatalf("%v: %s", err, w.Body)
			}
		}
		return frame, w.Code
	}
	all, code := get("")
	if code != 200 || all.Total != 3 || len(all.Items) != 3 || all.PageSize != 50 || all.HasMore || all.Page != 1 {
		t.Fatalf("all: %d %+v", code, all)
	}
	// running first
	run := all.Items[0]
	if run.Kind != "make-templates" || run.Status != "running" || run.FinishedAt != nil || run.TargetID != 0 || run.StartedBy != "owner" {
		t.Fatalf("the running one: %+v", run)
	}
	fin := all.Items[2]
	if fin.ID != done || fin.Kind != "publish-catalogue" || fin.TargetID != 3 || fin.TargetName != "r2" || fin.Status != "done" ||
		fin.Step != "Icons" || fin.Done != 4 || fin.Total != 9 || fin.Result != "version 2" || fin.Error != "" || fin.Repeats != 0 ||
		fin.FinishedAt == nil || !fin.FinishedAt.Equal(at.Add(time.Minute)) || !fin.StartedAt.Equal(at) {
		t.Fatalf("a finished one: %+v", fin)
	}
	for q, want := range map[string]int{"?kind=publish-security": 1, "?target=3": 1, "?status=failed": 1, "?status=running": 1,
		"?kind=check": 0, "?kind=publish-security&status=done": 0, "?page=2": 0} {
		f, code := get(q)
		if code != 200 || len(f.Items) != want {
			t.Errorf("%s: %d, %d items, want %d", q, code, len(f.Items), want)
		}
	}
	for _, q := range []string{"?kind=x", "?status=x", "?target=x"} {
		errCode(t, e.do("GET", "/api/tasks"+q, "", "", c), 400, "bad_request")
	}
	errCode(t, e.do("GET", "/api/tasks", "", "", nil), 401, "unauthorized")
}
