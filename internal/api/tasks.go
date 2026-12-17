package api

import (
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/httpx"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// taskView is one task of GET /api/tasks. TargetID is 0 for a task of no location; FinishedAt is
// null while the task runs.
type taskView struct {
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

func taskViewOf(t store.Task) taskView {
	v := taskView{ID: t.ID, Kind: string(t.Kind), TargetID: t.TargetID, TargetName: t.TargetName, StartedBy: t.StartedBy,
		Status: string(t.Status), Step: t.Step, Done: t.Done, Total: t.Total, Result: t.Result, Error: t.Error,
		Repeats: t.Repeats, StartedAt: t.StartedAt}
	if !t.FinishedAt.IsZero() {
		f := t.FinishedAt
		v.FinishedAt = &f
	}
	return v
}

// tasks answers GET /api/tasks?page=&kind=&target=&status=: one page of the tasks, the running
// ones first, then the newest. An unknown kind or status, or a target that is not a number, is a
// 400.
func (s *Server) tasks(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var f store.TaskFilter
	if k := q.Get("kind"); k != "" {
		f.Kind = store.TaskKind(k)
		if !slices.Contains(store.TaskKinds, f.Kind) {
			httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
			return
		}
	}
	if st := q.Get("status"); st != "" {
		f.Status = store.TaskStatus(st)
		if !slices.Contains(store.TaskStatuses, f.Status) {
			httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
			return
		}
	}
	if t := q.Get("target"); t != "" {
		id, err := strconv.ParseInt(t, 10, 32)
		if err != nil || id < 1 {
			httpx.WriteErr(w, http.StatusBadRequest, "bad_request", "a filter is not valid")
			return
		}
		f.TargetID = int32(id)
	}
	page := pageParam(r)
	rows, more, err := s.st.Tasks(r.Context(), f, page)
	var total int64
	if err == nil {
		total, err = s.st.CountTasks(r.Context(), f)
	}
	if err != nil {
		slog.Error("tasks list failed", "err", err)
		httpx.WriteErr(w, http.StatusInternalServerError, "internal", "could not read the tasks")
		return
	}
	items := make([]taskView, len(rows))
	for i, t := range rows {
		items[i] = taskViewOf(t)
	}
	httpx.WriteJSON(w, http.StatusOK, listFrame(items, page, more, total))
}
