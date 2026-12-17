package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/db"
	"github.com/pulsarpoint/pulsarcatalog/internal/db/dbq"
)

// TaskKind is what a task did.
type TaskKind string

// The kinds of task.
const (
	TaskPublishCatalogue TaskKind = "publish-catalogue"
	TaskPublishTemplates TaskKind = "publish-templates"
	TaskPublishSecurity  TaskKind = "publish-security"
	TaskCheck            TaskKind = "check"
	TaskMakeSecuritySet  TaskKind = "make-security-set"
	TaskMakeTemplates    TaskKind = "make-templates"
)

// TaskKinds are all the kinds, in the order the page lists them.
var TaskKinds = []TaskKind{TaskPublishCatalogue, TaskPublishTemplates, TaskPublishSecurity, TaskCheck, TaskMakeSecuritySet, TaskMakeTemplates}

// TaskStatus is where a task is.
type TaskStatus string

// The statuses of a task.
const (
	TaskRunning     TaskStatus = "running"
	TaskDone        TaskStatus = "done"
	TaskNothing     TaskStatus = "nothing"
	TaskFailed      TaskStatus = "failed"
	TaskInterrupted TaskStatus = "interrupted"
)

// TaskStatuses are all the statuses.
var TaskStatuses = []TaskStatus{TaskRunning, TaskDone, TaskNothing, TaskFailed, TaskInterrupted}

// Task is a row of tasks: one run of a publish, a check or a make. TargetID is 0 for a task
// of no location (the makes); TargetName is the name the location had when the task began, so
// a task stays readable after its location is removed. FinishedAt is zero while it runs.
type Task struct {
	ID                    int64
	Kind                  TaskKind
	TargetID              int32
	TargetName, StartedBy string
	Status                TaskStatus
	Step                  string
	Done, Total           int64
	Result, Error         string
	Repeats               int
	StartedAt, FinishedAt time.Time
}

// TaskFilter narrows a list of tasks; a zero field is "any".
type TaskFilter struct {
	Kind     TaskKind
	TargetID int32
	Status   TaskStatus
}

func taskTime(t time.Time) time.Time { return t.UTC().Truncate(time.Millisecond) }

func taskNull(t time.Time) sql.NullTime { return sql.NullTime{Time: taskTime(t), Valid: true} }

func nullTarget(id int32) sql.NullInt32 { return sql.NullInt32{Int32: id, Valid: id != 0} }

func taskFrom(r dbq.Task) Task {
	return Task{ID: r.ID, Kind: TaskKind(r.Kind), TargetID: r.TargetID.Int32, TargetName: r.TargetName, StartedBy: r.StartedBy,
		Status: TaskStatus(r.Status), Step: r.Step, Done: r.Done, Total: r.Total, Result: r.Result, Error: r.Error,
		Repeats: int(r.Repeats), StartedAt: r.StartedAt, FinishedAt: r.FinishedAt.Time}
}

func (f TaskFilter) args() (kind, status sql.NullString, target sql.NullInt32) {
	return sql.NullString{String: string(f.Kind), Valid: f.Kind != ""}, sql.NullString{String: string(f.Status), Valid: f.Status != ""}, nullTarget(f.TargetID)
}

// StartTask records a task as running and returns its id. targetID 0 is no location.
func (s *Store) StartTask(ctx context.Context, kind TaskKind, targetID int32, targetName, by string, at time.Time) (int64, error) {
	id, err := s.q.StartTask(ctx, dbq.StartTaskParams{Kind: string(kind), TargetID: nullTarget(targetID), TargetName: targetName,
		StartedBy: by, At: taskTime(at)})
	return id, db.CleanError(err)
}

// TaskStep records where a running task is; a task that has finished is left as it is.
func (s *Store) TaskStep(ctx context.Context, id int64, step string, done, total int64) error {
	return db.CleanError(s.q.TaskStep(ctx, dbq.TaskStepParams{ID: id, Step: step, Done: done, Total: total}))
}

// FinishTask ends a running task; one that has ended already is left as it is.
func (s *Store) FinishTask(ctx context.Context, id int64, status TaskStatus, result, errText string, at time.Time) error {
	return db.CleanError(s.q.FinishTask(ctx, dbq.FinishTaskParams{ID: id, Status: string(status), Result: result, Error: errText, At: taskNull(at)}))
}

// FoldTask is the scheduled failure that repeats. It reports folded when the last finished
// task of (kind, targetID) failed, was started by "schedule" and has this error: that row's
// repeats go up by one, its finished_at becomes at, and the row drop (0: none) is deleted.
// Otherwise nothing changes.
func (s *Store) FoldTask(ctx context.Context, kind TaskKind, targetID int32, errText string, drop int64, at time.Time) (folded bool, err error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, db.CleanError(err)
	}
	defer tx.Rollback() //nolint:errcheck // after a commit it does nothing
	q := s.q.WithTx(tx)
	last, err := q.LastFinishedTaskForUpdate(ctx, dbq.LastFinishedTaskForUpdateParams{Kind: string(kind), TargetID: nullTarget(targetID)})
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, db.CleanError(err)
	}
	if last.ID == drop || TaskStatus(last.Status) != TaskFailed || last.StartedBy != "schedule" || last.Error != errText {
		return false, nil
	}
	if err := q.FoldTask(ctx, dbq.FoldTaskParams{ID: last.ID, At: taskNull(at)}); err != nil {
		return false, db.CleanError(err)
	}
	if drop != 0 {
		if err := q.DeleteTask(ctx, drop); err != nil {
			return false, db.CleanError(err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, db.CleanError(err)
	}
	return true, nil
}

// InterruptRunningTasks marks every running task interrupted: at the start of the service no
// task can be running, the process that ran them is gone. It returns how many.
func (s *Store) InterruptRunningTasks(ctx context.Context, at time.Time) (int64, error) {
	n, err := s.q.InterruptRunningTasks(ctx, taskNull(at))
	return n, db.CleanError(err)
}

// PruneTasks deletes the tasks that finished before the time; a running one stays.
func (s *Store) PruneTasks(ctx context.Context, before time.Time) (int64, error) {
	n, err := s.q.PruneTasks(ctx, taskNull(before))
	return n, db.CleanError(err)
}

// Tasks lists one page of tasks, the running ones first, then the newest. The bool says
// whether more pages follow.
func (s *Store) Tasks(ctx context.Context, f TaskFilter, page int64) ([]Task, bool, error) {
	page = Page(page)
	kind, status, target := f.args()
	rows, err := s.q.ListTasks(ctx, dbq.ListTasksParams{Limit: PageSize + 1, Offset: int32((page - 1) * PageSize), Kind: kind, TargetID: target, Status: status})
	if err != nil {
		return nil, false, db.CleanError(err)
	}
	more := len(rows) > PageSize
	if more {
		rows = rows[:PageSize]
	}
	out := make([]Task, len(rows))
	for i, r := range rows {
		out[i] = taskFrom(r)
	}
	return out, more, nil
}

// CountTasks counts the tasks the filter lets through.
func (s *Store) CountTasks(ctx context.Context, f TaskFilter) (int64, error) {
	kind, status, target := f.args()
	n, err := s.q.CountTasks(ctx, dbq.CountTasksParams{Kind: kind, TargetID: target, Status: status})
	return n, db.CleanError(err)
}

// TasksOfTargets gives, per location and per kind of publish or check, the running task, else
// the newest one. A kind with no task is absent.
func (s *Store) TasksOfTargets(ctx context.Context, ids []int32) (map[int32]map[TaskKind]Task, error) {
	if len(ids) == 0 {
		return map[int32]map[TaskKind]Task{}, nil
	}
	list, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	rows, err := s.q.TasksOfTargets(ctx, list)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := map[int32]map[TaskKind]Task{}
	for _, r := range rows {
		t := taskFrom(r)
		if out[t.TargetID] == nil {
			out[t.TargetID] = map[TaskKind]Task{}
		}
		out[t.TargetID][t.Kind] = t
	}
	return out, nil
}

// RunningMakes gives the running task of each make (the security set, the templates).
func (s *Store) RunningMakes(ctx context.Context) (map[TaskKind]Task, error) {
	rows, err := s.q.RunningMakes(ctx)
	if err != nil {
		return nil, db.CleanError(err)
	}
	out := map[TaskKind]Task{}
	for _, r := range rows {
		t := taskFrom(r)
		out[t.Kind] = t
	}
	return out, nil
}
