package catalog

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// Who started a task, when it was not a person (a person is the user's name).
const (
	BySchedule = "schedule" // the five-minute tick, and the follow-up of a make
	ByCLI      = "cli"      // a command
)

const (
	// taskKeep is how long a finished task is kept.
	taskKeep = 30 * 24 * time.Hour
	// taskStepEvery is the least time between two writes of a task's progress.
	taskStepEvery = time.Second
	// taskWriteWait bounds one write of a task, which is made even when the run's context is cancelled.
	taskWriteWait = 5 * time.Second
)

// taskStepHook, when set (only by tests), is called at every write of a task's progress.
var taskStepHook func()

// Run is the record of one run: a publish, a check or a make. A nil *Run is valid everywhere and
// does nothing. A failed write of the record is logged once per run and never fails the run.
type Run struct {
	s          *Service
	ctx        context.Context
	kind       store.TaskKind
	targetID   int32
	targetName string
	by         string
	started    time.Time
	lazy       bool // a person's run whose row waits for its first Step (see beginRun)

	mu        sync.Mutex
	id        int64 // 0 until the row is inserted
	ended     bool
	lastWrite time.Time
	lastText  string
	pending   *taskProgress // a step not written yet
	warned    bool
}

type taskProgress struct {
	text        string
	done, total int64
}

// begin starts the record of one run. A person's run inserts its row at once; a scheduled run
// (by == BySchedule) inserts none until its first Step or a failing End, so a tick that finds
// nothing to do leaves no trace.
func (s *Service) begin(ctx context.Context, kind store.TaskKind, targetID int32, targetName, by string) *Run {
	return s.beginRun(ctx, kind, targetID, targetName, by, false)
}

// beginRun is begin; lazy makes a person's run insert its row only at its first Step or its End,
// as a scheduled run does (Drop leaves none): the make a publish starts first, which most often
// finds nothing to make.
func (s *Service) beginRun(ctx context.Context, kind store.TaskKind, targetID int32, targetName, by string, lazy bool) *Run {
	r := &Run{s: s, ctx: ctx, kind: kind, targetID: targetID, targetName: targetName, by: by, started: s.clock(), lazy: lazy}
	if by != BySchedule && !lazy {
		r.mu.Lock()
		r.insert()
		r.mu.Unlock()
	}
	return r
}

func (r *Run) writeCtx() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(r.ctx), taskWriteWait)
}

func (r *Run) warn(err error) {
	if r.warned {
		return
	}
	r.warned = true
	r.s.logf("task %s: the record could not be written: %v", r.kind, err)
}

// insert writes the row; the caller holds mu. A failed insert leaves id 0 and the run writes nothing more.
func (r *Run) insert() {
	if r.id != 0 {
		return
	}
	ctx, cancel := r.writeCtx()
	defer cancel()
	id, err := r.s.st.StartTask(ctx, r.kind, r.targetID, r.targetName, r.by, r.started)
	if err != nil {
		r.warn(err)
		return
	}
	r.id = id
}

// Step says where the run is: text, and done of total (0 total: a bare count). The write is made
// at most once a second, except when text changes; End writes the last one.
func (r *Run) Step(text string, done, total int64) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return
	}
	r.pending = &taskProgress{text, done, total}
	if r.id == 0 {
		if (r.by == BySchedule || r.lazy) && !r.warned {
			r.insert()
		}
		if r.id == 0 {
			return
		}
	}
	now := r.s.clock()
	if text == r.lastText && !r.lastWrite.IsZero() && now.Sub(r.lastWrite) < taskStepEvery {
		return
	}
	r.flush(now)
}

// flush writes the pending step; the caller holds mu and r.id is set.
func (r *Run) flush(now time.Time) {
	p := r.pending
	if p == nil || r.id == 0 {
		return
	}
	r.pending = nil
	r.lastWrite, r.lastText = now, p.text
	if taskStepHook != nil {
		taskStepHook()
	}
	ctx, cancel := r.writeCtx()
	defer cancel()
	if err := r.s.st.TaskStep(ctx, r.id, p.text, p.done, p.total); err != nil {
		r.warn(err)
	}
}

// Drop ends a run that has no row yet without writing one: what was started found nothing to do.
// A run with a row is not touched.
func (r *Run) Drop() {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.id == 0 {
		r.ended = true
	}
}

// Look is a step of a read that is not yet work: a person's run shows it, a scheduled run does not
// (it records itself only once it has something to write, with its first Step).
func (r *Run) Look(text string, done, total int64) {
	if r == nil || r.by == BySchedule {
		return
	}
	r.Step(text, done, total)
}

// starter is who started the run; a nil run is the schedule's.
func (r *Run) starter() string {
	if r == nil {
		return BySchedule
	}
	return r.by
}

// beginTarget starts the record of a run of kind for location id, under the name the location has
// now ("" when it is gone).
func (s *Service) beginTarget(ctx context.Context, kind store.TaskKind, id int32, by string) *Run {
	name := ""
	if t, err := s.st.PublishTarget(ctx, id); err == nil {
		name = t.Name
	}
	return s.begin(ctx, kind, id, name, by)
}

// endPublish ends the record of a publish with the outcome of its result; line is the result's
// line, worded "publish" for "push".
func (r *Run) endPublish(res PushResult, line string) {
	line = strings.ReplaceAll(line, "push", "publish")
	switch res.Outcome {
	case Pushed:
		r.End(store.TaskDone, line, nil)
	case Busy:
		r.End(store.TaskNothing, "A publish or a check of it runs now; press Publish again", nil)
	case Gone:
		r.End(store.TaskNothing, "removed", nil)
	case Failed, Unreadable, Ahead:
		if res.Outcome == Failed && r.ctx.Err() != nil {
			r.End(store.TaskInterrupted, "", nil) // a stop in the middle of the publish
			return
		}
		r.End(store.TaskFailed, line, nil)
	default: // UpToDate, Checked, NoVersion, NoSet
		r.End(store.TaskNothing, line, nil)
	}
}

// End is the last write of the run: its status, a result text and, for a failure, the error (its
// text is the task's error; a failed run with no err takes result as the error). It writes the
// last step first. A scheduled run that did not work records nothing, and a scheduled failure that
// repeats the last one of its pair is folded into it. A second End does nothing.
func (r *Run) End(status store.TaskStatus, result string, err error) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return
	}
	r.ended = true
	errText := ""
	if status == store.TaskFailed {
		switch {
		case err != nil:
			errText = err.Error()
		default:
			errText, result = result, ""
		}
	}
	now := r.s.clock()
	if r.by == BySchedule {
		if status != store.TaskFailed && r.id == 0 {
			return
		}
		if status == store.TaskFailed {
			ctx, cancel := r.writeCtx()
			folded, ferr := r.s.st.FoldTask(ctx, r.kind, r.targetID, errText, r.id, now)
			cancel()
			if ferr != nil {
				r.warn(ferr)
			} else if folded {
				return
			}
		}
	}
	r.insert()
	if r.id == 0 {
		return
	}
	r.flush(now)
	ctx, cancel := r.writeCtx()
	defer cancel()
	if err := r.s.st.FinishTask(ctx, r.id, status, result, errText, now); err != nil {
		r.warn(err)
	}
}

// InterruptRunningTasks marks the tasks that were running when the service stopped interrupted.
// It runs at the start, before anything can start a run.
func (s *Service) InterruptRunningTasks(ctx context.Context) error {
	n, err := s.st.InterruptRunningTasks(ctx, s.clock())
	if err != nil {
		return err
	}
	if n > 0 {
		s.logf("tasks: %d interrupted by the stop", n)
	}
	return nil
}

// PruneTasks deletes the tasks that finished more than 30 days ago.
func (s *Service) PruneTasks(ctx context.Context) error {
	_, err := s.st.PruneTasks(ctx, s.clock().Add(-taskKeep))
	return err
}
