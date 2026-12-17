# Publishing: Tasks, What S3 Holds, and a Check Against S3 — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every publish (and the two long makes) is a recorded task with progress and history; each of a location's three targets shows its state, what S3 holds and its last task; a read-only check compares the bucket with this database.

**Architecture:** A `tasks` table and a small recorder (`catalog.Run`) wrapped around the runs the service already starts — nothing new decides what runs when. A `target_checks` table keeps, per location and kind, the pointer a check read from the bucket and how many named files are missing; the state shown is worked out from that row, the local content and the target's error each time the list is asked. The page reads tasks for progress instead of guessing from locks.

**Tech Stack:** Go (database/sql, sqlc, golang-migrate, gocloud blob), PostgreSQL, SvelteKit (Svelte 5 runes), TypeScript, vitest.

**Spec:** `docs/superpowers/specs/2026-12-17-publishing-tasks-and-s3-check-design.md`

## Global Constraints

- A location always takes all three kinds (no switches; migration 0034). This plan's migration is `0035_tasks`.
- Kinds of task, exactly: `publish-catalogue`, `publish-templates`, `publish-security`, `check`, `make-security-set`, `make-templates`.
- Status of a task, exactly: `running`, `done`, `nothing`, `failed`, `interrupted`.
- Kinds of target in checks and in the API, exactly: `catalogue`, `templates`, `security`.
- States of a target, exactly (API value → text on the page): `in_sync` → `In sync`; `behind` → `Behind`; `newer` → `Newer on S3`; `incomplete` → `Incomplete`; `differs` → `Differs`; `never` → `Never published`; `failed` → `Failed`; `unchecked` → `Not checked yet`; `check_failed` → `Could not check`. A running task is shown over the state as `Publishing…` / `Checking…`.
- "Started by" is a user's name, `schedule`, or `cli`.
- A person's run is always recorded. A scheduled run is recorded from the moment it has work, or when it fails; a scheduled run that finds nothing to do records nothing. A scheduled failure with the same kind, location and error as that pair's last task, itself a scheduled failure, adds no row: that row's `repeats` goes up by one and its `finished_at` becomes now.
- Progress is written at most once a second per task.
- Tasks are kept 30 days.
- The check never writes to or deletes from a bucket.
- A state never claims more than was read: a check that could not read is `check_failed`, never `behind` or `never`.
- No table of this plan is named `sec_*` (those are left out of backups).
- Every button that publishes reads `Publish`. The page says "publish/published", not "push/pushed", in every text this plan writes.
- No secret in a task's step, result or error, on a page, or in a log (the publish functions already return only an error code for store errors; keep that).
- Never edit a migration that exists. Never edit generated sqlc code by hand (`make gen`, `make sqlc-check`).
- Tests' Postgres: one `go test` at a time, `-p 2` for more than one package.
- The owner's instruction of 2026-12-17: the whole Go suite (`go test ./...`) is NOT run, by anyone, at any step. Each task runs the static checks and the tests of the packages it touched; the report says so.

## Review Focus

1. **The service stops in the middle of a publish.** Expected: after the next start the task reads `interrupted`, the row is not "Publishing…" for ever, and a new publish can start. Test in Task 1 (`TestStartMarksRunningTasksInterrupted`) and Task 5 (the page's poll stops when no task runs).
2. **A location is saved to another place while a check or publish runs.** Expected: what was read from the old place is not recorded for the new one; the new place reads `Not checked yet`. Test in Task 4 (`TestACheckOfAMovedLocationIsNotRecorded`, `TestMovingALocationClearsItsChecks`).
3. **The key cannot list.** Expected: `Could not check` with the reason, the publish's own result unchanged; never `Behind` or `Never published`. Test in Task 4 (`TestACheckThatCannotListSaysSo`).
4. **A location is removed while it has tasks.** Expected: its tasks stay in the history under its name, its checks go with it, the lists answer. Test in Task 1 (`TestTasksOutliveTheirLocation`) and Task 4 (`TestRemovingALocationRemovesItsChecks`).
5. **The bucket holds something this database did not write** (a security pointer of format v1, a catalogue version with another sha, a pointer that does not parse). Expected: `Differs`, with what was found; never `Never published`, never `In sync`. Test in Task 4 (`TestStateOfATarget` table).

Also pinned: a five-minute tick with nothing to do adds no row (Task 2); 7,000 icons do not make 7,000 writes of progress (Task 1's throttle test).

---

### Task 1: The task record

**Files:**
- Create: `internal/db/migrations/0035_tasks.up.sql`, `0035_tasks.down.sql`
- Create: `internal/db/queries/tasks.sql`
- Create: `internal/store/tasks.go`, `internal/store/tasks_test.go`
- Create: `internal/catalog/tasks.go`, `internal/catalog/tasks_test.go`
- Create: `internal/api/tasks.go`, `internal/api/tasks_test.go`
- Modify: `internal/api/server.go` (route), `cmd/pulsarcatalog/serve.go` (sweep at start; prune in `publishTick`), `internal/db/db_test.go`

**Interfaces:**
- Produces (store):
  ```go
  type TaskKind string   // TaskPublishCatalogue = "publish-catalogue", TaskPublishTemplates, TaskPublishSecurity, TaskCheck = "check", TaskMakeSecuritySet, TaskMakeTemplates
  type TaskStatus string // TaskRunning, TaskDone, TaskNothing, TaskFailed, TaskInterrupted
  type Task struct {
      ID int64; Kind TaskKind; TargetID int32 /* 0: none */; TargetName, StartedBy string
      Status TaskStatus; Step string; Done, Total int64; Result, Error string; Repeats int
      StartedAt, FinishedAt time.Time /* zero while running */
  }
  type TaskFilter struct { Kind TaskKind; TargetID int32; Status TaskStatus } // zero values: any
  func (s *Store) StartTask(ctx, kind TaskKind, targetID int32, targetName, by string, at time.Time) (int64, error)
  func (s *Store) TaskStep(ctx, id int64, step string, done, total int64) error
  func (s *Store) FinishTask(ctx, id int64, status TaskStatus, result, errText string, at time.Time) error
  // FoldTask: the scheduled failure that repeats. Returns folded=true when the last finished task of
  // (kind, targetID) is failed, started by "schedule" and has this error: that row's repeats+1 and
  // finished_at=at, and the row `drop` (0: none) is deleted. Otherwise nothing changes.
  func (s *Store) FoldTask(ctx, kind TaskKind, targetID int32, errText string, drop int64, at time.Time) (folded bool, err error)
  func (s *Store) InterruptRunningTasks(ctx, at time.Time) (int64, error)
  func (s *Store) PruneTasks(ctx, before time.Time) (int64, error) // finished before `before`
  func (s *Store) Tasks(ctx, f TaskFilter, page int64) ([]Task, bool, error) // running first, then id DESC; store.PageSize
  func (s *Store) CountTasks(ctx, f TaskFilter) (int64, error)
  // For the targets' list: per (target, kind of publish/check) the running task, else the last one.
  func (s *Store) TasksOfTargets(ctx, ids []int32) (map[int32]map[TaskKind]Task, error)
  func (s *Store) RunningMakes(ctx) (map[TaskKind]Task, error) // make-security-set, make-templates
  ```
- Produces (catalog):
  ```go
  const BySchedule = "schedule"; const ByCLI = "cli"
  // begin starts the record of one run. A scheduled run (by == BySchedule) inserts no row until its
  // first Step or a failing End. A nil *Run is valid everywhere and does nothing.
  func (s *Service) begin(ctx context.Context, kind store.TaskKind, targetID int32, targetName, by string) *Run
  func (r *Run) Step(text string, done, total int64) // at most one write a second, except a change of text
  func (r *Run) End(status store.TaskStatus, result string, err error) // the last write; applies the fold rule
  func (s *Service) InterruptRunningTasks(ctx context.Context) error
  func (s *Service) PruneTasks(ctx context.Context) error // older than 30 days by s.clock()
  ```
- Produces (API): `GET /api/tasks?page=&kind=&target=&status=` → `listFrame` of
  `{id, kind, target_id, target_name, started_by, status, step, done, total, result, error, repeats, started_at, finished_at}` (`finished_at` null while running; an unknown `kind`/`status` value → 400 `bad_request`).

- [ ] **Step 1: The migration and its test.** `tasks`: `id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY`, `kind TEXT NOT NULL CHECK (…six kinds…)`, `target_id INTEGER` (no foreign key: a task outlives its location), `target_name TEXT NOT NULL DEFAULT ''`, `started_by TEXT NOT NULL`, `status TEXT NOT NULL CHECK (…five…)`, `step TEXT NOT NULL DEFAULT ''`, `done BIGINT NOT NULL DEFAULT 0`, `total BIGINT NOT NULL DEFAULT 0`, `result`, `error` (`TEXT NOT NULL DEFAULT ''`), `repeats INTEGER NOT NULL DEFAULT 0`, `started_at TIMESTAMPTZ(3) NOT NULL`, `finished_at TIMESTAMPTZ(3)`; index `tasks_of_target (target_id, kind, id DESC)`; partial index `tasks_running (kind) WHERE status = 'running'`. Down drops the table. In `internal/db/db_test.go`, after the pattern of the 0033/0034 tests: `TestTheTasksMigrationGoesDownAndUp` (down to 34: no table `tasks`; up: it is there and refuses `kind = 'x'` and `status = 'x'`).
- [ ] **Step 2: Store tests, failing.** `internal/store/tasks_test.go`:
  - `TestATaskIsStartedSteppedAndFinished`: start → `running`, zero `FinishedAt`; step sets `step`, `done`, `total`; finish `done` with a result sets `finished_at`; a step after the finish changes nothing.
  - `TestFoldingARepeatedScheduledFailure`: last task of (publish-security, 7) failed by `schedule` with "denied" → `FoldTask(…, "denied", drop, at)` folded, repeats 1, `finished_at = at`, row `drop` gone; with another error, with a last task started by `owner`, with a last task `done`, or for another target: not folded and `drop` still there.
  - `TestInterruptRunningTasks`: two running, one done → 2, both `interrupted` with `finished_at`.
  - `TestPruneTasks`: finished 31 days ago goes; finished 29 days ago and a running one of 40 days ago stay.
  - `TestTasksListsRunningFirstAndFilters`: order; each filter alone; page 2 of 51.
  - `TestTasksOutliveTheirLocation`: a location with tasks is deleted → its tasks are listed with its name.
  - `TestTasksOfTargets`: per target and kind the running task when there is one, else the newest; a kind without tasks is absent; `RunningMakes` returns only running makes.
- [ ] **Step 3:** Run `go test -count=1 ./internal/store/ -run 'Task'` — FAIL (undefined). Write the queries and `internal/store/tasks.go`; `make gen`; run again — PASS.
- [ ] **Step 4: Recorder tests, failing.** `internal/catalog/tasks_test.go` (package `catalog_test`, with `newEnv`):
  - `TestAPersonsRunIsRecordedAtOnce`: `begin(…, "owner")` → one `running` row before any step.
  - `TestAScheduledRunRecordsNothingUntilItWorks`: `begin(…, BySchedule)` then `End(TaskNothing, …, nil)` → no row; `begin` + `Step` → a row; `begin` + `End(TaskFailed, "", err)` → one failed row.
  - `TestAScheduledFailureThatRepeatsFolds`: the same failing scheduled run three times → one row, `repeats` 2.
  - `TestProgressIsWrittenAtMostOnceASecond`: 7,000 `Step("Icons", i, 7000)` under a clock that moves 1 ms a step → at most 8 writes (count them through a seam `SetTaskStepHook` in `export_test.go`), and the last step before `End` is not lost: `End` writes the final `done`.
  - `TestANilRunDoesNothing`.
  - `TestStartMarksRunningTasksInterrupted`: a running row, `InterruptRunningTasks` → `interrupted`.
- [ ] **Step 5:** Implement `internal/catalog/tasks.go`. `Run` holds the service, the row's id (0 until inserted), its identity, the last write's time, the pending step, a mutex (the pushes step from one goroutine, the makes too, but `End` may race a late `Step`). Writes use `context.WithoutCancel(ctx)` with a 5 s timeout, so a run cancelled by shutdown still ends its row when it can; a write that fails is logged once per run and never fails the run. Run the tests — PASS.
- [ ] **Step 6: API test, failing, then the handler.** `TestTasksListAndFilters` (shape of one item, `finished_at: null` while running, filters, 400 on `kind=x`, 401 without a session); `internal/api/tasks.go`; route `GET /api/tasks` in `server.go`.
- [ ] **Step 7: Start and tick.** In `cmd/pulsarcatalog/serve.go`: `svc.InterruptRunningTasks(ctx)` beside `FailRunningImports`, before anything can start a run; `svc.PruneTasks(ctx)` as the first line of `publishTick` (logged on error, never stops the tick). A test in `cmd/pulsarcatalog` only if that package already tests start-up in a way that fits; otherwise the two catalog tests stand.
- [ ] **Step 8:** `make fmt-check && make sqlc-check && go vet ./... && staticcheck ./...`; `go test -count=1 -p 2 ./internal/db/ ./internal/store/ ./internal/catalog/ ./internal/api/ ./cmd/pulsarcatalog/` — PASS. Commit `Tasks: a record of a run (table, recorder, list)`.

---

### Task 2: The three publishes are tasks

**Files:**
- Modify: `internal/catalog/push.go`, `nuclei_push.go`, `security_push.go`, `targets.go`, `catalog.go` (where a make starts pushes), `internal/api/targets.go`, `cmd/pulsarcatalog/serve.go`, `cmd/pulsarcatalog/imports.go`
- Test: `internal/catalog/task_publish_test.go` (new), `internal/api/targets_test.go`

**Interfaces:**
- Consumes: `Service.begin`, `Run`, `BySchedule`, `ByCLI` (Task 1).
- Produces: every entry point that starts a publish takes who started it:
  `StartPush(id int32, by string)`, `StartPushAll(behindOnly bool, by string)`, `StartNucleiPush(id int32, by string)`, `StartNucleiPushAll(by string)`, `StartSecurityPush(id int32, by string)`, `StartSecuritySet(by string)`; the blocking ones the same way (`Push(ctx, id, by)`, `PushNow`, `PushNuclei(ctx, id, by)`, `PushSecurity(ctx, id, verify, by)`, `PushAll`, `PushEverywhere`, `MakeAndPush`). The API handlers pass `Username(r.Context())`; the tick and every follow-up of a make pass `BySchedule`; a save or an add of a location passes the user who saved; the CLI passes `ByCLI`.
- Produces: one task per call of the outer function that takes the kind's lock for one location (`push`, `PushNuclei`, `PushSecurity`), whatever its inner retries.

How an outcome ends its task (the result text is the existing line of that outcome — `PushResult.Line()`, `nucleiLine`, `securityLine` — with "pushed" worded "published"):

| Outcome | status |
|---|---|
| `Pushed` | `done` |
| `UpToDate`, `Checked`, `NoVersion`, `NoSet`, `Gone`, `Busy` | `nothing` |
| `Failed`, `Unreadable`, `Ahead` | `failed` (the line is the error) |

Steps a publish reports (text, done, total), exact texts:
- catalogue: `Reading what the target holds`; `Icons` n of m (m = the version's icon files; n counts every icon passed, uploaded or already there); `Version file`; `Pointer`.
- templates: `Waiting for the templates to be made` (around `nucleiReady`); `Reading what the target holds`; `Archives` n of m; `Pointer`; `Removing old archives` n of m.
- security: `Reading what the target holds`; `Parts` n of m (every part passed, uploaded or already there); `Pointer`; `Removing old parts` n of m.

A scheduled run calls its first `Step` only once it knows there is something to write (the first object it is about to put, or the pointer); the reads before that are not steps for it. A person's run steps from the start.

- [ ] **Step 1: Tests, failing.** `internal/catalog/task_publish_test.go`, for each kind with the existing helpers (`e.add`, `seedOfficial`/`e.make`, `securitySet`):
  - `TestPublishingByAPersonIsATask` (three subtests): a publish by `owner` → one task of the kind for the location, `done`, result names what was published (the version / the revision / the set's time), `started_by = owner`, `finished_at` set, and during the run (a `hookBucket` write that blocks) the row is `running` with step `Icons`/`Archives`/`Parts` and `total` = the number of files.
  - `TestPublishingAgainByAPersonSaysNothingToDo`: second publish → a second task, `nothing`, result says the target holds it already.
  - `TestAScheduledPublishWithNothingToDoRecordsNothing`: after a publish, three ticks (`StartPushAll(true, BySchedule)`, `StartSecuritySet(BySchedule)`, `StartNucleiPushAll(BySchedule)`) → no new task.
  - `TestAScheduledPublishThatWorksIsATask`: a new version / set / revision, then the tick → one task by `schedule`, `done`.
  - `TestAFailingScheduledPublishFoldsItsRepeats`: writes refused (`errDenied`), three ticks → one `failed` task with `repeats` 2 and the error; then writes allowed, one tick → a `done` task after it.
  - `TestAPublishWhileOneRunsIsRecordedAsNothing`: by a person while the lock is held → `nothing`, "A publish of it runs already"; by the schedule → no row.
  - `TestTheTemplatesAheadRefusalIsAFailedTask`: the target holds newer decisions → `failed` with the existing ahead line.
  - `TestSavingALocationRecordsItsThreePublishesUnderTheUser`; `TestAddingALocationRecordsItsThreePublishesUnderTheUser`.
- [ ] **Step 2:** Run — FAIL. Thread `by` through the signatures (the compiler lists every caller); carry the `*Run` in `target`, `nucleiPush`, `securityPush`; begin in `push`/`PushNuclei`/`PushSecurity` after the location's name is known (a location that is gone: a person's run records `nothing` "removed" with an empty name), end with the table above; step in the three loops (`push.go` icons loop, `nuclei_push.go` `upload` and `cleanUp`, `security_push.go` `upload` and `cleanUp`). Existing log lines stay.
- [ ] **Step 3:** API: the handlers pass the user; `internal/api/targets_test.go` gains `TestThePublishButtonsRecordWhoPressed` (three routes and the three "to all" routes → tasks with `started_by = owner`).
- [ ] **Step 4:** Run the four packages and `cmd/pulsarcatalog` — PASS; the static checks. Commit `Tasks: every publish is one, with its progress`.

---

### Task 3: The two makes are tasks, and a security publish makes what it needs

**Files:**
- Modify: `internal/catalog/security_set.go`, `security_push.go`, `nuclei.go`, `nuclei_push.go`
- Test: `internal/catalog/task_make_test.go` (new)

**Interfaces:**
- Consumes: Tasks 1–2.
- Produces: `MakeSecuritySet(ctx, by string) (made bool, waits string, err error)`; `MakeNuclei(ctx, by string)`, `MakeNucleiIfPending(ctx, by string)`; `nucleiReady` passes its publish's starter on.
- Produces: `StartSecurityPush(id, by)` first makes the set when one is due (`MakeSecuritySet(ctx, by)`; a make that is not needed, waits or is held by another returns at once), then publishes to the location.

Rules:
- `make-security-set` has no location. Its record begins when the make knows it is needed (after `securityMakeNeeded`), for the schedule as for a person: a make always has work. A make that waits (`waits != ""`) started by a person records `nothing` with result `Not made: <waits>`; by the schedule, nothing. A make that finds the stored set current records nothing for the schedule and `nothing` "The stored set is current" for a person.
- Its steps: `Reading the lists`; then `Parts` n of m, n = parts kept so far, m = the parts of the stored set when there is a readable one, else 0 (shown as a bare count); `Saving the set`. Result: `Set of <made_at>: <n> parts, <bytes>`. The failure's text is what `securityMakeError` holds today.
- `make-templates`: begins when `makeAll` really makes (pending, or `MakeNuclei`); steps `Sources` n of m; result `<n> archives, <t> templates`; failure → `failed`. `store.ErrNucleiWriting` (an import is being written) is `nothing` "An import is being written; the templates are made after it" for a person, nothing for the schedule.

- [ ] **Step 1: Tests, failing.** `internal/catalog/task_make_test.go`:
  - `TestMakingTheSecuritySetIsATask`: by the tick with lists ready → one `make-security-set` by `schedule`, `done`, result with the parts; while it runs (seam `SetSecurityAfterPart` blocks) `running` with step `Parts` and `done ≥ 1`.
  - `TestAMakeThatWaitsRecordsOnlyForAPerson`: a list never imported → by `owner`: `nothing`, `Not made: the list … was never imported`; by the schedule: no row.
  - `TestACurrentSetMakesNoTaskOnTheTick`.
  - `TestASecurityPublishMakesTheSetFirst`: no set stored, lists ready, `StartSecurityPush(id, "owner")` → a `make-security-set` by `owner` `done`, then a `publish-security` by `owner` `done`, and the bucket holds the pointer.
  - `TestASecurityPublishOfAnOlderFormatSetMakesItAgain`: the stored pointer is the v1 text (`secset.FormatV1`; follow `TestTheUpgradeFromV1HealsWhenEndOfLifeIsImported`) → the same two tasks, the bucket holds a v2 pointer.
  - `TestMakingTheTemplatesIsATask`: pending decisions, a templates publish by `owner` → a `make-templates` by `owner` `done` (`Sources` total = the sources), then the publish.
  - `TestAFailedSecurityMakeIsAFailedTask` (seam `SetSecurityRead` returns an error) → `failed` with the text.
- [ ] **Step 2:** Run — FAIL; implement; PASS. The static checks. Commit `Tasks: the security set's and the templates' makes; a security publish makes what it needs`.

---

### Task 4: The check, and the state of a target

**Files:**
- Create: `internal/db/migrations/0036_target_checks.up.sql`, `0036_target_checks.down.sql` (the tasks' migration 0035 is not edited)
- Create: `internal/db/queries/checks.sql`, `internal/store/checks.go`, `internal/store/checks_test.go`
- Modify: `internal/publish/publish.go` (listers with sizes), `internal/publish/publish_test.go`
- Create: `internal/catalog/check.go`, `internal/catalog/check_test.go`, `internal/catalog/state.go`, `internal/catalog/state_test.go`
- Modify: `internal/catalog/push.go`, `nuclei_push.go`, `security_push.go` (the last step), `internal/store/targets.go` + `internal/db/queries/targets.sql` (a move clears the checks), `internal/api/targets.go`, `internal/api/server.go`, `cmd/pulsarcatalog/serve.go`
- Test: `internal/api/targets_test.go`, `internal/db/db_test.go`

**Interfaces:**
- Produces (publish): `ListIconSizes(ctx, b) (map[string]int64, error)`, `ListNucleiArchiveSizes(ctx, b) (map[string]int64, error)`, `VersionSize(ctx, b, version int64) (bytes int64, there bool, err error)`; the existing listers stay for the pushes. Errors as the existing listers give them (a code, "the target's key may lack the list permission").
- Produces (store):
  ```go
  type CheckKind string // CheckCatalogue = "catalogue", CheckTemplates = "templates", CheckSecurity = "security"
  type CheckFound string // FoundPointer = "pointer", FoundNone = "none", FoundUnreadable = "unreadable", FoundError = "error"
  type TargetCheck struct { TargetID int32; Kind CheckKind; CheckedAt time.Time; Found CheckFound
      Pointer string /* the text read, when Found is pointer or unreadable (clipped to 1 MiB) */
      Files, Missing int /* files the pointer names that this database could compare; those absent or of another size */
      Error string }
  // SaveTargetCheck records only while the location is still at the place t names (id, endpoint_key,
  // bucket, prefix), as the pushes' records do; recorded=false otherwise.
  func (s *Store) SaveTargetCheck(ctx, t PublishTarget, c TargetCheck) (recorded bool, err error)
  func (s *Store) TargetChecks(ctx, ids []int32) (map[int32]map[CheckKind]TargetCheck, error)
  func (s *Store) TargetsToCheck(ctx, before time.Time) ([]int32, error) // a kind never checked, or checked before `before`
  ```
  Table `target_checks (target_id INTEGER NOT NULL REFERENCES publish_targets (id) ON DELETE CASCADE, kind TEXT NOT NULL CHECK (…three…), checked_at TIMESTAMPTZ(3) NOT NULL, found TEXT NOT NULL CHECK (…four…), pointer TEXT NOT NULL DEFAULT '', files INTEGER NOT NULL DEFAULT 0, missing INTEGER NOT NULL DEFAULT 0, error TEXT NOT NULL DEFAULT '', PRIMARY KEY (target_id, kind))`. The update that moves a location to another place deletes its rows (where it resets the pushed state today).
- Produces (catalog):
  ```go
  // CheckTarget reads the three kinds of one location and records what it found: one task of kind
  // check. A kind whose publish runs now is left out (that publish ends with its own check).
  func (s *Service) CheckTarget(ctx context.Context, id int32, by string)
  func (s *Service) StartCheck(id int32, by string)          // in the background
  func (s *Service) StartChecksDue()                          // the tick: TargetsToCheck(now - 24h), by BySchedule
  type TargetState string // StateInSync = "in_sync", StateBehind, StateNewer, StateIncomplete, StateDiffers, StateNever, StateFailed, StateUnchecked, StateCheckFailed
  type KindStatus struct { State TargetState; Reason string /* the error, for failed and check_failed; what differs, for differs */
      CheckedAt time.Time; Files, Missing int; Remote any /* nil, or the kind's summary below */ }
  type CatalogueRemote struct { Version int64; SHA256 string; Bytes int64; CreatedAt string }
  type TemplatesRemote struct { Revision int64; MadeAt string; Archives, Templates int; Bytes int64 }
  type SecurityRemote  struct { Format, MadeAt string; Parts int; Bytes, Rows int64; Feeds []SecurityFeed }
  type SecurityFeed    struct { Feed, Version, ImportedAt string } // the eight lists of the pointer's `feeds`, in the order of secset.Feeds
  // pure: no database, no bucket
  func catalogueState(c *store.TargetCheck, lastError string, local store.PublishedFile, hasLocal bool) KindStatus
  func templatesState(c *store.TargetCheck, lastError string, view store.NucleiPublish, now time.Time) KindStatus
  func securityState(c *store.TargetCheck, lastError string, set store.SecSet, hasSet bool) KindStatus
  func (s *Service) TargetStatuses(ctx, targets []store.PublishTarget) (map[int32]map[store.CheckKind]KindStatus, error)
  ```
- Produces (API): `POST /api/publish-targets/{id}/check` → 202 `{"ok":true}` (404 unknown; 409 `conflict` with the existing text when the machine has no key). In `GET /api/publish-targets` each item gains `catalogue`, and `nuclei` and `security` gain the same five fields: `state`, `reason`, `checked_at` (null when never), `files`, `missing`, `remote` (null or the kind's summary: catalogue `{version, sha256, bytes, created_at}`, templates `{revision, made_at, archives, templates, bytes}`, security `{format, made_at, parts, bytes, rows, feeds: [{feed, version, imported_at}]}`), `task` (null, or the task view of Task 1: the running publish of that kind for the location, else its last one); each item gains `check_task` (the location's running or last `check`); the envelope gains `makes: {security: task|null, templates: task|null}` (running makes).

What a check reads, per kind, under the kind's push lock taken without waiting (`TryLock…`; not taken → that kind is left as it was):
1. The pointer: none → `none`; not readable as this kind's pointer (does not parse, another format, over the size bound) → `unreadable` with the text; a store error → `error` with its text.
2. Only when the pointer is the one this database holds now (the comparison of the state, below, says "same"): the files it names, listed with sizes — catalogue: `v1/versions/<n>.json.gz` of the pointer's `bytes` and every icon of the local version (the icon's `bytes` from `published_icons`); templates: every source's archive of its `bytes`; security: every part of its `bytes`. `Files` = how many were compared, `Missing` = absent or of another size. A list that fails makes the whole kind `error`.

The state, in this order:
1. the target's error of that kind (`last_error` / `nuclei_error` / `security_error`) is set → `failed`, reason the error;
2. no check row → `unchecked`;
3. found `error` → `check_failed`, reason the error;
4. found `none` → `never`;
5. found `unreadable` → `differs`, reason `S3 holds a pointer this database cannot read` (for a security pointer of `secset.FormatV1`: `S3 holds a set of the older format`);
6. this database holds nothing of the kind (no version, no archive to publish, no readable set) → `newer`;
7. compared with what this database would publish now —
   - catalogue: same version and same sha256 → same; same version, another sha256 → `differs` (`S3 holds another file as version <n>`); lower → `behind`; higher → `newer`;
   - templates: `nucleiPointerOf(view, &remote, now)` has the same entries as the remote (`sameEntries`) and the same revision → same; remote revision higher → `newer`; otherwise `behind`;
   - security: the same text as `sec_set.pointer` → same; else by `made_at`: earlier → `behind`, later → `newer`, equal → `differs` (`S3 holds another set made at the same time`);
8. same → `missing > 0` ? `incomplete` : `in_sync`.

`Remote` is filled whenever the pointer parsed (states 6–8 and `failed` over a parsed pointer).

- [ ] **Step 1: Migration 0036 and its test** (`TestTheTargetChecksMigrationGoesDownAndUp`; `TestRemovingALocationRemovesItsChecks` in the store).
- [ ] **Step 2: Store tests, failing, then the store.** `TestSaveTargetCheckRecordsAndReplaces`; `TestACheckOfAMovedLocationIsNotRecorded` (the place changed between read and save → `recorded=false`, no row); `TestMovingALocationClearsItsChecks`; `TestTargetsToCheck` (never checked; one kind older than the bound; all fresh → not listed).
- [ ] **Step 3: The listers with sizes**, tests in `internal/publish/publish_test.go` on memblob (`ListIconSizes`, `ListNucleiArchiveSizes`, `VersionSize` there / not there).
- [ ] **Step 4: The state, tests first.** `internal/catalog/state_test.go`: `TestStateOfATarget`, one table per kind, a row for each of the eight rules above and for each branch of rule 7 (among them: a v1 security pointer → `differs` with the older-format reason; a catalogue pointer of the same version and another sha → `differs`; the error set over an in-sync check → `failed` with `Remote` still filled; a check older than a newly made version → `behind`). Then `internal/catalog/state.go`.
- [ ] **Step 5: The check, tests first.** `internal/catalog/check_test.go`:
  - `TestACheckAfterAPublishSaysInSync` (three subtests): publish, then `CheckTarget` → `in_sync`, `Files` = what was published, `Missing` 0, one `check` task `done` whose result names the three states.
  - `TestACheckFindsAMissingFile` (three subtests: delete one icon / one archive / one part from the memblob) → `incomplete`, `Missing` 1.
  - `TestACheckFindsAFileOfAnotherSize` (security part overwritten shorter) → `incomplete`.
  - `TestACheckOfAnEmptyBucketSaysNever`.
  - `TestACheckThatCannotListSaysSo` (`hooks.list` fails) → `check_failed` with the list-permission text; the `check` task is `failed`.
  - `TestACheckThatCannotReadSaysSo` (reads fail) → `check_failed`.
  - `TestACheckWritesNothing`: `e.record(name)` shows no `put` and no `delete` during a check, for a bucket in each of: in sync, behind, incomplete, empty.
  - `TestACheckLeavesOutAKindThatIsBeingPublished`: the security push lock held → the security row is unchanged, the other two are recorded.
  - `TestAPublishEndsWithItsCheck` (three subtests): after a publish alone the kind's row exists and says `in_sync`; the publish's task passed the step `Checking what the target holds`.
  - `TestAPublishWhoseCheckFailsIsStillDone`: lists fail after the pointer is written → the publish task `done`, the kind `check_failed`.
  - `TestChecksDueOnTheTick`: a new location with no checks → `StartChecksDue` → three rows and one `check` task by `schedule`; again at once → nothing; with the clock 25 h on → checked again.
- [ ] **Step 6:** Implement `internal/catalog/check.go`; call the kind's check as the last step of `pushOnce`, `pushNucleiOnce`, `pushSecurityOnce` when the outcome is `Pushed` (and for a person's run also when `UpToDate`), inside the lock, after the record; `svc.StartChecksDue()` at the end of `publishTick`.
- [ ] **Step 7: API, tests first.** `TestTheTargetsListCarriesStateRemoteAndTask` (after a publish: `state: "in_sync"`, the `remote` of each kind with its fields — the security one with its eight `feeds` in order, and `security_set.feeds` the same — `task.status: "done"`; before any check: `unchecked`, `remote: null`, `checked_at: null`); `TestTheCheckRoute` (202, then a `check` task by `owner`; 404; the list's `check_task`); `TestTheListNamesARunningMake` (`makes.security` while a make runs, null after). Then the handlers: the list reads `TargetStatuses`, `TasksOfTargets`, `RunningMakes` once per request (no query per item).
- [ ] **Step 8:** The packages touched; the static checks. Commit `Publishing: a check against S3 and the state it gives each target`.

---

### Task 5: The Publishing page

**Files:**
- Modify: `web/src/lib/types.ts`, `web/src/lib/api.ts`, `web/src/lib/publishing.ts`, `web/src/lib/publishing.test.ts`, `web/src/routes/publishing/+page.svelte`
- Create: `web/src/lib/tasks.ts`, `web/src/lib/tasks.test.ts`

**Interfaces:**
- Consumes: the list's new fields and `POST …/check` (Task 4), the task view (Task 1).
- Produces (`web/src/lib/tasks.ts`, used by Task 6 too):
  ```ts
  export interface Task { id: number; kind: TaskKindName; target_id: number; target_name: string; started_by: string;
    status: 'running'|'done'|'nothing'|'failed'|'interrupted'; step: string; done: number; total: number;
    result: string; error: string; repeats: number; started_at: string; finished_at: string | null }
  export function taskKindLabel(kind: TaskKindName): string  // 'Publish catalogue' | 'Publish Nuclei templates' | 'Publish security data' | 'Check against S3' | 'Make security set' | 'Make Nuclei templates'
  export function taskStatusLabel(s: Task['status']): string // 'Running' | 'Done' | 'Nothing to do' | 'Failed' | 'Interrupted'
  export function progressLine(t: Task): string  // 'Parts 40 of 149' | 'Parts 40' (total 0) | the step alone | '' when not running
  export function taskOutcomeLine(t: Task, at: (s: string) => string): string // 'Failed 17:40 — <error>' (+ ', repeated N times' ) | 'Done 17:41 — <result>' | 'Nothing to do 17:41 — <result>' | 'Interrupted 17:40'
  export function duration(t: Task, now: Date): string
  export function tasksHref(f: { target?: number; kind?: string; status?: string; page?: number }): string
  ```
- Produces (`publishing.ts`): `stateLabel(state)` (the nine texts of Global Constraints); `stateTone(state): 'ok'|'warn'|'bad'|'muted'` (`in_sync` ok; `behind`, `incomplete`, `newer`, `differs`, `never` warn; `failed`, `check_failed` bad; `unchecked` muted); `rowHeadline(k, making)` — `Publishing… <progressLine>` when the kind's task runs, `The security set is being made: <progressLine>` / `The templates are being made: <progressLine>` when its make runs, else `stateLabel`; `onS3Line(kind, k, at)`; `hereLine(kind, k, view, at)` ('' when the state is `in_sync` or there is nothing local); `checkedLine(t, at)` (`Checked against S3 <when>` from the oldest `checked_at` of the three, `Not checked against S3 yet`, or `Checking…` while the location's check task runs); `lastTaskLine(k, at)` ('' unless the last task failed, was interrupted, or the state is `failed`); `anyTaskRunning(v)`.

What a location shows (replacing today's per-kind status lines `stateLine`, `iconsLine`, `nucleiTargetLine`, `securityTargetLine`, `securityErrorLine`, which go with their tests once nothing uses them):
- its head as today, plus on the right `checkedLine` and a button `Check` (accessible name `Check against S3: <name>`; disabled while its check runs or without the machine key);
- three rows; each: the kind's label; a badge with `rowHeadline` in `stateTone`'s colour; a muted line `On S3: …`; when not empty `Here: …`; the reason for `differs`, `failed`, `check_failed`, `incomplete` (`<missing> of <files> files are missing or of another size`); when not empty `lastTaskLine` with a link `History` to `tasksHref({target, kind})`; the button `Publish` (disabled while the kind's task for the location runs); the templates' `Publish anyway…` as today.
- Exact line shapes — `On S3:` catalogue `version <n> · made <created_at>`; templates `revision <n> · <archives> archives · <templates> templates · <size>`; security `set of <made_at> · <parts> parts · <size>`; when `remote` is null and the state is `never`: `nothing`; when null otherwise: the line is left out. `Here:` the same shape from the envelope (`newest`, `nuclei_revision`, `security_set`).
- The Security data row names the lists of the set S3 holds, under its `On S3:` line: one muted line per list, `<list's name> <version> · imported <when>` (the names as the Imports page's cards have them, from `web/src/lib/security.ts`; a list with an empty version reads `<name>: not in this set`), in a `<details>` whose summary reads `8 lists in this set`. When the local set differs, the envelope's `security_set` gains the same `feeds` and the `Here:` line gets the same details.
- The header's security line (`securitySetLine`) stays, followed by a link `Security lists` to `/imports#security-lists`; the Security data row's details end with the same link. The Imports page's "Security lists" heading gets `id="security-lists"`.
- Polling: every 2 s while `anyTaskRunning(v)` or the existing waiting condition holds, plus the existing few looks after a button; it stops otherwise.

- [ ] **Step 1: Unit tests, failing** (`tasks.test.ts`, `publishing.test.ts`): every label; `progressLine` for a total, no total, not running; `taskOutcomeLine` for each status and for `repeats: 2`; `rowHeadline` for a running publish, a running make, each state; `onS3Line` per kind, for `never`, for a null remote; `feedLines(feeds, at)` (eight lines in order, the empty-version case); `hereLine` empty when in sync; `checkedLine` three cases; `lastTaskLine` cases; `anyTaskRunning`; `stateTone` for all nine.
- [ ] **Step 2:** Implement the helpers; `pnpm --dir web test` — PASS.
- [ ] **Step 3:** The page: types, `api.checkPublishTarget(id)`, the rows as above, the `Check` button, polling. The badge uses the existing `Badge` variants (`default` for ok, `secondary` for warn, `destructive` for bad, `outline` for muted) — no new component.
- [ ] **Step 4:** `pnpm --dir web check` — 0 errors; `pnpm --dir web test` — PASS; `pnpm --dir web build`. Commit `Publishing: each target shows its state, what S3 holds and its task`.

---

### Task 6: The Tasks page

**Files:**
- Create: `web/src/routes/tasks/+page.ts`, `web/src/routes/tasks/+page.svelte`
- Modify: `web/src/lib/api.ts` (`tasks(params)`), `web/src/lib/nav.ts`, `web/src/lib/nav.test.ts`, `web/src/lib/tasks.ts`, `web/src/lib/tasks.test.ts`

**Interfaces:**
- Consumes: `GET /api/tasks` (Task 1), `web/src/lib/tasks.ts` (Task 5).

- Operations gains `Tasks` (`/tasks`) after `Publishing`.
- The page: a title `Tasks`; one line `Publishes, checks and makes of the last 30 days. A scheduled run that had nothing to do is not listed.`; filters as links or selects in the address (`kind`, `status`, `target`), a `Clear` link when one is set; a table after the Imports page's history table: What (`taskKindLabel`), Target (the name, `—` for a make), Started (`when`), By, Took (`duration`), Status (badge: Running default, Done secondary, Nothing to do outline, Failed and Interrupted destructive), Result (while running `progressLine`; else the result; a failure's error in full, wrapped, with `repeated N times, last <when>` when `repeats > 0`). Pager as the Imports page's. Empty: `No task yet.` / with a filter `No task matches.`
- It looks again every 2 s while a listed task runs (`invalidateAll`, as the Imports page does).

- [ ] **Step 1:** Tests, failing: `nav.test.ts` (the entry and its order); `tasks.test.ts` (`tasksHref` with each filter and page; `duration` for a running and a finished task).
- [ ] **Step 2:** Implement; `pnpm --dir web check && pnpm --dir web test && pnpm --dir web build`. Commit `Tasks: a page of the runs`.

---

### Task 7: The notes

**Files:**
- Modify: `deploy/README.md`
- Modify: `docs/superpowers/specs/2026-12-17-publishing-tasks-and-s3-check-design.md` (a section `## As built` for anything the build decided differently)

- `deploy/README.md`, in the publishing part: what a task is and where to see it; the nine states in one table with what each means and what to do; what a check reads and that it writes nothing; when it runs (after a publish, once a day, the button); that the key needs to list under `v1/icons/`, `v1/nuclei/archives/` and `v1/security/parts/` for a check (without it: `Could not check`); the 30 days; `interrupted` after a restart; that after this upgrade every location reads `Not checked yet` until the first tick checks it (within five minutes); the upgrade window of the security set (a v1 set is made again) now shows as a `Make security set` task — the passage that says it is visible only in the log is corrected.
- Every sentence is checked against the code as built; anything the page words differently is worded as the page does.

- [ ] **Step 1:** Write; `grep -n -i "pushed\|push now" deploy/README.md` and bring the publishing part's wording to "publish/published" where it speaks of the page. Commit `Publishing: the notes on tasks, states and the check`.
