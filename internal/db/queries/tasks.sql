-- name: StartTask :one
INSERT INTO tasks (kind, target_id, target_name, started_by, status, started_at)
VALUES (@kind, sqlc.narg('target_id'), @target_name, @started_by, 'running', @at)
RETURNING id;

-- name: TaskStep :exec
UPDATE tasks SET step = @step, done = @done, total = @total WHERE id = @id AND status = 'running';

-- name: FinishTask :exec
UPDATE tasks SET status = @status, result = @result, error = @error, finished_at = @at
WHERE id = @id AND status = 'running';

-- name: LastFinishedTaskForUpdate :one
SELECT * FROM tasks
WHERE kind = @kind AND target_id IS NOT DISTINCT FROM sqlc.narg('target_id') AND finished_at IS NOT NULL
ORDER BY id DESC LIMIT 1
FOR UPDATE;

-- name: FoldTask :exec
UPDATE tasks SET repeats = repeats + 1, finished_at = @at WHERE id = @id;

-- name: DeleteTask :exec
DELETE FROM tasks WHERE id = $1;

-- name: InterruptRunningTasks :execrows
UPDATE tasks SET status = 'interrupted', finished_at = @at WHERE status = 'running';

-- name: PruneTasks :execrows
DELETE FROM tasks WHERE finished_at < @before;

-- name: ListTasks :many
SELECT * FROM tasks
WHERE (sqlc.narg('kind')::text IS NULL OR kind = sqlc.narg('kind'))
  AND (sqlc.narg('target_id')::int IS NULL OR target_id = sqlc.narg('target_id'))
  AND (sqlc.narg('status')::text IS NULL OR status = sqlc.narg('status'))
ORDER BY (status = 'running') DESC, id DESC
LIMIT $1 OFFSET $2;

-- name: CountTasks :one
SELECT count(*) FROM tasks
WHERE (sqlc.narg('kind')::text IS NULL OR kind = sqlc.narg('kind'))
  AND (sqlc.narg('target_id')::int IS NULL OR target_id = sqlc.narg('target_id'))
  AND (sqlc.narg('status')::text IS NULL OR status = sqlc.narg('status'));

-- name: TasksOfTargets :many
SELECT DISTINCT ON (target_id, kind) * FROM tasks
WHERE target_id IN (SELECT jsonb_array_elements_text(@ids::jsonb)::int) AND kind IN ('publish-catalogue', 'publish-templates', 'publish-security', 'check')
ORDER BY target_id, kind, (status = 'running') DESC, id DESC;

-- name: RunningMakes :many
SELECT DISTINCT ON (kind) * FROM tasks
WHERE status = 'running' AND kind IN ('make-security-set', 'make-templates')
ORDER BY kind, id DESC;
