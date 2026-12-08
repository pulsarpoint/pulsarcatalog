-- name: ScheduleStarted :exec
-- The result of the run before is cleared: a running run shows its own steps, not that.
INSERT INTO schedule_runs (name, last_started) VALUES (@name, @at)
ON CONFLICT (name) DO UPDATE SET last_started = EXCLUDED.last_started, last_result = '';

-- name: ScheduleFinished :exec
INSERT INTO schedule_runs (name, last_finished, last_result, last_error) VALUES (@name, @at, @result, @error)
ON CONFLICT (name) DO UPDATE SET last_finished = EXCLUDED.last_finished, last_result = EXCLUDED.last_result,
    last_error = EXCLUDED.last_error;

-- name: ScheduleRun :one
SELECT * FROM schedule_runs WHERE name = $1;

-- name: ScheduleStep :exec
UPDATE schedule_runs SET last_result = @result WHERE name = @name;

-- name: SetScheduleRun :exec
INSERT INTO schedule_runs (name, last_started, last_finished, last_result, last_error)
VALUES (@name, @last_started, @last_finished, @last_result, @last_error)
ON CONFLICT (name) DO UPDATE SET last_started = EXCLUDED.last_started, last_finished = EXCLUDED.last_finished,
    last_result = EXCLUDED.last_result, last_error = EXCLUDED.last_error;

-- name: DeleteScheduleRun :exec
DELETE FROM schedule_runs WHERE name = $1;
