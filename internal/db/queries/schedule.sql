-- name: ScheduleStarted :exec
INSERT INTO schedule_runs (name, last_started) VALUES (@name, @at)
ON CONFLICT (name) DO UPDATE SET last_started = EXCLUDED.last_started;

-- name: ScheduleFinished :exec
INSERT INTO schedule_runs (name, last_finished, last_result, last_error) VALUES (@name, @at, @result, @error)
ON CONFLICT (name) DO UPDATE SET last_finished = EXCLUDED.last_finished, last_result = EXCLUDED.last_result,
    last_error = EXCLUDED.last_error;

-- name: ScheduleRun :one
SELECT * FROM schedule_runs WHERE name = $1;
