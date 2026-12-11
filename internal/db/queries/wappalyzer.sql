-- name: WappalyzerSettings :one
SELECT * FROM wappalyzer_settings WHERE id = 1;

-- name: SaveWappalyzerSettings :exec
UPDATE wappalyzer_settings SET repository = @repository, branch = @branch,
    github_token = CASE WHEN @keep_token::boolean THEN github_token ELSE sqlc.narg(token)::bytea END,
    auto_sync_enabled = @auto_sync_enabled, sync_interval_minutes = @sync_interval_minutes,
    updated_at = now(), updated_by = @updated_by WHERE id = 1;
