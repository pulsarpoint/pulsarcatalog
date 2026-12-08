-- The publish targets (internal/store/targets.go). Whether a target's push runs is read from
-- pg_locks there (sqlc does not know the view).

-- name: InsertPublishTarget :one
INSERT INTO publish_targets (name, endpoint, region, bucket, prefix, access_key, secret_key, enabled, updated_by, updated_at)
VALUES (@name, @endpoint, @region, @bucket, @prefix, @access_key, @secret_key, @enabled, @updated_by, @updated_at)
RETURNING id;

-- An edit: a key left out (NULL) keeps the stored one. A target moved to another place
-- (endpoint, bucket or prefix) holds no version there yet: its state starts again.
-- name: UpdatePublishTarget :execrows
UPDATE publish_targets SET name = @name, endpoint = @endpoint, region = @region, bucket = @bucket, prefix = @prefix,
    access_key = COALESCE(sqlc.narg(access_key)::bytea, access_key), secret_key = COALESCE(sqlc.narg(secret_key)::bytea, secret_key),
    enabled = @enabled, updated_by = @updated_by, updated_at = @updated_at,
    pushed_version = CASE WHEN lower(endpoint) = lower(@endpoint) AND bucket = @bucket AND prefix = @prefix THEN pushed_version ELSE 0 END,
    pushed_at = CASE WHEN lower(endpoint) = lower(@endpoint) AND bucket = @bucket AND prefix = @prefix THEN pushed_at END,
    last_error = CASE WHEN lower(endpoint) = lower(@endpoint) AND bucket = @bucket AND prefix = @prefix THEN last_error ELSE '' END
WHERE id = @id;

-- name: DeletePublishTarget :execrows
DELETE FROM publish_targets WHERE id = $1;

-- One page of the targets by name.
-- name: PublishTargetsPage :many
SELECT id, name, endpoint, region, bucket, prefix, access_key, secret_key, enabled, pushed_version, pushed_at, last_error,
    updated_by, updated_at
FROM publish_targets ORDER BY name COLLATE "C", id LIMIT $1 OFFSET $2;

-- name: CountPublishTargets :one
SELECT count(*) FROM publish_targets;

-- name: PublishTarget :one
SELECT id, name, endpoint, region, bucket, prefix, access_key, secret_key, enabled, pushed_version, pushed_at, last_error,
    updated_by, updated_at
FROM publish_targets WHERE id = $1;

-- Every target that is on, by name.
-- name: EnabledPublishTargets :many
SELECT id, name, pushed_version FROM publish_targets WHERE enabled ORDER BY name COLLATE "C", id;

-- The target holds version: pushed_at moves only when the version is new to it. Only while the
-- target is where the push read it (an edit that moved it during the push is not overwritten).
-- name: PublishTargetPushed :execrows
UPDATE publish_targets SET pushed_at = CASE WHEN pushed_version = @version THEN COALESCE(pushed_at, @at) ELSE @at END,
    pushed_version = @version, last_error = ''
WHERE id = @id AND endpoint = @endpoint AND bucket = @bucket AND prefix = @prefix;

-- A push's failure, only while the target is where the push read it.
-- name: PublishTargetFailed :execrows
UPDATE publish_targets SET last_error = @last_error
WHERE id = @id AND endpoint = @endpoint AND bucket = @bucket AND prefix = @prefix;

-- A note on the target (its keys do not open); no row when the note is there already.
-- name: NotePublishTarget :execrows
UPDATE publish_targets SET last_error = @last_error WHERE id = @id AND last_error <> @last_error;
