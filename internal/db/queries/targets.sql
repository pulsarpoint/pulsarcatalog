-- The publish targets (internal/store/targets.go). Whether a target's push runs is read from
-- pg_locks there (sqlc does not know the view).

-- name: InsertPublishTarget :one
-- A new location has all three switches off: the catalogue's (enabled), the templates', the
-- security data's.
INSERT INTO publish_targets (name, endpoint, endpoint_key, region, bucket, prefix, access_key, secret_key, enabled, nuclei, security, updated_by, updated_at)
VALUES (@name, @endpoint, @endpoint_key, @region, @bucket, @prefix, @access_key, @secret_key, false, false, false, @updated_by, @updated_at)
RETURNING id;

-- An edit: a key left out (NULL) keeps the stored one. An edit never changes a switch (enabled,
-- nuclei, security): each is its own statement below. A target moved to another place
-- (endpoint, bucket or prefix) holds no version, no templates and no security set there yet: its
-- state, the catalogue's, the templates' and the security set's, starts again.
-- name: UpdatePublishTarget :execrows
UPDATE publish_targets SET name = @name, endpoint = @endpoint, endpoint_key = @endpoint_key, region = @region, bucket = @bucket, prefix = @prefix,
    access_key = COALESCE(sqlc.narg(access_key)::bytea, access_key), secret_key = COALESCE(sqlc.narg(secret_key)::bytea, secret_key),
    updated_by = @updated_by, updated_at = @updated_at,
    pushed_version = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN pushed_version ELSE 0 END,
    pushed_at = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN pushed_at END,
    last_error = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN last_error ELSE '' END,
    nuclei_revision = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN nuclei_revision ELSE 0 END,
    nuclei_pointer = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN nuclei_pointer ELSE '' END,
    nuclei_pushed_at = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN nuclei_pushed_at END,
    nuclei_error = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN nuclei_error ELSE '' END,
    nuclei_ahead = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN nuclei_ahead ELSE 0 END,
    nuclei_cleanup_failed = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN nuclei_cleanup_failed ELSE 0 END,
    security_pointer = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN security_pointer ELSE '' END,
    security_pushed_at = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN security_pushed_at END,
    security_error = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN security_error ELSE '' END,
    security_cleanup_failed = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN security_cleanup_failed ELSE 0 END,
    security_verified_at = CASE WHEN endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix THEN security_verified_at END
WHERE id = @id;

-- name: DeletePublishTarget :execrows
DELETE FROM publish_targets WHERE id = $1;

-- One page of the targets by name.
-- name: PublishTargetsPage :many
SELECT * FROM publish_targets ORDER BY name COLLATE "C", id LIMIT $1 OFFSET $2;

-- name: CountPublishTargets :one
SELECT count(*) FROM publish_targets;

-- name: PublishTarget :one
SELECT * FROM publish_targets WHERE id = $1;

-- A switch of a location: the catalogue's (enabled), the templates' (nuclei) or the security
-- data's (security), one column each. They return the value before. No row: no such target.
-- name: SwitchTargetCatalogue :one
UPDATE publish_targets t SET enabled = @switched, updated_by = @updated_by, updated_at = @updated_at
FROM (SELECT p.id, p.enabled AS was FROM publish_targets p WHERE p.id = @id FOR UPDATE) old WHERE t.id = old.id
RETURNING old.was;

-- name: SwitchTargetNuclei :one
UPDATE publish_targets t SET nuclei = @switched, updated_by = @updated_by, updated_at = @updated_at
FROM (SELECT p.id, p.nuclei AS was FROM publish_targets p WHERE p.id = @id FOR UPDATE) old WHERE t.id = old.id
RETURNING old.was;

-- name: SwitchTargetSecurity :one
UPDATE publish_targets t SET security = @switched, updated_by = @updated_by, updated_at = @updated_at
FROM (SELECT p.id, p.security AS was FROM publish_targets p WHERE p.id = @id FOR UPDATE) old WHERE t.id = old.id
RETURNING old.was;

-- Every target whose catalogue is on, by name.
-- name: EnabledPublishTargets :many
SELECT id, name, pushed_version FROM publish_targets WHERE enabled ORDER BY name COLLATE "C", id;

-- The target holds version: pushed_at moves only when the version is new to it. Only while the
-- target is where the push read it (an edit that moved it during the push is not overwritten).
-- name: PublishTargetPushed :execrows
UPDATE publish_targets SET pushed_at = CASE WHEN pushed_version = @version THEN COALESCE(pushed_at, @at) ELSE @at END,
    pushed_version = @version, last_error = ''
WHERE id = @id AND endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix;

-- A push's failure, only while the target is where the push read it.
-- name: PublishTargetFailed :execrows
UPDATE publish_targets SET last_error = @last_error
WHERE id = @id AND endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix;

-- A note on the target (its keys do not open); no row when the note is there already.
-- name: NotePublishTarget :execrows
UPDATE publish_targets SET last_error = @last_error WHERE id = @id AND last_error <> @last_error;

-- Every target that takes the templates (its nuclei switch is on), by name, whatever its
-- catalogue's switch says.
-- name: NucleiTargets :many
SELECT id, name FROM publish_targets WHERE nuclei ORDER BY name COLLATE "C", id;

-- The target holds the templates' pointer (the text as written) at revision: nuclei_pushed_at
-- moves only when the pointer is new to it; the error and a restore's floor are cleared. Only
-- while the target is where the push read it.
-- name: NucleiTargetPushed :execrows
UPDATE publish_targets SET nuclei_pushed_at = CASE WHEN nuclei_pointer = @pointer THEN COALESCE(nuclei_pushed_at, @at) ELSE @at END,
    nuclei_revision = @revision, nuclei_pointer = @pointer, nuclei_cleanup_failed = @cleanup_failed, nuclei_error = '',
    nuclei_floor = NULL
WHERE id = @id AND endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix;

-- A template push's failure, only while the target is where the push read it.
-- name: NucleiTargetFailed :execrows
UPDATE publish_targets SET nuclei_error = @nuclei_error
WHERE id = @id AND endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix;

-- The target's pointer names a decisions' revision above the database's, or above the floor a
-- restore set on the target: marked, only while the target is where the push read it and the
-- database's revision or the floor is still below it (a "Publish anyway" that committed
-- meanwhile is not undone).
-- name: NucleiTargetAhead :execrows
UPDATE publish_targets SET nuclei_ahead = @revision
WHERE id = @id AND endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix
    AND ((SELECT revision FROM nuclei_state) < @revision OR nuclei_floor < @revision);

-- The ahead mark of a target, its row locked for the "Publish anyway" that clears it.
-- name: LockNucleiTargetAhead :one
SELECT nuclei_ahead FROM publish_targets WHERE id = $1 FOR UPDATE;

-- "Publish anyway" clears the ahead mark and a restore's floor.
-- name: ClearNucleiTargetAhead :exec
UPDATE publish_targets SET nuclei_ahead = 0, nuclei_floor = NULL WHERE id = $1;

-- A restore sets the restored decisions' revision as the floor of every target, whether it is
-- on, takes the templates or not (it may be switched on later, over the pointer it holds).
-- name: SetNucleiFloors :exec
UPDATE publish_targets SET nuclei_floor = (SELECT revision FROM nuclei_state);

-- Every target that takes the security set (its security switch is on), by name, whatever its
-- catalogue's switch says.
-- name: SecurityTargets :many
SELECT id, name FROM publish_targets WHERE security ORDER BY name COLLATE "C", id;

-- The target holds the security pointer (its text): security_pushed_at moves only when the text
-- is new to it, security_verified_at only when the push listed the parts (verified); the error
-- is cleared. Only while the target is where the push read it.
-- name: SecurityTargetPushed :execrows
UPDATE publish_targets SET security_pushed_at = CASE WHEN security_pointer = @pointer THEN COALESCE(security_pushed_at, @at) ELSE @at END,
    security_verified_at = CASE WHEN @verified::boolean THEN @at ELSE security_verified_at END,
    security_pointer = @pointer, security_cleanup_failed = @cleanup_failed, security_error = ''
WHERE id = @id AND endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix;

-- A security push's failure, only while the target is where the push read it.
-- name: SecurityTargetFailed :execrows
UPDATE publish_targets SET security_error = @security_error
WHERE id = @id AND endpoint_key = @endpoint_key AND bucket = @bucket AND prefix = @prefix;
