-- What a check found on a location's bucket (internal/store/checks.go): one row per location
-- and kind, replaced by the next check.

-- A check's finding, only while the location is where the check read it (an edit that moved it
-- meanwhile is not recorded for the new place). FOR SHARE: an edit that moves the location waits
-- for this insert's commit and then clears the checks, so none is left for the old place.
-- name: SaveTargetCheck :execrows
INSERT INTO target_checks (target_id, kind, checked_at, found, pointer, files, missing, error)
SELECT p.id, @kind, @checked_at, @found, @pointer, @files, @missing, @error
FROM publish_targets p
WHERE p.id = @id AND p.endpoint_key = @endpoint_key AND p.bucket = @bucket AND p.prefix = @prefix
FOR SHARE
ON CONFLICT (target_id, kind) DO UPDATE SET checked_at = EXCLUDED.checked_at, found = EXCLUDED.found,
    pointer = EXCLUDED.pointer, files = EXCLUDED.files, missing = EXCLUDED.missing, error = EXCLUDED.error;

-- The ids come as a JSON array (a int[] parameter would make sqlc use lib/pq).
-- name: TargetChecks :many
SELECT * FROM target_checks WHERE target_id IN (SELECT jsonb_array_elements_text(@ids::jsonb)::int) ORDER BY target_id, kind;

-- A location moved to another place holds nothing known there: its checks go.
-- name: DeleteTargetChecks :exec
DELETE FROM target_checks WHERE target_id = $1;

-- A restore: nothing the checks found is known of the restored database's world.
-- name: DeleteAllTargetChecks :exec
DELETE FROM target_checks;

-- Locations with a kind never checked, or checked before @before.
-- name: TargetsToCheck :many
SELECT p.id FROM publish_targets p
WHERE (SELECT count(*) FROM target_checks c WHERE c.target_id = p.id AND c.checked_at >= @before) < 3
ORDER BY p.id;
