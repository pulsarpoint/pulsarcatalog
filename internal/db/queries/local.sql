-- name: LocalMarks :many
SELECT kind, key, edit_mark FROM local_marks;

-- The folder applied last: the newest applied_at (a re-applied folder's row is moved up).
-- name: LastLocalApply :one
SELECT fingerprint, applied_at FROM local_applies ORDER BY applied_at DESC LIMIT 1;

-- name: UpsertLocalApply :exec
INSERT INTO local_applies (fingerprint, applied_at) VALUES ($1, $2)
ON CONFLICT (fingerprint) DO UPDATE SET applied_at = EXCLUDED.applied_at;

-- name: UpsertLocalMark :exec
INSERT INTO local_marks (kind, key, edit_mark, edited_by, edited_at) VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (kind, key) DO UPDATE SET edit_mark = EXCLUDED.edit_mark, edited_by = EXCLUDED.edited_by, edited_at = EXCLUDED.edited_at;

-- name: LocalMarkList :many
SELECT kind, key, edit_mark FROM local_marks ORDER BY kind, key;

-- name: LocalMarkByKindKey :one
SELECT kind, key, edit_mark, edited_by, edited_at FROM local_marks WHERE kind = $1 AND key = $2;

-- name: LocalNetworkServiceRecords :many
SELECT key, document, content_hash FROM source_records
WHERE source = 'local' AND kind = 'network_service'
ORDER BY key COLLATE "C";

-- name: LocalNetworkServiceHash :one
SELECT content_hash FROM source_records
WHERE source = 'local' AND kind = 'network_service' AND key = $1;
