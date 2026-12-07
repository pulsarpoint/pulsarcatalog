-- name: LocalMarks :many
SELECT key, edit_mark FROM local_marks;

-- The folder applied last: the newest applied_at (a re-applied folder's row is moved up).
-- name: LastLocalApply :one
SELECT fingerprint, applied_at FROM local_applies ORDER BY applied_at DESC LIMIT 1;

-- name: UpsertLocalApply :exec
INSERT INTO local_applies (fingerprint, applied_at) VALUES ($1, $2)
ON CONFLICT (fingerprint) DO UPDATE SET applied_at = EXCLUDED.applied_at;

-- name: UpsertLocalMark :exec
INSERT INTO local_marks (key, edit_mark, edited_by, edited_at) VALUES ($1, $2, $3, $4)
ON CONFLICT (key) DO UPDATE SET edit_mark = EXCLUDED.edit_mark, edited_by = EXCLUDED.edited_by, edited_at = EXCLUDED.edited_at;

-- name: LocalMarkList :many
SELECT key, edit_mark FROM local_marks ORDER BY key;
