-- name: LocalMarks :many
SELECT key, edit_mark FROM local_marks;

-- name: LocalApplied :one
SELECT EXISTS (SELECT 1 FROM local_applies WHERE fingerprint = $1);

-- name: InsertLocalApply :exec
INSERT INTO local_applies (fingerprint, applied_at) VALUES ($1, $2);

-- name: NewestLocalImport :one
SELECT id, status FROM imports WHERE source = 'local' ORDER BY id DESC LIMIT 1;

-- name: UpsertLocalMark :exec
INSERT INTO local_marks (key, edit_mark, edited_by, edited_at) VALUES ($1, $2, $3, $4)
ON CONFLICT (key) DO UPDATE SET edit_mark = EXCLUDED.edit_mark, edited_by = EXCLUDED.edited_by, edited_at = EXCLUDED.edited_at;

-- name: LocalMarkList :many
SELECT key, edit_mark FROM local_marks ORDER BY key;
