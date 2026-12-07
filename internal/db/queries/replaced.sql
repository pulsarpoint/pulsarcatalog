-- name: ProductForReplace :one
SELECT (retired_at IS NOT NULL)::boolean AS retired, replaced_by FROM products WHERE key = $1 FOR UPDATE;

-- name: SetProductReplacedBy :exec
UPDATE products SET replaced_by = sqlc.narg('target') WHERE key = @key;

-- name: InsertReplacedByLog :exec
INSERT INTO replaced_by_log (key, target, "by", at) VALUES (@key, sqlc.narg('target'), @by, @at::timestamptz);

-- name: EntryReplacedByLog :many
SELECT l.target, t.name AS target_name, l."by", l.at
FROM replaced_by_log l LEFT JOIN products t ON t.key = l.target
WHERE l.key = $1 ORDER BY l.id;

-- name: ReplacedByRetiredTargets :many
SELECT p.key, p.replaced_by::text AS target FROM products p JOIN products t ON t.key = p.replaced_by
WHERE t.retired_at IS NOT NULL ORDER BY p.key COLLATE "C";
