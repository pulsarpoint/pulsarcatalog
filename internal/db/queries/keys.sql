-- name: AddKey :one
INSERT INTO api_keys (name, role, key_hash, created_at)
VALUES ($1, $2, $3, $4)
ON CONFLICT (name) DO NOTHING
RETURNING name, role, created_at;

-- name: RemoveKey :execrows
DELETE FROM api_keys WHERE name = $1;

-- name: ListKeys :many
SELECT name, role, created_at FROM api_keys ORDER BY name;

-- name: KeyByHash :one
SELECT name, role, created_at FROM api_keys WHERE key_hash = $1;
