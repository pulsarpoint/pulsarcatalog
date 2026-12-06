-- name: AddUser :one
INSERT INTO users (username, password_hash, created_at)
VALUES ($1, $2, $3)
ON CONFLICT (username) DO NOTHING
RETURNING id;

-- name: SetPassword :execrows
UPDATE users SET password_hash = $2 WHERE username = $1;

-- name: UserByName :one
SELECT id, username, password_hash FROM users WHERE username = $1;

-- name: DeleteUserSessions :exec
DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE username = $1);

-- name: CreateSession :exec
INSERT INTO sessions (token_hash, user_id, expires_at)
SELECT $1, id, $3 FROM users WHERE username = $2;

-- name: SessionByHash :one
SELECT u.username, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id
WHERE s.token_hash = $1;

-- name: DeleteSession :exec
DELETE FROM sessions WHERE token_hash = $1;

-- name: TakeToken :one
-- Refill and take one token in one statement, on the caller's clock. A key seen for the
-- first time starts full (burst) minus the one taken; an existing key is refilled by the
-- time since updated_at up to burst, and the token is taken only if one is there.
INSERT INTO rate_limits (key, tokens, updated_at)
SELECT sqlc.arg(key)::text, (sqlc.arg(burst)::float8 - 1)::float8, sqlc.arg(now)::timestamptz
WHERE sqlc.arg(burst)::float8 >= 1
ON CONFLICT (key) DO UPDATE
SET tokens = LEAST(sqlc.arg(burst)::float8, rate_limits.tokens + GREATEST(0, extract(epoch FROM sqlc.arg(now)::timestamptz - rate_limits.updated_at)::float8) / 3600.0 * sqlc.arg(per_hour)::float8) - 1,
    updated_at = sqlc.arg(now)::timestamptz
WHERE LEAST(sqlc.arg(burst)::float8, rate_limits.tokens + GREATEST(0, extract(epoch FROM sqlc.arg(now)::timestamptz - rate_limits.updated_at)::float8) / 3600.0 * sqlc.arg(per_hour)::float8) >= 1
RETURNING true::boolean AS taken;
