-- Placeholder so that `sqlc generate` has a query to read; the next tasks add the real ones
-- and this file is then removed.

-- name: CountUsers :one
SELECT count(*) FROM users;
