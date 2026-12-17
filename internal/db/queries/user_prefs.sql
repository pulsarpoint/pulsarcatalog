-- name: UserPref :one
SELECT p.value FROM user_prefs p JOIN users u ON u.id = p.user_id
WHERE u.username = @username::text AND p.key = @key::text;

-- name: SetUserPref :execrows
INSERT INTO user_prefs (user_id, key, value, updated_at)
SELECT u.id, @key::text, @value::jsonb, @now::timestamptz FROM users u WHERE u.username = @username::text
ON CONFLICT (user_id, key) DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at;

-- name: DeleteUserPref :exec
DELETE FROM user_prefs WHERE key = @key::text AND user_id = (SELECT id FROM users WHERE username = @username::text);
