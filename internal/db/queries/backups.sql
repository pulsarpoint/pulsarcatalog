-- name: BackupSettings :one
SELECT enabled, every_hours, keep, updated_by, updated_at FROM backup_settings;

-- name: SaveBackupSettings :exec
UPDATE backup_settings SET enabled = @enabled, every_hours = @every_hours, keep = @keep,
    updated_by = @updated_by, updated_at = @updated_at;

-- name: InsertRestore :exec
INSERT INTO restores (restored_from, restored_at, restored_by, previous_database)
VALUES (@restored_from, @restored_at, @restored_by, @previous_database);

-- name: NewestRestore :one
SELECT restored_from, restored_at, restored_by, previous_database FROM restores
ORDER BY restored_at DESC, id DESC LIMIT 1;

-- name: DeleteAllSessions :exec
DELETE FROM sessions;
