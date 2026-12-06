-- name: InsertImport :one
INSERT INTO imports (source, version, started_at, imported_by, status, warnings)
VALUES ($1, $2, $3, $4, 'imported', $5)
RETURNING id;

-- name: FinishImport :exec
UPDATE imports SET finished_at = $2, counts = $3 WHERE id = $1;

-- name: SourceHashes :many
SELECT kind, key, content_hash FROM source_records WHERE source = $1;

-- name: UpsertRecord :exec
INSERT INTO source_records (source, kind, key, document, content_hash, import_id)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (source, kind, key)
DO UPDATE SET document = EXCLUDED.document, content_hash = EXCLUDED.content_hash, import_id = EXCLUDED.import_id;

-- name: DeleteRecord :exec
DELETE FROM source_records WHERE source = $1 AND kind = $2 AND key = $3;

-- name: AllRecords :many
SELECT source, kind, key, document FROM source_records
ORDER BY source, kind COLLATE "C", key COLLATE "C";

-- name: ListImports :many
SELECT * FROM imports ORDER BY id DESC LIMIT $1 OFFSET $2;

-- name: ImportByID :one
SELECT * FROM imports WHERE id = $1;
