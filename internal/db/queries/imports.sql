-- name: InsertImport :one
INSERT INTO imports (source, version, started_at, imported_by, status, warnings)
VALUES ($1, $2, $3, $4, 'imported', $5)
RETURNING id;

-- name: FinishImport :exec
UPDATE imports SET finished_at = $2, counts = $3 WHERE id = $1;

-- name: SourceHashes :many
SELECT kind, key, content_hash FROM source_records WHERE source = $1;

-- An import writes its added and changed records, and deletes its removed ones, in one
-- statement each: the rows are one JSON array (@rows) read with jsonb_to_recordset. That
-- reads a document that is JSON null as SQL NULL; COALESCE gives it back as the JSON null.
-- name: UpsertRecords :exec
INSERT INTO source_records (source, kind, key, document, content_hash, import_id)
SELECT @source::text, r.kind, r.key, COALESCE(r.document, 'null'::jsonb), r.content_hash, @import_id::bigint
FROM jsonb_to_recordset(@rows::jsonb) AS r (kind text, key text, document jsonb, content_hash text)
ON CONFLICT (source, kind, key)
DO UPDATE SET document = EXCLUDED.document, content_hash = EXCLUDED.content_hash, import_id = EXCLUDED.import_id;

-- name: DeleteRecords :exec
DELETE FROM source_records s
USING jsonb_to_recordset(@rows::jsonb) AS r (kind text, key text)
WHERE s.source = @source::text AND s.kind = r.kind AND s.key = r.key;

-- name: AllRecords :many
SELECT source, kind, key, document FROM source_records
ORDER BY source, kind COLLATE "C", key COLLATE "C";

-- name: ListImports :many
SELECT * FROM imports ORDER BY id DESC LIMIT $1 OFFSET $2;

-- name: ImportByID :one
SELECT * FROM imports WHERE id = $1;
