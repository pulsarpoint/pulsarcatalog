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

-- The Wappalyzer button's row: running until its download is imported or has failed. The
-- unique index imports_one_running refuses a second one of the source.
-- name: InsertRunningImport :one
INSERT INTO imports (source, version, started_at, imported_by, status)
VALUES ($1, '', $2, $3, 'running')
RETURNING id;

-- The import that uses a running row: its version, who started it and the reader's warnings
-- are written, and the row becomes an ordinary 'imported' one. No row when it is not running.
-- name: UseRunningImport :one
UPDATE imports SET version = @version, imported_by = @imported_by, warnings = @warnings, status = 'imported'
WHERE id = @id AND source = @source AND status = 'running'
RETURNING id;

-- name: FailRunningImport :exec
UPDATE imports SET status = 'failed', error = @error, finished_at = @finished_at WHERE id = @id AND status = 'running';

-- Imports a stop left running: nothing runs them any more.
-- name: FailAllRunningImports :execrows
UPDATE imports SET status = 'failed', error = @error, finished_at = @finished_at WHERE status = 'running';

-- The newest import of a source that read its source (not one still running or one that
-- failed), with its status: one whose merge failed is read but not merged.
-- name: LastImport :one
SELECT id, version, status FROM imports WHERE source = $1 AND status NOT IN ('running', 'failed') ORDER BY id DESC LIMIT 1;

-- The newest import of each source that read its source (not running, not failed; the
-- merges' own rows are no source) when it is not merged: stored and its merge not run, or
-- its merge failed. An older one is not: a newer import of the source holds its records.
-- name: UnmergedImports :many
SELECT id FROM (
    SELECT DISTINCT ON (source) id, status FROM imports
    WHERE source <> 'merge' AND status NOT IN ('running', 'failed')
    ORDER BY source, id DESC
) newest
WHERE status IN ('imported', 'merge_failed')
ORDER BY id;
