-- Nuclei templates (internal/store/nuclei.go). Rows go in as one JSON array per batch, never one
-- round trip per row; a TEXT[] column is read through to_jsonb. Content is BYTEA: it goes in as
-- base64 inside the rows and comes out of decode(..., 'base64'), byte for byte.

-- name: ListNucleiSources :many
SELECT id, slug, name, repository, branch, folder, github_token, auto_import, publishing, default_publish,
    runs_mode, to_jsonb(runs) AS runs, to_jsonb(hold_tags) AS hold_tags, to_jsonb(hold_folders) AS hold_folders,
    to_jsonb(helper_folders) AS helper_folders, licence_note, imported_commit, imported_at,
    stopped_commit, stopped_report, updated_by, updated_at
FROM nuclei_sources ORDER BY id;

-- name: GetNucleiSource :one
SELECT id, slug, name, repository, branch, folder, github_token, auto_import, publishing, default_publish,
    runs_mode, to_jsonb(runs) AS runs, to_jsonb(hold_tags) AS hold_tags, to_jsonb(hold_folders) AS hold_folders,
    to_jsonb(helper_folders) AS helper_folders, licence_note, imported_commit, imported_at,
    stopped_commit, stopped_report, updated_by, updated_at
FROM nuclei_sources WHERE id = $1;

-- name: ListNucleiReads :many
SELECT source_id, commit, folder, to_jsonb(helper_folders) AS helper_folders, to_jsonb(ignore_tags) AS ignore_tags,
    to_jsonb(ignore_files) AS ignore_files, read_at, counts
FROM sec_nuclei_reads;

-- name: GetNucleiRead :one
SELECT source_id, commit, folder, to_jsonb(helper_folders) AS helper_folders, to_jsonb(ignore_tags) AS ignore_tags,
    to_jsonb(ignore_files) AS ignore_files, read_at, counts
FROM sec_nuclei_reads WHERE source_id = $1;

-- What a source's templates are: a read compares before and after.
-- name: NucleiTemplateFingerprints :many
SELECT path, fingerprint, sha256, check_changed_at FROM sec_nuclei_templates WHERE source_id = $1;

-- name: DeleteNucleiTemplates :exec
DELETE FROM sec_nuclei_templates WHERE source_id = $1;

-- name: DeleteNucleiContents :exec
DELETE FROM sec_nuclei_contents WHERE source_id = $1;

-- name: DeleteNucleiFiles :exec
DELETE FROM sec_nuclei_files WHERE source_id = $1;

-- name: DeleteNucleiRead :exec
DELETE FROM sec_nuclei_reads WHERE source_id = $1;

-- rows: [{"path", "template_id", "name", "severity", "authors", "tags", "cve_ids", "verified", "runs",
-- "unknown_keys", "workflow", "signature_line", "sha256", "body", "helpers", "bytes"}] (the lists
-- are JSON arrays, never null). A new template is a change of its check until the read's end
-- says otherwise.
-- name: InsertNucleiTemplates :exec
INSERT INTO sec_nuclei_templates (source_id, path, template_id, name, severity, authors, tags, cve_ids, verified, runs,
    unknown_keys, workflow, signature_line, sha256, body, helpers, bytes, check_changed_at, changed_in_read)
SELECT @source_id::int, r.path, r.template_id, r.name, r.severity,
    ARRAY(SELECT jsonb_array_elements_text(r.authors)), ARRAY(SELECT jsonb_array_elements_text(r.tags)),
    ARRAY(SELECT jsonb_array_elements_text(r.cve_ids)), r.verified, ARRAY(SELECT jsonb_array_elements_text(r.runs)),
    ARRAY(SELECT jsonb_array_elements_text(r.unknown_keys)), r.workflow, r.signature_line, r.sha256, r.body,
    ARRAY(SELECT jsonb_array_elements_text(r.helpers)), r.bytes, @at::timestamptz, true
FROM jsonb_to_recordset(@rows::jsonb) AS r(path text, template_id text, name text, severity text, authors jsonb,
    tags jsonb, cve_ids jsonb, verified boolean, runs jsonb, unknown_keys jsonb, workflow boolean,
    signature_line boolean, sha256 text, body text, helpers jsonb, bytes int);

-- rows: [{"path", "content" (base64), "info"}]
-- name: InsertNucleiContents :exec
INSERT INTO sec_nuclei_contents (source_id, path, content, info)
SELECT @source_id::int, r.path, decode(r.content, 'base64'), r.info
FROM jsonb_to_recordset(@rows::jsonb) AS r(path text, content text, info jsonb);

-- name: InsertNucleiFile :exec
INSERT INTO sec_nuclei_files (source_id, path, kind, sha256, bytes, content)
VALUES (@source_id, @path, @kind, @sha256, @bytes, @content);

-- A template's missing helpers (a named path that is no stored helper file and no folder with
-- one under it) and its fingerprint: sha256 of body, then per named helper in path order
-- "\n" + path + " " + sha256 of the file (a folder: each file under it; a missing one: path + " missing").
-- name: SetNucleiFingerprints :exec
WITH entries AS (
    SELECT t.path, h, f.path AS file_path, f.sha256 AS file_sha
    FROM sec_nuclei_templates t
    CROSS JOIN LATERAL unnest(t.helpers) AS h
    LEFT JOIN sec_nuclei_files f ON f.source_id = t.source_id AND f.kind = 'helper'
        AND (f.path = h OR (right(h, 1) = '/' AND starts_with(f.path, h)))
    WHERE t.source_id = @source_id::int
), agg AS (
    SELECT path,
        string_agg(E'\n' || coalesce(file_path, h) || ' ' || coalesce(file_sha, 'missing'), ''
            ORDER BY h COLLATE "C", file_path COLLATE "C") AS tail,
        array_agg(h ORDER BY h COLLATE "C") FILTER (WHERE file_path IS NULL) AS missing
    FROM entries GROUP BY path
)
UPDATE sec_nuclei_templates t SET
    missing_helpers = coalesce((SELECT a.missing FROM agg a WHERE a.path = t.path), '{}'),
    fingerprint = encode(sha256(convert_to(t.body || coalesce((SELECT a.tail FROM agg a WHERE a.path = t.path), ''), 'UTF8')), 'hex')
WHERE t.source_id = @source_id::int;

-- A template whose check did not change keeps the time its check last changed.
-- rows: [{"path", "at"}]
-- name: KeepNucleiCheckTimes :exec
UPDATE sec_nuclei_templates t SET check_changed_at = r.at, changed_in_read = false
FROM jsonb_to_recordset(@rows::jsonb) AS r(path text, at timestamptz)
WHERE t.source_id = @source_id::int AND t.path = r.path;

-- name: InsertNucleiRead :exec
INSERT INTO sec_nuclei_reads (source_id, commit, folder, helper_folders, ignore_tags, ignore_files, read_at, counts)
VALUES (@source_id, @commit, @folder,
    ARRAY(SELECT jsonb_array_elements_text(@helper_folders::jsonb)),
    ARRAY(SELECT jsonb_array_elements_text(@ignore_tags::jsonb)),
    ARRAY(SELECT jsonb_array_elements_text(@ignore_files::jsonb)), @read_at, @counts);

-- name: SetNucleiImported :execrows
UPDATE nuclei_sources SET imported_commit = @commit, imported_at = @at, stopped_commit = '', stopped_report = NULL
WHERE id = @id;

-- name: SetNucleiStopped :execrows
UPDATE nuclei_sources SET stopped_commit = @commit, stopped_report = @report WHERE id = @id;

-- name: SetNucleiPending :exec
UPDATE nuclei_state SET pending = true;
