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

-- name: DeleteNucleiRead :exec
DELETE FROM sec_nuclei_reads WHERE source_id = $1;

-- An import (store.WriteNucleiRead) reads its archive into the staging tables
-- (sec_nuclei_staged_*) without lockNuclei, then, under it, brings the source's live rows to the
-- staged ones by difference: a row that did not change is not written. The staged rows are
-- written, used and deleted in the import's one transaction; no other transaction sees one.

-- rows: [{"path", "template_id", "name", "severity", "authors", "tags", "cve_ids", "verified", "runs",
-- "unknown_keys", "workflow", "signature_line", "sha256", "body", "helpers", "bytes", "fingerprint"}]
-- (the lists are JSON arrays, never null). A template that names no helper is staged with its
-- fingerprint; one that names a helper gets it from SetNucleiStagedFingerprints (a helper file can
-- come after it in the archive).
-- name: StageNucleiTemplates :exec
INSERT INTO sec_nuclei_staged_templates (source_id, path, template_id, name, severity, authors, tags, tag_keys, cve_ids, verified, runs,
    unknown_keys, workflow, signature_line, sha256, body, helpers, bytes, fingerprint)
SELECT @source_id::int, r.path, r.template_id, r.name, r.severity,
    ARRAY(SELECT jsonb_array_elements_text(r.authors)), ARRAY(SELECT jsonb_array_elements_text(r.tags)),
    ARRAY(SELECT lower(g) FROM jsonb_array_elements_text(r.tags) AS g),
    ARRAY(SELECT jsonb_array_elements_text(r.cve_ids)), r.verified, ARRAY(SELECT jsonb_array_elements_text(r.runs)),
    ARRAY(SELECT jsonb_array_elements_text(r.unknown_keys)), r.workflow, r.signature_line, r.sha256, r.body,
    ARRAY(SELECT jsonb_array_elements_text(r.helpers)), r.bytes, r.fingerprint
FROM jsonb_to_recordset(@rows::jsonb) AS r(path text, template_id text, name text, severity text, authors jsonb,
    tags jsonb, cve_ids jsonb, verified boolean, runs jsonb, unknown_keys jsonb, workflow boolean,
    signature_line boolean, sha256 text, body text, helpers jsonb, bytes int, fingerprint text);

-- rows: [{"path", "content" (base64), "info"}]
-- name: StageNucleiContents :exec
INSERT INTO sec_nuclei_staged_contents (source_id, path, content, info)
SELECT @source_id::int, r.path, decode(r.content, 'base64'), r.info
FROM jsonb_to_recordset(@rows::jsonb) AS r(path text, content text, info jsonb);

-- name: StageNucleiFile :exec
INSERT INTO sec_nuclei_staged_files (source_id, path, kind, sha256, bytes, content)
VALUES (@source_id, @path, @kind, @sha256, @bytes, @content);

-- A staged template's missing helpers (a named path that is no staged helper file and no folder
-- with one under it) and its fingerprint: sha256 of body, then per named helper in path order
-- "\n" + path + " " + sha256 of the file (a folder: each file under it; a missing one: path + " missing").
-- Only the templates that name a helper (282 of 110,209 on 2026-12-14): the others got theirs,
-- sha256 of body alone (store.bodyFingerprint), when they were staged. It reads staged rows only,
-- so it runs before lockNuclei. The line form relies on the path rule of nuclei.Read: no stored
-- path holds a newline (nor any control character), so a line's sha256 is the 64 hex after its
-- last space and no file can pass for two.
-- name: SetNucleiStagedFingerprints :exec
WITH entries AS (
    SELECT t.path, h, f.path AS file_path, f.sha256 AS file_sha
    FROM sec_nuclei_staged_templates t
    CROSS JOIN LATERAL unnest(t.helpers) AS h
    LEFT JOIN sec_nuclei_staged_files f ON f.source_id = t.source_id AND f.kind = 'helper'
        AND (f.path = h OR starts_with(f.path, rtrim(h, '/') || '/'))
    WHERE t.source_id = @source_id::int AND cardinality(t.helpers) > 0
), agg AS (
    SELECT path,
        string_agg(E'\n' || coalesce(file_path, h) || ' ' || coalesce(file_sha, 'missing'), ''
            ORDER BY h COLLATE "C", file_path COLLATE "C") AS tail,
        array_agg(h ORDER BY h COLLATE "C") FILTER (WHERE file_path IS NULL) AS missing
    FROM entries GROUP BY path
)
UPDATE sec_nuclei_staged_templates t SET
    missing_helpers = coalesce((SELECT a.missing FROM agg a WHERE a.path = t.path), '{}'),
    fingerprint = encode(sha256(convert_to(t.body || coalesce((SELECT a.tail FROM agg a WHERE a.path = t.path), ''), 'UTF8')), 'hex')
WHERE t.source_id = @source_id::int AND cardinality(t.helpers) > 0;

-- What a read changes, from the staged and the live templates of the source: new is a staged
-- path that is not live, gone a live path that is not staged; of the paths in
-- both, changed_check those whose fingerprint differs, changed_info those whose fingerprint is
-- the same and whose file is not.
-- name: NucleiReadCounts :one
SELECT count(*) FILTER (WHERE t.path IS NULL) AS new,
    count(*) FILTER (WHERE s.path IS NULL) AS gone,
    count(*) FILTER (WHERE t.fingerprint <> s.fingerprint) AS changed_check,
    count(*) FILTER (WHERE t.fingerprint = s.fingerprint AND t.sha256 <> s.sha256) AS changed_info
FROM (SELECT path, fingerprint, sha256 FROM sec_nuclei_staged_templates WHERE source_id = @source_id::int) s
FULL JOIN (SELECT path, fingerprint, sha256 FROM sec_nuclei_templates WHERE source_id = @source_id::int) t ON t.path = s.path;

-- How many templates of the source now are files a read rejected: named by their path (paths, a
-- JSON array) or by the sha256 of their path (path_sha256s, a JSON array of hex: the read names a
-- path the path rule refuses quoted and cut, and its sha256 is what matches it). The sha256 of
-- each of the source's paths is worked out only when path_sha256s is not empty.
-- name: CountNucleiTemplatePaths :one
SELECT count(*) FROM sec_nuclei_templates t
WHERE t.source_id = @source_id::int
    AND (t.path IN (SELECT jsonb_array_elements_text(@paths::jsonb))
        OR (jsonb_array_length(@path_sha256s::jsonb) > 0
            AND encode(sha256(convert_to(t.path, 'UTF8')), 'hex') IN (SELECT jsonb_array_elements_text(@path_sha256s::jsonb))));

-- A stopped import's report: how many published templates of the source would leave the targets
-- were it applied, the live ones it did not stage (the rejected ones that were kept and the gone
-- ones). None while the source does not publish: the targets get nothing of it then. The states
-- are read without lockNuclei: a decision meanwhile moves the count, which is a report's.
-- name: CountNucleiPublishedLeaving :one
SELECT count(*) FROM sec_nuclei_templates t JOIN nuclei_sources src ON src.id = t.source_id
WHERE t.source_id = @source_id::int AND src.publishing AND t.state = 'published'
    AND NOT EXISTS (SELECT 1 FROM sec_nuclei_staged_templates s WHERE s.source_id = t.source_id AND s.path = t.path);

-- The difference is worked out before lockNuclei, and only written under it. The live rows of a
-- source are written by an import of that source alone (decisions and a source's rules write
-- state and reasons, which no statement here compares), and two imports of a source are kept
-- apart by its staging lock: what the reads below see of them holds until the commit. A source
-- removed meanwhile is seen under the lock (ErrNotFound).
--
-- The live rows the read did not stage are gone: their paths are read here, before the staged
-- rows that did not change are pruned, and deleted under the lock (DeleteNuclei*At).
-- name: GoneNucleiTemplatePaths :many
SELECT t.path FROM sec_nuclei_templates t WHERE t.source_id = @source_id::int
    AND NOT EXISTS (SELECT 1 FROM sec_nuclei_staged_templates s WHERE s.source_id = t.source_id AND s.path = t.path);

-- name: GoneNucleiContentPaths :many
SELECT c.path FROM sec_nuclei_contents c WHERE c.source_id = @source_id::int
    AND NOT EXISTS (SELECT 1 FROM sec_nuclei_staged_contents s WHERE s.source_id = c.source_id AND s.path = c.path);

-- name: GoneNucleiFilePaths :many
SELECT f.path FROM sec_nuclei_files f WHERE f.source_id = @source_id::int
    AND NOT EXISTS (SELECT 1 FROM sec_nuclei_staged_files s WHERE s.source_id = f.source_id AND s.path = f.path);

-- name: DeleteNucleiTemplatesAt :exec
DELETE FROM sec_nuclei_templates WHERE source_id = @source_id::int AND path IN (SELECT jsonb_array_elements_text(@paths::jsonb));

-- name: DeleteNucleiContentsAt :exec
DELETE FROM sec_nuclei_contents WHERE source_id = @source_id::int AND path IN (SELECT jsonb_array_elements_text(@paths::jsonb));

-- name: DeleteNucleiFilesAt :exec
DELETE FROM sec_nuclei_files WHERE source_id = @source_id::int AND path IN (SELECT jsonb_array_elements_text(@paths::jsonb));

-- A staged template that UpdateChangedNucleiTemplates would not write (the negation of its test:
-- its check did not change in the last read, and every column the read fills is the same) leaves
-- the staging before the lock, so what is left for the lock is what changed and what is new.
-- KEEP IN STEP: the compared columns of PruneSameNucleiTemplates and UpdateChangedNucleiTemplates.
-- name: PruneSameNucleiTemplates :exec
DELETE FROM sec_nuclei_staged_templates s USING sec_nuclei_templates t
WHERE s.source_id = @source_id::int AND t.source_id = s.source_id AND t.path = s.path AND NOT t.changed_in_read
    AND (t.template_id, t.name, t.severity, t.authors, t.tags, t.tag_keys, t.cve_ids, t.verified, t.runs, t.unknown_keys,
        t.workflow, t.signature_line, t.sha256, t.body, t.helpers, t.missing_helpers, t.fingerprint, t.bytes)
    IS NOT DISTINCT FROM (s.template_id, s.name, s.severity, s.authors, s.tags, s.tag_keys, s.cve_ids, s.verified, s.runs, s.unknown_keys,
        s.workflow, s.signature_line, s.sha256, s.body, s.helpers, s.missing_helpers, s.fingerprint, s.bytes);

-- name: PruneSameNucleiContents :exec
DELETE FROM sec_nuclei_staged_contents s USING sec_nuclei_contents c
WHERE s.source_id = @source_id::int AND c.source_id = s.source_id AND c.path = s.path
    AND (c.content, c.info) IS NOT DISTINCT FROM (s.content, s.info);

-- name: PruneSameNucleiFiles :exec
DELETE FROM sec_nuclei_staged_files s USING sec_nuclei_files f
WHERE s.source_id = @source_id::int AND f.source_id = s.source_id AND f.path = s.path
    AND (f.kind, f.sha256, f.bytes, f.content) IS NOT DISTINCT FROM (s.kind, s.sha256, s.bytes, s.content);

-- A live template that is staged again is written only when a column the read fills differs
-- (every one of them, not only the file's sha256: a later reader that fills one differently
-- rewrites the row), or when its check changed in the last read and not in this one. Its check
-- time stays while its fingerprint is the one it had and is the read's time when it is not;
-- changed_in_read says which. state and reasons stay for the rebuild of the states to judge.
-- KEEP IN STEP: the columns of StageNucleiTemplates, UpdateChangedNucleiTemplates and InsertNewNucleiTemplates;
-- the compared columns of PruneSameNucleiTemplates and UpdateChangedNucleiTemplates.
-- name: UpdateChangedNucleiTemplates :exec
UPDATE sec_nuclei_templates t SET template_id = s.template_id, name = s.name, severity = s.severity, authors = s.authors,
    tags = s.tags, tag_keys = s.tag_keys, cve_ids = s.cve_ids, verified = s.verified, runs = s.runs, unknown_keys = s.unknown_keys,
    workflow = s.workflow, signature_line = s.signature_line, sha256 = s.sha256, body = s.body, helpers = s.helpers,
    missing_helpers = s.missing_helpers, fingerprint = s.fingerprint, bytes = s.bytes,
    check_changed_at = CASE WHEN t.fingerprint = s.fingerprint THEN t.check_changed_at ELSE @at::timestamptz END,
    changed_in_read = t.fingerprint <> s.fingerprint
FROM sec_nuclei_staged_templates s
WHERE t.source_id = @source_id::int AND s.source_id = t.source_id AND s.path = t.path
    AND ((t.changed_in_read AND t.fingerprint = s.fingerprint)
        OR (t.template_id, t.name, t.severity, t.authors, t.tags, t.tag_keys, t.cve_ids, t.verified, t.runs, t.unknown_keys,
            t.workflow, t.signature_line, t.sha256, t.body, t.helpers, t.missing_helpers, t.fingerprint, t.bytes)
        IS DISTINCT FROM (s.template_id, s.name, s.severity, s.authors, s.tags, s.tag_keys, s.cve_ids, s.verified, s.runs, s.unknown_keys,
            s.workflow, s.signature_line, s.sha256, s.body, s.helpers, s.missing_helpers, s.fingerprint, s.bytes));

-- A staged template that is not live is new: its check changed now; state and reasons start as
-- the columns' defaults, for the rebuild of the states.
-- KEEP IN STEP: the columns of StageNucleiTemplates, UpdateChangedNucleiTemplates and InsertNewNucleiTemplates.
-- name: InsertNewNucleiTemplates :exec
INSERT INTO sec_nuclei_templates (source_id, path, template_id, name, severity, authors, tags, tag_keys, cve_ids, verified, runs,
    unknown_keys, workflow, signature_line, sha256, body, helpers, missing_helpers, fingerprint, bytes, check_changed_at, changed_in_read)
SELECT s.source_id, s.path, s.template_id, s.name, s.severity, s.authors, s.tags, s.tag_keys, s.cve_ids, s.verified, s.runs,
    s.unknown_keys, s.workflow, s.signature_line, s.sha256, s.body, s.helpers, s.missing_helpers, s.fingerprint, s.bytes,
    @at::timestamptz, true
FROM sec_nuclei_staged_templates s
WHERE s.source_id = @source_id::int
    AND NOT EXISTS (SELECT 1 FROM sec_nuclei_templates t WHERE t.source_id = s.source_id AND t.path = s.path);

-- The same for the contents: changed (the bytes or the info), new.
-- name: UpdateChangedNucleiContents :exec
UPDATE sec_nuclei_contents c SET content = s.content, info = s.info
FROM sec_nuclei_staged_contents s
WHERE c.source_id = @source_id::int AND s.source_id = c.source_id AND s.path = c.path
    AND (c.content, c.info) IS DISTINCT FROM (s.content, s.info);

-- name: InsertNewNucleiContents :exec
INSERT INTO sec_nuclei_contents (source_id, path, content, info)
SELECT s.source_id, s.path, s.content, s.info FROM sec_nuclei_staged_contents s
WHERE s.source_id = @source_id::int
    AND NOT EXISTS (SELECT 1 FROM sec_nuclei_contents c WHERE c.source_id = s.source_id AND c.path = s.path);

-- And for the helper and licence files.
-- name: UpdateChangedNucleiFiles :exec
UPDATE sec_nuclei_files f SET kind = s.kind, sha256 = s.sha256, bytes = s.bytes, content = s.content
FROM sec_nuclei_staged_files s
WHERE f.source_id = @source_id::int AND s.source_id = f.source_id AND s.path = f.path
    AND (f.kind, f.sha256, f.bytes, f.content) IS DISTINCT FROM (s.kind, s.sha256, s.bytes, s.content);

-- name: InsertNewNucleiFiles :exec
INSERT INTO sec_nuclei_files (source_id, path, kind, sha256, bytes, content)
SELECT s.source_id, s.path, s.kind, s.sha256, s.bytes, s.content FROM sec_nuclei_staged_files s
WHERE s.source_id = @source_id::int
    AND NOT EXISTS (SELECT 1 FROM sec_nuclei_files f WHERE f.source_id = s.source_id AND f.path = s.path);

-- The staged rows of a source go before the import commits.
-- name: DeleteStagedNucleiTemplates :exec
DELETE FROM sec_nuclei_staged_templates WHERE source_id = $1;

-- name: DeleteStagedNucleiContents :exec
DELETE FROM sec_nuclei_staged_contents WHERE source_id = $1;

-- name: DeleteStagedNucleiFiles :exec
DELETE FROM sec_nuclei_staged_files WHERE source_id = $1;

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

-- name: NucleiRevision :one
SELECT revision FROM nuclei_state;

-- name: NucleiImports :one
SELECT imports FROM nuclei_state;

-- Every applied import raises the import counter, in its transaction, and means the archives
-- wait to be made again. Nothing sets pending without moving the revision or the imports count
-- (ClearNucleiPending relies on it).
-- name: RaiseNucleiImports :exec
UPDATE nuclei_state SET imports = imports + 1, pending = true;

-- A person's decision or change of a source raises the revision; an import never does. It
-- also means the archives wait to be made again.
-- name: RaiseNucleiRevision :exec
UPDATE nuclei_state SET revision = revision + 1, pending = true;

-- What the state of a template is worked out from, for every template of source_ids (a JSON
-- array of ids): a rebuild of whole sources (an import, a change of a source's rules). A
-- partition is a whole (source, id): files_with_id counts every file of the source with the id.
-- earlier_slug is the source added first (lowest id) that has the id, when it is not this one:
-- only sources below the highest of source_ids can be that, so firsts reads those alone (none
-- for the first source, the 14,755 Official rows for WordPress) and not every row of the table.
-- A change of WordPress's rules reads all 95,454: 0.7 to 2.6 s for its preview, 2.3 to 6.2 s
-- for the save with the 86,307 states it rewrites (measured 2026-12-14, a busy laptop).
-- KEEP IN STEP: the SELECT list of NucleiFacts and NucleiFactsOfIDs.
-- name: NucleiFacts :many
WITH firsts AS (
    SELECT template_id, min(source_id)::int AS source_id FROM sec_nuclei_templates
    WHERE source_id < (SELECT max(v::int) FROM jsonb_array_elements_text(@source_ids::jsonb) AS v)
    GROUP BY template_id
)
SELECT t.source_id, t.path, t.template_id, to_jsonb(t.runs) AS runs, to_jsonb(t.tags) AS tags,
    to_jsonb(t.unknown_keys) AS unknown_keys, to_jsonb(t.missing_helpers) AS missing_helpers, t.workflow,
    t.fingerprint, t.state, to_jsonb(t.reasons) AS reasons,
    count(*) OVER (PARTITION BY t.source_id, t.template_id) AS files_with_id,
    coalesce(s.slug, '')::text AS earlier_slug
FROM sec_nuclei_templates t
LEFT JOIN firsts f ON f.template_id = t.template_id
LEFT JOIN nuclei_sources s ON s.id = f.source_id AND f.source_id < t.source_id
WHERE t.source_id IN (SELECT jsonb_array_elements_text(@source_ids::jsonb)::int);

-- The same for the templates of source_ids with the ids of template_ids (a JSON array, not
-- empty): a decision. Each file of an id and the earliest source of the id are read through
-- sec_nuclei_templates_template, never by a walk of the table. Measured 2026-12-14: one id's
-- facts as a walk with a GROUP BY of every id took 2.4 s under EXPLAIN ANALYZE (the table then
-- 502 MB for 110,209 rows); before the index a decision on one WordPress template took 75 to
-- 251 ms over HTTP and an allow of 9,146 by a filter 936 ms; through it two decisions on
-- official took 17 and 105 ms (a WordPress decision was not timed again).
-- KEEP IN STEP: the SELECT list of NucleiFacts and NucleiFactsOfIDs.
-- name: NucleiFactsOfIDs :many
SELECT t.source_id, t.path, t.template_id, to_jsonb(t.runs) AS runs, to_jsonb(t.tags) AS tags,
    to_jsonb(t.unknown_keys) AS unknown_keys, to_jsonb(t.missing_helpers) AS missing_helpers, t.workflow,
    t.fingerprint, t.state, to_jsonb(t.reasons) AS reasons,
    count(*) OVER (PARTITION BY t.source_id, t.template_id) AS files_with_id,
    coalesce((SELECT s.slug FROM nuclei_sources s WHERE s.id = (
        SELECT min(o.source_id) FROM sec_nuclei_templates o WHERE o.template_id = t.template_id AND o.source_id < t.source_id)), '')::text AS earlier_slug
FROM sec_nuclei_templates t
WHERE t.template_id IN (SELECT jsonb_array_elements_text(@template_ids::jsonb))
    AND t.source_id IN (SELECT jsonb_array_elements_text(@source_ids::jsonb)::int);

-- The decisions about source_ids (a JSON array) and, when template_ids is not empty, those ids.
-- name: NucleiDecisions :many
SELECT source_id, template_id, decision, fingerprint, to_jsonb(reasons) AS reasons
FROM nuclei_decisions
WHERE source_id IN (SELECT jsonb_array_elements_text(@source_ids::jsonb)::int)
    AND (jsonb_array_length(@template_ids::jsonb) = 0
        OR template_id IN (SELECT jsonb_array_elements_text(@template_ids::jsonb)));

-- rows: [{"source_id", "path", "state", "reasons"}]
-- state and reasons only, never a column a read fills nor changed_in_read: an import reads its
-- source's rows before lockNuclei (WriteNucleiRead), which holds only while nothing but an import
-- of the source writes those (TestOnlyAnImportWritesTheRowsItReadsBeforeTheLock).
-- name: SetNucleiStates :exec
UPDATE sec_nuclei_templates t SET state = r.state, reasons = ARRAY(SELECT jsonb_array_elements_text(r.reasons))
FROM jsonb_to_recordset(@rows::jsonb) AS r(source_id int, path text, state text, reasons jsonb)
WHERE t.source_id = r.source_id AND t.path = r.path;

-- rows: [{"source_id", "template_id", "decision", "fingerprint", "reasons"}]
-- name: SetNucleiDecisions :exec
INSERT INTO nuclei_decisions (source_id, template_id, decision, fingerprint, reasons, decided_by, decided_at)
SELECT r.source_id, r.template_id, r.decision, r.fingerprint, ARRAY(SELECT jsonb_array_elements_text(r.reasons)),
    @decided_by, @decided_at
FROM jsonb_to_recordset(@rows::jsonb) AS r(source_id int, template_id text, decision text, fingerprint text, reasons jsonb)
ON CONFLICT (source_id, template_id) DO UPDATE SET decision = excluded.decision, fingerprint = excluded.fingerprint,
    reasons = excluded.reasons, decided_by = excluded.decided_by, decided_at = excluded.decided_at;

-- rows: [{"source_id", "template_id"}]
-- name: DeleteNucleiDecisions :exec
DELETE FROM nuclei_decisions d
USING jsonb_to_recordset(@rows::jsonb) AS r(source_id int, template_id text)
WHERE d.source_id = r.source_id AND d.template_id = r.template_id;

-- name: NucleiTemplateRef :one
SELECT template_id FROM sec_nuclei_templates WHERE source_id = $1 AND path = $2;

-- The templates a filter of the list matches (store.NucleiFilter): an empty value does not
-- filter. reason matches a code or the codes that start with it and ":"; query is a prefix of
-- the id or of the name, case-insensitive; tag compares without regard to case, as
-- nuclei.Kinds does; folder a prefix of the path.
-- KEEP IN STEP: the WHERE of CountNucleiTemplates, NucleiFilterTemplates, ListNucleiTemplates and NucleiStateCounts
-- (the last without its state line).
-- name: CountNucleiTemplates :one
SELECT count(*) FROM sec_nuclei_templates t JOIN nuclei_sources s ON s.id = t.source_id
WHERE (@source::text = '' OR s.slug = @source)
    AND (@state::text = '' OR t.state = @state)
    AND (@reason::text = '' OR EXISTS (SELECT 1 FROM unnest(t.reasons) AS r(code) WHERE r.code = @reason OR starts_with(r.code, @reason || ':')))
    AND (@severity::text = '' OR t.severity = @severity)
    AND (@runs::text = '' OR @runs = ANY (t.runs))
    AND (@tag::text = '' OR t.tag_keys @> ARRAY[lower(@tag)])
    AND (@folder::text = '' OR starts_with(t.path, @folder))
    AND (@cve::text = '' OR t.cve_ids @> ARRAY[upper(@cve)])
    AND (@query::text = '' OR starts_with(lower(t.template_id), lower(@query)) OR starts_with(lower(t.name), lower(@query)))
    AND (NOT @changed::boolean OR t.changed_in_read);

-- KEEP IN STEP: the WHERE of CountNucleiTemplates, NucleiFilterTemplates, ListNucleiTemplates and NucleiStateCounts
-- (the last without its state line).
-- name: NucleiFilterTemplates :many
SELECT t.source_id, t.path, t.template_id FROM sec_nuclei_templates t JOIN nuclei_sources s ON s.id = t.source_id
WHERE (@source::text = '' OR s.slug = @source)
    AND (@state::text = '' OR t.state = @state)
    AND (@reason::text = '' OR EXISTS (SELECT 1 FROM unnest(t.reasons) AS r(code) WHERE r.code = @reason OR starts_with(r.code, @reason || ':')))
    AND (@severity::text = '' OR t.severity = @severity)
    AND (@runs::text = '' OR @runs = ANY (t.runs))
    AND (@tag::text = '' OR t.tag_keys @> ARRAY[lower(@tag)])
    AND (@folder::text = '' OR starts_with(t.path, @folder))
    AND (@cve::text = '' OR t.cve_ids @> ARRAY[upper(@cve)])
    AND (@query::text = '' OR starts_with(lower(t.template_id), lower(@query)) OR starts_with(lower(t.name), lower(@query)))
    AND (NOT @changed::boolean OR t.changed_in_read);

-- name: InsertNucleiSource :one
INSERT INTO nuclei_sources (slug, name, repository, branch, folder, github_token, auto_import, publishing, default_publish,
    runs_mode, runs, hold_tags, hold_folders, helper_folders, licence_note, updated_by, updated_at)
VALUES (@slug, @name, @repository, @branch, @folder, sqlc.narg(token)::bytea, @auto_import, @publishing, @default_publish,
    @runs_mode, ARRAY(SELECT jsonb_array_elements_text(@runs::jsonb)), ARRAY(SELECT jsonb_array_elements_text(@hold_tags::jsonb)),
    ARRAY(SELECT jsonb_array_elements_text(@hold_folders::jsonb)), ARRAY(SELECT jsonb_array_elements_text(@helper_folders::jsonb)),
    @licence_note, @updated_by, now())
RETURNING id;

-- The slug never changes: it names the source in the published layout and in id-in: reasons.
-- name: UpdateNucleiSource :execrows
UPDATE nuclei_sources SET name = @name, repository = @repository, branch = @branch, folder = @folder,
    github_token = CASE WHEN @keep_token::boolean THEN github_token ELSE sqlc.narg(token)::bytea END,
    auto_import = @auto_import, publishing = @publishing, default_publish = @default_publish, runs_mode = @runs_mode,
    runs = ARRAY(SELECT jsonb_array_elements_text(@runs::jsonb)), hold_tags = ARRAY(SELECT jsonb_array_elements_text(@hold_tags::jsonb)),
    hold_folders = ARRAY(SELECT jsonb_array_elements_text(@hold_folders::jsonb)),
    helper_folders = ARRAY(SELECT jsonb_array_elements_text(@helper_folders::jsonb)),
    licence_note = @licence_note, updated_by = @updated_by, updated_at = now()
WHERE id = @id;

-- Its templates, contents, files, read, archive and decisions go with it (ON DELETE CASCADE).
-- name: DeleteNucleiSource :execrows
DELETE FROM nuclei_sources WHERE id = $1;

-- One page of the list: the facts of a template, never its content. sort is "id" (the template
-- id, case-insensitive) or "changed" (when its check last changed), dir "asc" or "desc"; the
-- store passes both always. Only the keys of the matching templates are sorted (k); the page's
-- rows are read by their key after the limit, so the lists and arrays of a row are read for 50
-- rows, not for every match. Measured 2026-12-14 on both real sources (110,209 templates), a
-- laptop, after an import stages its rows (the table's heap 277 MB after eight imports; ten warm
-- runs of each of 32 filters and pairs, first page and deep pages):
--   - by default, the page over HTTP (list and state counts): 350 of 352 runs 3 to 227 ms, two
--     over 300 ms (runs 5 and 6 of no filter, 407 and 416 ms); in psql, list plus state counts
--     of the same run, 319 of 320 runs 1 to 197 ms, one at 312 ms (state=held). Before the
--     staging tables (heap 2 to 4 times its packed size) 252 of 256 runs over HTTP took 3 to
--     299 ms, four 351 to 594 ms.
--   - under plan_cache_mode = force_generic_plan (psql, this list plus NucleiStateCounts of the
--     same run) the 300 ms target is not met in 39 of the 320 runs: in all 10 for
--     source=wordpress at page 1500 (308 to 439 ms) and sort=changed at page 2000 (350 to 391),
--     in 7 of 10 for no filter at page 2000 (285 to 633), and in 1 to 3 for source=official (3,
--     up to 371), source=wordpress (2, up to 404), state=workflow (1, 522),
--     reason=tag:intrusive (2, up to 432), tag=wordpress (3, up to 341) and source=official
--     with state=held (1, 408); the other 281 took 80 to 297 ms. Which statement costs it, the
--     list | the counts (ms over the ten runs):
--       no filter, page 2000          198-420 | 87-374   both, each alone over 300 in some runs
--       source=wordpress, page 1500   197-245 | 106-227  neither alone: only their sum
--       sort=changed, page 2000       242-281 | 105-123  the list mostly; only their sum is over
--       state=workflow                 52-78  | 120-470  the counts
--       reason=tag:intrusive          103-343 | 84-113   the list
--       source=official               105-262 | 103-154  neither alone
--       source=wordpress              125-198 | 98-263   neither alone
--       tag=wordpress                 142-185 | 112-196  neither alone
--       source=official, state=held   103-184 | 103-272  neither alone
--     A generic plan cannot know which filters are empty and walks the table for the keys.
-- The tag and CVE filters read their GIN indexes (tag=xss 6 to 15 ms, cve 3 to 7 ms over
-- HTTP). store.TestTemplatesUseIndexesInAGenericPlan pins what is the statement's own.
-- KEEP IN STEP: the WHERE of CountNucleiTemplates, NucleiFilterTemplates, ListNucleiTemplates and NucleiStateCounts
-- (the last without its state line); the two ORDER BYs of ListNucleiTemplates.
-- name: ListNucleiTemplates :many
SELECT t.source_id, s.slug, t.path, t.template_id, t.name, t.severity, to_jsonb(t.runs) AS runs, to_jsonb(t.tags) AS tags,
    t.state, to_jsonb(t.reasons) AS reasons, t.check_changed_at, t.changed_in_read, t.signature_line, t.verified
FROM (
    SELECT t.source_id, t.path FROM sec_nuclei_templates t JOIN nuclei_sources s ON s.id = t.source_id
    WHERE (@source::text = '' OR s.slug = @source)
        AND (@state::text = '' OR t.state = @state)
        AND (@reason::text = '' OR EXISTS (SELECT 1 FROM unnest(t.reasons) AS r(code) WHERE r.code = @reason OR starts_with(r.code, @reason || ':')))
        AND (@severity::text = '' OR t.severity = @severity)
        AND (@runs::text = '' OR @runs = ANY (t.runs))
        AND (@tag::text = '' OR t.tag_keys @> ARRAY[lower(@tag)])
        AND (@folder::text = '' OR starts_with(t.path, @folder))
        AND (@cve::text = '' OR t.cve_ids @> ARRAY[upper(@cve)])
        AND (@query::text = '' OR starts_with(lower(t.template_id), lower(@query)) OR starts_with(lower(t.name), lower(@query)))
        AND (NOT @changed::boolean OR t.changed_in_read)
    ORDER BY
        (CASE WHEN @sort::text = 'changed' AND @dir::text = 'asc' THEN t.check_changed_at END) ASC,
        (CASE WHEN @sort::text = 'changed' AND @dir::text <> 'asc' THEN t.check_changed_at END) DESC,
        (CASE WHEN @sort::text <> 'changed' AND @dir::text = 'desc' THEN lower(t.template_id) COLLATE "C" END) DESC,
        (CASE WHEN @sort::text <> 'changed' AND @dir::text <> 'desc' THEN lower(t.template_id) COLLATE "C" END) ASC,
        t.template_id COLLATE "C", t.source_id, t.path COLLATE "C"
    LIMIT @page_limit::int OFFSET @page_offset::int
) k
JOIN sec_nuclei_templates t ON t.source_id = k.source_id AND t.path = k.path
JOIN nuclei_sources s ON s.id = t.source_id
ORDER BY
    (CASE WHEN @sort::text = 'changed' AND @dir::text = 'asc' THEN t.check_changed_at END) ASC,
    (CASE WHEN @sort::text = 'changed' AND @dir::text <> 'asc' THEN t.check_changed_at END) DESC,
    (CASE WHEN @sort::text <> 'changed' AND @dir::text = 'desc' THEN lower(t.template_id) COLLATE "C" END) DESC,
    (CASE WHEN @sort::text <> 'changed' AND @dir::text <> 'desc' THEN lower(t.template_id) COLLATE "C" END) ASC,
    t.template_id COLLATE "C", t.source_id, t.path COLLATE "C";

-- The list's counts per state: the filter without its state.
-- KEEP IN STEP: the WHERE of CountNucleiTemplates, NucleiFilterTemplates, ListNucleiTemplates and NucleiStateCounts
-- (the last without its state line).
-- name: NucleiStateCounts :many
SELECT t.state, count(*) AS n FROM sec_nuclei_templates t JOIN nuclei_sources s ON s.id = t.source_id
WHERE (@source::text = '' OR s.slug = @source)
    AND (@reason::text = '' OR EXISTS (SELECT 1 FROM unnest(t.reasons) AS r(code) WHERE r.code = @reason OR starts_with(r.code, @reason || ':')))
    AND (@severity::text = '' OR t.severity = @severity)
    AND (@runs::text = '' OR @runs = ANY (t.runs))
    AND (@tag::text = '' OR t.tag_keys @> ARRAY[lower(@tag)])
    AND (@folder::text = '' OR starts_with(t.path, @folder))
    AND (@cve::text = '' OR t.cve_ids @> ARRAY[upper(@cve)])
    AND (@query::text = '' OR starts_with(lower(t.template_id), lower(@query)) OR starts_with(lower(t.name), lower(@query)))
    AND (NOT @changed::boolean OR t.changed_in_read)
GROUP BY t.state;

-- name: NucleiSourceStateCounts :many
SELECT source_id, state, count(*) AS n FROM sec_nuclei_templates GROUP BY source_id, state;

-- One template with its content and info (the only statement of the list's feature that reads
-- sec_nuclei_contents).
-- name: GetNucleiTemplate :one
SELECT t.source_id, s.slug, t.path, t.template_id, t.name, t.severity, to_jsonb(t.runs) AS runs, to_jsonb(t.tags) AS tags,
    t.state, to_jsonb(t.reasons) AS reasons, t.check_changed_at, t.changed_in_read, t.signature_line, t.verified,
    t.fingerprint, to_jsonb(t.helpers) AS helpers, to_jsonb(t.missing_helpers) AS missing_helpers, c.content, c.info
FROM sec_nuclei_templates t JOIN nuclei_sources s ON s.id = t.source_id
JOIN sec_nuclei_contents c ON c.source_id = t.source_id AND c.path = t.path
WHERE s.slug = @slug AND t.path = @path;

-- name: GetNucleiDecision :one
SELECT decision, decided_by, decided_at FROM nuclei_decisions WHERE source_id = @source_id AND template_id = @template_id;

-- The other files that have a template id: of the same source and of the others (at most 200).
-- name: ListNucleiAlso :many
SELECT s.slug, t.path FROM sec_nuclei_templates t JOIN nuclei_sources s ON s.id = t.source_id
WHERE t.template_id = @template_id AND NOT (t.source_id = @source_id AND t.path = @path)
ORDER BY s.id, t.path COLLATE "C"
LIMIT 200;

-- What a source's archive holds, in path order (byte order): the published templates, the
-- helper files they name (a template's helper h names the file h or every file under h/, as
-- SetNucleiStagedFingerprints reads it), the licence files and, when the licence note is not empty,
-- the notice (its note, with a newline added when it lacks one). A path that comes twice is
-- kept once: a template, then a helper file, then the notice, then a licence file. rank is 1
-- for a template (its content missing is has_content false). One statement, so one view.
-- name: NucleiSetEntries :many
SELECT e.path::text AS path, e.rank::int AS rank, e.has_content::boolean AS has_content, e.content::bytea AS content
FROM (
    SELECT DISTINCT ON (u.path COLLATE "C") u.path, u.rank, u.has_content, u.content
    FROM (
        SELECT t.path, 1 AS rank, c.path IS NOT NULL AS has_content, coalesce(c.content, ''::bytea) AS content
        FROM sec_nuclei_templates t
        LEFT JOIN sec_nuclei_contents c ON c.source_id = t.source_id AND c.path = t.path
        WHERE t.source_id = @source_id::int AND t.state = 'published'
        UNION ALL
        SELECT f.path, 2, true, f.content
        FROM sec_nuclei_files f
        WHERE f.source_id = @source_id::int AND f.kind = 'helper' AND EXISTS (
            SELECT 1 FROM sec_nuclei_templates t CROSS JOIN LATERAL unnest(t.helpers) AS h
            WHERE t.source_id = f.source_id AND t.state = 'published'
              AND (f.path = h OR starts_with(f.path, rtrim(h, '/') || '/')))
        UNION ALL
        SELECT @notice_name::text, 3, true,
            convert_to(CASE WHEN right(s.licence_note, 1) = E'\n' THEN s.licence_note ELSE s.licence_note || E'\n' END, 'UTF8')
        FROM nuclei_sources s
        WHERE s.id = @source_id::int AND s.licence_note <> ''
        UNION ALL
        SELECT f.path, 4, true, f.content
        FROM sec_nuclei_files f
        WHERE f.source_id = @source_id::int AND f.kind = 'licence'
    ) u
    ORDER BY u.path COLLATE "C", u.rank
) e
ORDER BY e.path COLLATE "C";

-- name: ListNucleiArchives :many
SELECT source_id, sha256, list_sha256, bytes, templates, made_at FROM sec_nuclei_archives ORDER BY source_id;

-- name: GetNucleiArchiveData :one
SELECT data FROM sec_nuclei_archives WHERE source_id = @source_id::int;

-- The two counters of what an archive is made from: the revision (a decision, a change of a
-- source's rules or switches, a source added or removed) and the count of applied imports.
-- name: NucleiCounters :one
SELECT revision, imports FROM nuclei_state;

-- The archive of a source replaces the one before, but only when no decision, change of a source
-- or import has happened since the counters were read, and the source is there with publishing
-- on: an archive row is only ever stored for the decisions and imports it was read under.
-- name: SaveNucleiArchive :execrows
INSERT INTO sec_nuclei_archives (source_id, sha256, bytes, list_sha256, templates, data, made_at)
SELECT s.id, @sha256::text, @bytes::bigint, @list_sha256::text, @templates::int, @data::bytea, @made_at::timestamptz
FROM nuclei_sources s JOIN nuclei_state st ON st.revision = @revision::bigint AND st.imports = @imports::bigint
WHERE s.id = @source_id::int AND s.publishing
ON CONFLICT (source_id) DO UPDATE SET sha256 = EXCLUDED.sha256, bytes = EXCLUDED.bytes, list_sha256 = EXCLUDED.list_sha256,
    templates = EXCLUDED.templates, data = EXCLUDED.data, made_at = EXCLUDED.made_at;

-- name: DeleteNucleiArchive :execrows
DELETE FROM sec_nuclei_archives WHERE source_id = @source_id::int;

-- What a make reads before it reads anything else: the counters it makes under and whether a
-- change waits to be made.
-- name: NucleiMakeState :one
SELECT revision, imports, pending FROM nuclei_state;

-- A make that made every archive clears pending, in one statement, and only when nothing asked
-- for a make since it read NucleiMakeState: whatever asks for one (a decision, a change or a
-- removal of a source, "Publish anyway", an import) moves the revision or the imports count in
-- the transaction that sets pending. The flag is never cleared before the archives are made, so
-- a make cut off at any point (a kill, a crash, the database gone) leaves it set, and nothing
-- has to put it back.
-- name: ClearNucleiPending :execrows
UPDATE nuclei_state SET pending = false WHERE revision = @revision::bigint AND imports = @imports::bigint;

-- What a template push reads with the sources and the archives (one read-only transaction): the
-- revision, and whether a change waits to be made (the archives are then not those of the
-- revision).
-- name: NucleiPublishState :one
SELECT revision, pending FROM nuclei_state;

-- "Publish anyway": the revision is raised above the one a target holds (never lowered), and
-- the archives are made again.
-- name: RaiseNucleiRevisionAbove :one
UPDATE nuclei_state SET revision = GREATEST(revision, @above::bigint) + 1, pending = true RETURNING revision;

-- A restore forgets the runs of every source (the dump holds the commits and not the templates,
-- so each source waits and is read again at once; a restored failed run must not delay it).
-- name: DeleteNucleiRuns :exec
DELETE FROM schedule_runs WHERE name LIKE 'nuclei-source-%';

-- A CVE's templates, for the CVE's page: those of every source that name it, by source (the
-- order the sources were added), then template id, then path. The id is matched as stored
-- (upper case). "cve_ids @> ARRAY[...]" is what the GIN index sec_nuclei_templates_cves reads;
-- "x = ANY (cve_ids)" would not use it.
-- KEEP IN STEP: the WHERE of CountCVENucleiTemplates and ListCVENucleiTemplates.
-- name: ListCVENucleiTemplates :many
-- The CTE is a fence: the matching rows are found through the index first, then sorted. Without it
-- the planner walks the table's key to avoid the sort and reads every row for the filter.
WITH t AS MATERIALIZED (
    SELECT source_id, path, template_id, name, severity, runs, tags, state, reasons, check_changed_at, changed_in_read,
        signature_line, verified
    FROM sec_nuclei_templates WHERE cve_ids @> ARRAY[@cve::text]
)
SELECT t.source_id, s.slug, s.name AS source_name, s.publishing, t.path, t.template_id, t.name, t.severity,
    to_jsonb(t.runs) AS runs, to_jsonb(t.tags) AS tags, t.state, to_jsonb(t.reasons) AS reasons,
    t.check_changed_at, t.changed_in_read, t.signature_line, t.verified
FROM t JOIN nuclei_sources s ON s.id = t.source_id
ORDER BY t.source_id, t.template_id COLLATE "C", t.path COLLATE "C"
LIMIT @page_limit::int OFFSET @page_offset::int;

-- KEEP IN STEP: the WHERE of CountCVENucleiTemplates and ListCVENucleiTemplates.
-- name: CountCVENucleiTemplates :one
SELECT count(*) FROM sec_nuclei_templates t WHERE t.cve_ids @> ARRAY[@cve::text];
