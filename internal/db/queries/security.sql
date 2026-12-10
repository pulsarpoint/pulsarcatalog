-- name: SecFeed :one
SELECT * FROM sec_feeds WHERE name = $1;

-- name: SaveSecFeed :exec
INSERT INTO sec_feeds (name, version, imported_at, counts) VALUES (@name, @version, @imported_at, @counts)
ON CONFLICT (name) DO UPDATE SET version = EXCLUDED.version, imported_at = EXCLUDED.imported_at,
    counts = EXCLUDED.counts;

-- name: DeleteKEV :exec
DELETE FROM sec_kev;

-- The rows come as a JSON array; a date that is not a date fails the statement.
-- name: InsertKEV :exec
INSERT INTO sec_kev (cve_id, vendor_project, product, name, date_added, due_date, ransomware, short_description,
    required_action, notes)
SELECT u.cve_id, u.vendor_project, u.product, u.name, u.date_added::date, NULLIF(u.due_date, '')::date, u.ransomware,
    u.short_description, u.required_action, u.notes
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, vendor_project text, product text, name text, date_added text,
    due_date text, ransomware boolean, short_description text, required_action text, notes text);

-- name: DeleteEPSS :exec
DELETE FROM sec_epss;

-- The rows come as a JSON array; a score outside 0 to 1 fails the statement.
-- name: InsertEPSS :exec
INSERT INTO sec_epss (cve_id, score, percentile)
SELECT u.cve_id, u.score::numeric, u.percentile::numeric
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, score text, percentile text);
