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

-- The three end-of-life tables are replaced together; the cascade clears the CPEs and releases.
-- name: DeleteEOL :exec
DELETE FROM sec_eol_products;

-- name: InsertEOLProducts :exec
INSERT INTO sec_eol_products (name, label, category, link)
SELECT u.name, u.label, u.category, u.link
FROM jsonb_to_recordset(@rows::jsonb) AS u (name text, label text, category text, link text);

-- name: InsertEOLCPEs :exec
INSERT INTO sec_eol_cpes (name, part, vendor, product)
SELECT u.name, u.part, u.vendor, u.product
FROM jsonb_to_recordset(@rows::jsonb) AS u (name text, part text, vendor text, product text);

-- An empty date is stored as NULL; a text that is not a date fails the statement.
-- name: InsertEOLReleases :exec
INSERT INTO sec_eol_releases (name, ord, cycle, label, release_date, eol_from, eoas_from, is_eol, is_maintained, is_lts, latest, latest_date)
SELECT u.name, u.ord, u.cycle, u.label, NULLIF(u.release_date, '')::date, NULLIF(u.eol_from, '')::date,
       NULLIF(u.eoas_from, '')::date, u.is_eol, u.is_maintained, u.is_lts, u.latest, NULLIF(u.latest_date, '')::date
FROM jsonb_to_recordset(@rows::jsonb) AS u (name text, ord int, cycle text, label text, release_date text, eol_from text,
     eoas_from text, is_eol boolean, is_maintained boolean, is_lts boolean, latest text, latest_date text);
