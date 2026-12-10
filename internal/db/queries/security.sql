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

-- The stored hash of each CVE of a JSON array of ids.
-- name: NVDHashes :many
SELECT cve_id, item_hash FROM sec_nvd WHERE cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb));

-- The rows come as a JSON array; a time that is not a time fails the statement. An empty score is NULL.
-- name: UpsertNVD :exec
INSERT INTO sec_nvd (cve_id, status, modified_at, cvss_version, cvss_score, cvss_severity, cvss_vector, item_hash)
SELECT u.cve_id, u.status, NULLIF(u.modified_at, '')::timestamptz, u.cvss_version,
       CASE WHEN u.cvss_version = '' THEN NULL ELSE u.cvss_score::numeric END, u.cvss_severity, u.cvss_vector, u.item_hash
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, status text, modified_at text, cvss_version text,
     cvss_score text, cvss_severity text, cvss_vector text, item_hash text)
ON CONFLICT (cve_id) DO UPDATE SET status = EXCLUDED.status, modified_at = EXCLUDED.modified_at,
    cvss_version = EXCLUDED.cvss_version, cvss_score = EXCLUDED.cvss_score, cvss_severity = EXCLUDED.cvss_severity,
    cvss_vector = EXCLUDED.cvss_vector, item_hash = EXCLUDED.item_hash;

-- Only the rows of source 'nvd' go; the CNA and ADP rows of the same CVEs stay.
-- name: DeleteNVDMatches :exec
DELETE FROM sec_cpe_matches WHERE source = 'nvd' AND cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb));

-- "update" is quoted: UPDATE is a reserved word.
-- name: InsertNVDMatches :exec
INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product, version, "update", start_including,
    start_excluding, end_including, end_excluding, rest)
SELECT u.cve_id, 'nvd', u.ord, u.part, u.vendor, u.product, u.version, u."update", u.start_including,
       u.start_excluding, u.end_including, u.end_excluding, u.rest
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, ord int, part text, vendor text, product text, version text,
     "update" text, start_including text, start_excluding text, end_including text, end_excluding text, rest text);

-- name: NVDFileHash :one
SELECT sha256 FROM sec_nvd_files WHERE year = $1;

-- name: SaveNVDFile :exec
INSERT INTO sec_nvd_files (year, sha256, imported_at) VALUES (@year, @sha256, @imported_at)
ON CONFLICT (year) DO UPDATE SET sha256 = EXCLUDED.sha256, imported_at = EXCLUDED.imported_at;

-- How many CVEs have at least one CPE match row from the NVD.
-- name: CountNVDCVEsWithCPE :one
SELECT count(DISTINCT cve_id) FROM sec_cpe_matches WHERE source = 'nvd';

-- How many CVEs of the list are published (not rejected).
-- name: CountPublishedCVEs :one
SELECT count(*) FROM sec_cves WHERE state = 'published';

-- Every CVE of the list with the hash of the record it was read from.
-- name: CVEHashes :many
SELECT id, record_hash FROM sec_cves;

-- The rows come as a JSON array; a time that is not a time fails the statement. An empty time is
-- NULL, so is the score of a record with no score. cwes is a JSON array of texts.
-- name: UpsertCVEs :exec
INSERT INTO sec_cves (id, state, published_at, updated_at, assigner, title, summary, cwes, cvss_version, cvss_score,
    cvss_severity, cvss_vector, cvss_source, record_hash)
SELECT u.id, u.state, NULLIF(u.published_at, '')::timestamptz, NULLIF(u.updated_at, '')::timestamptz, u.assigner,
       u.title, u.summary, ARRAY(SELECT jsonb_array_elements_text(u.cwes)), u.cvss_version,
       CASE WHEN u.cvss_version = '' THEN NULL ELSE u.cvss_score::numeric END, u.cvss_severity, u.cvss_vector,
       u.cvss_source, u.record_hash
FROM jsonb_to_recordset(@rows::jsonb) AS u (id text, state text, published_at text, updated_at text, assigner text,
     title text, summary text, cwes jsonb, cvss_version text, cvss_score text, cvss_severity text, cvss_vector text,
     cvss_source text, record_hash text)
ON CONFLICT (id) DO UPDATE SET state = EXCLUDED.state, published_at = EXCLUDED.published_at,
    updated_at = EXCLUDED.updated_at, assigner = EXCLUDED.assigner, title = EXCLUDED.title,
    summary = EXCLUDED.summary, cwes = EXCLUDED.cwes, cvss_version = EXCLUDED.cvss_version,
    cvss_score = EXCLUDED.cvss_score, cvss_severity = EXCLUDED.cvss_severity, cvss_vector = EXCLUDED.cvss_vector,
    cvss_source = EXCLUDED.cvss_source, record_hash = EXCLUDED.record_hash;

-- name: DeleteCVEAffected :exec
DELETE FROM sec_cna_affected WHERE cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb));

-- Only the rows of sources 'cna' and 'adp' go; the NVD rows of the same CVEs stay.
-- name: DeleteCVEMatches :exec
DELETE FROM sec_cpe_matches WHERE source IN ('cna', 'adp') AND cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb));

-- name: InsertCVEAffected :exec
INSERT INTO sec_cna_affected (cve_id, ord, vendor, product, default_status, version, less_than, less_than_or_equal,
    version_type, status)
SELECT u.cve_id, u.ord, u.vendor, u.product, u.default_status, u.version, u.less_than, u.less_than_or_equal,
       u.version_type, u.status
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, ord int, vendor text, product text, default_status text,
     version text, less_than text, less_than_or_equal text, version_type text, status text);

-- "update" is quoted: UPDATE is a reserved word. The source comes with each row.
-- name: InsertCVEMatches :exec
INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product, version, "update", start_including,
    start_excluding, end_including, end_excluding, rest)
SELECT u.cve_id, u.source, u.ord, u.part, u.vendor, u.product, u.version, u."update", u.start_including,
       u.start_excluding, u.end_including, u.end_excluding, u.rest
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, source text, ord int, part text, vendor text, product text,
     version text, "update" text, start_including text, start_excluding text, end_including text, end_excluding text,
     rest text);
