-- name: SecFeed :one
SELECT * FROM sec_feeds WHERE name = $1;

-- name: SaveSecFeed :exec
INSERT INTO sec_feeds (name, version, imported_at, counts) VALUES (@name, @version, @imported_at, @counts)
ON CONFLICT (name) DO UPDATE SET version = EXCLUDED.version, imported_at = EXCLUDED.imported_at,
    counts = EXCLUDED.counts;

-- A run's longest wait for data joins the counts of the feed's last import (no row: nothing).
-- name: SetSecFeedLongestWait :exec
UPDATE sec_feeds SET counts = counts || jsonb_build_object('longest_wait_ms', @ms::bigint) WHERE name = @name;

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

-- The rows come as a JSON array; a text that is no number fails the statement. The range 0 to 1
-- is the reader's check (epss.Fetch): NUMERIC(6,5) takes any value under 10.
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

-- The vulnerabilities list (internal/store/security_lists.go): published CVEs, filtered,
-- sorted and paged. A statement the driver keeps prepared falls to a generic plan, which is
-- chosen without the parameters' values, so a selective filter never sits in an optional
-- "(@x = '' OR ...)" form on a walk of all of sec_cves: each driving filter has a statement of
-- its own that starts from its table, and the store picks one in a fixed order (a product, a
-- CPE, a CVE id prefix, KEV, else the whole table by date or by EPSS score). Inside a driven
-- statement the other filters, and both sorts, are plain conditions over its small set. A CVE
-- id prefix is a range of the text_pattern_ops index (~>=~ @id_from AND ~<~ @id_to): LIKE with a
-- parameter cannot use the index in a generic plan (measured on PG 18; the pattern must be a
-- constant), the range can (internal/store/security_lists_test.go,
-- TestCVEsUseIndexesInAGenericPlan).
--
-- Every list returns the same row: the score and severity are NVD's when NVD has a score, else
-- the record's; score_source says whose. "Linked" is an application CPE of a catalogue product
-- (the view sec_product_cves, written out so the CVE's id reaches sec_cpe_matches' key). The
-- "epss" sort is the score, highest first, then the id; CVEs without a score come last, newest
-- first. Without a sort: newest first, then the id.
--
-- KEEP IN STEP: the SELECT list of every list statement, and the WHERE clauses of each list
-- and its count.
--
-- Measured on 2026-12-10 on the full import (424,661 published CVEs, 3,275,996 CPE rows, a
-- laptop's Docker Postgres 18), each statement PREPAREd and EXECUTEd warm, in ms: the custom
-- plan (plan_cache_mode auto, the first five runs of a prepared statement) / the generic plan
-- (force_generic_plan). EXPLAIN (ANALYZE, BUFFERS) gives the same plans, a little slower.
--   default page: ListCVEs 6 / 137 (nearly all of it JIT compiling: the generic plans of the
--     whole list are estimated at millions, past jit_above_cost; the same ~150 ms in every
--     generic page of the whole list), CountCVEs 81 / 762 (runs on every page view)
--   page 2,000 (OFFSET 99,950): ListCVEs 855 / 545; the last page (OFFSET 424,650) 1,416 / 1,406
--   sort=epss: ListCVEsByEPSS 3 / 173 (both plans walk sec_epss_score, an Index Only Scan
--     stopping at 51 rows; the generic plan's time is JIT), CountCVEsWithEPSS 90 / 1,017 (only
--     for a page past every scored CVE), ListCVEsWithoutEPSS at OFFSET 0 769 / 715; on the last
--     page ListCVEsByEPSS at OFFSET 424,650 (it walks every scored CVE and returns none) takes
--     4,213 / 3,142 before those two run
--   linked=1: ListCVEs 63 / 227, CountCVEs 140 / 515
--   kev=1: ListCVEsInKEV 56 / 52, CountCVEsInKEV 13 / 17
--   severity=critical: ListCVEs 16 / 167, CountCVEs 110 / 810; with sort=epss 2 / 165
--   q=CVE-2026 (about 107,900 published ids): ListCVEsByPrefix 1 / 337, CountCVEsByPrefix 34 / 167
--   q=2024: ListCVEsByPrefix 24 / 134, with sort=epss 61 / 124, CountCVEsByPrefix 29 / 70
--   q=CVE- (every id; since then no condition, read as the default page): ListCVEsByPrefix
--     1 / 1,552 (the generic plan reads all 424,661 rows and sorts them), its count 24 / 681
--   product=arc (2 CVEs of 2005): ListCVEsOfProduct 1.4 / 1.2, CountCVEsOfProduct 0.4 / 0.6
--   cpe_vendor=07fly, cpe_product=07fly-cms (2 CVEs): ListCVEsOfCPE 0.5 / 0.8, its count 0.2 / 0.6
--   cpe_vendor=linux, cpe_product=linux_kernel: ListCVEsOfCPE 92 / 164, its count 57 / 111
--   CVESummary 174 / 171
--   EntrySecurity of gitlab (1,587 CVEs, the most): CountCVEsOfProduct 11 / 18, with kev 11 / 12,
--     ListCVEsOfProduct 24 / 20, EntryEOLProducts 0.5 / 0.4
-- Every one is far inside the server's 22 s write timeout; those over a second are a deep OFFSET
-- (reached only by typing the page into the address: the page has Previous and Next) and the
-- generic plans of a range of every id and of the scored CVEs' count.

-- name: ListCVEsOfProduct :many
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id) AS kev,
    e.score AS epss
FROM sec_product_cves pv
JOIN sec_cves c ON c.id = pv.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
WHERE pv.product_key = @product::text
  AND (@cpe_vendor::text = '' OR EXISTS (SELECT 1 FROM sec_cpe_matches m WHERE m.cve_id = c.id
      AND m.vendor = @cpe_vendor::text AND m.product = @cpe_product::text AND (@cpe_part::text = '' OR m.part = @cpe_part::text)))
  AND (@q::text = '' OR c.id LIKE @q::text || '%')
  AND (NOT @kev::bool OR EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id))
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
ORDER BY CASE WHEN @sort::text = 'epss' THEN e.score END DESC NULLS LAST,
    CASE WHEN @sort::text = 'epss' THEN e.cve_id END, c.published_at DESC, c.id DESC
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEsOfProduct :one
SELECT count(*)
FROM sec_product_cves pv
JOIN sec_cves c ON c.id = pv.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE pv.product_key = @product::text
  AND (@cpe_vendor::text = '' OR EXISTS (SELECT 1 FROM sec_cpe_matches m WHERE m.cve_id = c.id
      AND m.vendor = @cpe_vendor::text AND m.product = @cpe_product::text AND (@cpe_part::text = '' OR m.part = @cpe_part::text)))
  AND (@q::text = '' OR c.id LIKE @q::text || '%')
  AND (NOT @kev::bool OR EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id))
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text);

-- name: ListCVEsOfCPE :many
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id) AS kev,
    e.score AS epss
FROM (SELECT DISTINCT m.cve_id FROM sec_cpe_matches m
      WHERE m.vendor = @cpe_vendor::text AND m.product = @cpe_product::text AND (@cpe_part::text = '' OR m.part = @cpe_part::text)) d
JOIN sec_cves c ON c.id = d.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
WHERE c.state = 'published'
  AND (@q::text = '' OR c.id LIKE @q::text || '%')
  AND (NOT @kev::bool OR EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id))
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'))
ORDER BY CASE WHEN @sort::text = 'epss' THEN e.score END DESC NULLS LAST,
    CASE WHEN @sort::text = 'epss' THEN e.cve_id END, c.published_at DESC, c.id DESC
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEsOfCPE :one
SELECT count(*)
FROM (SELECT DISTINCT m.cve_id FROM sec_cpe_matches m
      WHERE m.vendor = @cpe_vendor::text AND m.product = @cpe_product::text AND (@cpe_part::text = '' OR m.part = @cpe_part::text)) d
JOIN sec_cves c ON c.id = d.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE c.state = 'published'
  AND (@q::text = '' OR c.id LIKE @q::text || '%')
  AND (NOT @kev::bool OR EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id))
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'));

-- name: ListCVEsByPrefix :many
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id) AS kev,
    e.score AS epss
FROM sec_cves c
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
WHERE c.id ~>=~ @id_from::text AND c.id ~<~ @id_to::text AND c.state = 'published'
  AND (NOT @kev::bool OR EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id))
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'))
ORDER BY CASE WHEN @sort::text = 'epss' THEN e.score END DESC NULLS LAST,
    CASE WHEN @sort::text = 'epss' THEN e.cve_id END, c.published_at DESC, c.id DESC
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEsByPrefix :one
SELECT count(*)
FROM sec_cves c
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE c.id ~>=~ @id_from::text AND c.id ~<~ @id_to::text AND c.state = 'published'
  AND (NOT @kev::bool OR EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id))
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'));

-- name: ListCVEsInKEV :many
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id) AS kev,
    e.score AS epss
FROM sec_kev kv
JOIN sec_cves c ON c.id = kv.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
WHERE c.state = 'published'
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'))
ORDER BY CASE WHEN @sort::text = 'epss' THEN e.score END DESC NULLS LAST,
    CASE WHEN @sort::text = 'epss' THEN e.cve_id END, c.published_at DESC, c.id DESC
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEsInKEV :one
SELECT count(*)
FROM sec_kev kv
JOIN sec_cves c ON c.id = kv.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE c.state = 'published'
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'));

-- The whole list, newest first: a walk of sec_cves_published in its order.
-- name: ListCVEs :many
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id) AS kev,
    e.score AS epss
FROM sec_cves c
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
WHERE c.state = 'published'
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'))
ORDER BY c.published_at DESC, c.id DESC
LIMIT @page_limit::int OFFSET @page_offset::int;

-- The whole list's count, whatever the sort (the CVEs with an EPSS score and those without).
-- name: CountCVEs :one
SELECT count(*)
FROM sec_cves c
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE c.state = 'published'
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'));

-- The whole list by EPSS score is two statements: the CVEs with a score (a walk of
-- sec_epss_score in its order), then, when a page reaches past them, the CVEs without one,
-- newest first. CountCVEsWithEPSS says where the second part starts. Each scored CVE is read by
-- its key in a LATERAL subquery that OFFSET 0 keeps from being flattened: in a generic plan the
-- severity condition is estimated to keep about 1% of the rows, and with the join flattened the
-- planner then joined the walk to all of sec_cves, filtered, instead (seen in
-- TestCVEsUseIndexesInAGenericPlan).
-- name: ListCVEsByEPSS :many
SELECT x.id, x.published_at, x.title, x.summary, x.severity, x.score, x.score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = x.id) AS kev,
    e.score AS epss
FROM sec_epss e
CROSS JOIN LATERAL (
    SELECT c.id, c.published_at, c.title, c.summary,
        COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
        COALESCE(n.cvss_score, c.cvss_score) AS score,
        (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source
    FROM sec_cves c
    LEFT JOIN sec_nvd n ON n.cve_id = c.id
    WHERE c.id = e.cve_id AND c.state = 'published'
      AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
          OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
      AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
          JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'))
    OFFSET 0) x
ORDER BY e.score DESC, e.cve_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEsWithEPSS :one
SELECT count(*)
FROM sec_epss e
JOIN sec_cves c ON c.id = e.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE c.state = 'published'
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'));

-- name: ListCVEsWithoutEPSS :many
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id) AS kev,
    e.score AS epss
FROM sec_cves c
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
WHERE c.state = 'published' AND e.cve_id IS NULL
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'))
ORDER BY c.published_at DESC, c.id DESC
LIMIT @page_limit::int OFFSET @page_offset::int;

-- The catalogue products of a page's CVEs (a JSON array of ids): sec_product_cves' rows of
-- those CVEs, written out so the ids reach sec_cpe_matches' key.
-- name: CVEProducts :many
SELECT DISTINCT m.cve_id, p.key, p.name
FROM sec_cpe_matches m
JOIN product_cpes pc ON pc.cpe_vendor = m.vendor AND pc.cpe_product = m.product
JOIN products p ON p.key = pc.product_key
JOIN sec_cves c ON c.id = m.cve_id AND c.state = 'published'
WHERE m.part = 'a' AND m.cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb))
ORDER BY m.cve_id, p.name, p.key;

-- The page's summary: what the last imports of the CVE list and the NVD counted, and the
-- published CVEs in KEV and of a catalogue product (as the list's filters count them).
-- name: CVESummary :one
SELECT COALESCE((SELECT (f.counts->>'published')::bigint FROM sec_feeds f WHERE f.name = 'cvelist'), 0)::bigint AS published,
    COALESCE((SELECT (f.counts->>'with_cpe')::bigint FROM sec_feeds f WHERE f.name = 'nvd'), 0)::bigint AS with_cpe,
    (SELECT count(*) FROM sec_kev kv JOIN sec_cves c ON c.id = kv.cve_id WHERE c.state = 'published')::bigint AS in_kev,
    (SELECT count(*) FROM sec_cves c WHERE c.state = 'published' AND EXISTS (SELECT 1 FROM sec_cpe_matches lm
        JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'))::bigint AS linked;

-- One CVE, published or rejected, with NVD's item, its KEV entry and its EPSS score when there
-- are. The record's own score is NULL when it has none, so is NVD's.
-- name: CVEByID :one
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    (kv.cve_id IS NOT NULL)::bool AS kev,
    e.score AS epss,
    c.state, c.assigner, c.updated_at, to_jsonb(c.cwes)::jsonb AS cwes,
    c.cvss_version, c.cvss_score AS record_score, c.cvss_severity, c.cvss_vector, c.cvss_source AS record_source,
    COALESCE(n.status, '')::text AS nvd_status, n.modified_at AS nvd_modified_at,
    COALESCE(n.cvss_version, '')::text AS nvd_version, n.cvss_score AS nvd_score,
    COALESCE(n.cvss_severity, '')::text AS nvd_severity, COALESCE(n.cvss_vector, '')::text AS nvd_vector,
    COALESCE(kv.vendor_project, '')::text AS kev_vendor_project, COALESCE(kv.product, '')::text AS kev_product,
    COALESCE(kv.name, '')::text AS kev_name, COALESCE(to_char(kv.date_added, 'YYYY-MM-DD'), '')::text AS kev_date_added,
    COALESCE(to_char(kv.due_date, 'YYYY-MM-DD'), '')::text AS kev_due_date, COALESCE(kv.ransomware, false)::bool AS kev_ransomware,
    COALESCE(kv.short_description, '')::text AS kev_short_description,
    COALESCE(kv.required_action, '')::text AS kev_required_action, COALESCE(kv.notes, '')::text AS kev_notes,
    e.percentile AS epss_percentile
FROM sec_cves c
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_kev kv ON kv.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
WHERE c.id = @id::text;

-- A CVE's CPE match rows by source and order, each with the catalogue product that owns its
-- application CPE, if one does.
-- name: CVEMatches :many
SELECT m.source, m.part, m.vendor, m.product, m.version, m."update", m.start_including, m.start_excluding,
    m.end_including, m.end_excluding, m.rest, COALESCE(p.key, '')::text AS owner_key, COALESCE(p.name, '')::text AS owner_name
FROM sec_cpe_matches m
LEFT JOIN product_cpes pc ON m.part = 'a' AND pc.cpe_vendor = m.vendor AND pc.cpe_product = m.product
LEFT JOIN products p ON p.key = pc.product_key
WHERE m.cve_id = @cve_id::text
ORDER BY m.source, m.ord
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEMatches :one
SELECT count(*) FROM sec_cpe_matches m WHERE m.cve_id = @cve_id::text;

-- A CVE's "affected" statements by name, in the record's order.
-- name: CVEAffected :many
SELECT a.vendor, a.product, a.default_status, a.version, a.less_than, a.less_than_or_equal, a.version_type, a.status
FROM sec_cna_affected a
WHERE a.cve_id = @cve_id::text
ORDER BY a.ord
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEAffected :one
SELECT count(*) FROM sec_cna_affected a WHERE a.cve_id = @cve_id::text;

-- The end-of-life list: one row per endoflife.date product, by name. A name or label matches a
-- text at any place and in any case ("%" and "_" are plain characters); linked is '', 'yes' (the
-- product names an application CPE of a catalogue product) or 'no'. The list is a few hundred
-- rows, so these are plain statements.

-- name: ListEOLProducts :many
SELECT p.name, p.label, p.category, p.link,
    (SELECT count(*) FROM sec_eol_releases r WHERE r.name = p.name)::bigint AS releases,
    COALESCE((SELECT jsonb_agg(c.part || ':' || c.vendor || ':' || c.product ORDER BY c.part, c.vendor, c.product)
        FROM sec_eol_cpes c WHERE c.name = p.name), '[]'::jsonb)::jsonb AS cpes,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('key', x.key, 'name', x.pname) ORDER BY x.pname, x.key)
        FROM (SELECT DISTINCT pe.product_key AS key, pr.name AS pname FROM sec_product_eol pe
              JOIN products pr ON pr.key = pe.product_key AND pr.retired_at IS NULL WHERE pe.name = p.name) x), '[]'::jsonb)::jsonb AS products
FROM sec_eol_products p
WHERE (@q::text = '' OR position(lower(@q::text) in lower(p.name)) > 0 OR position(lower(@q::text) in lower(p.label)) > 0)
  AND (@linked::text = '' OR (@linked::text = 'yes') = EXISTS (SELECT 1 FROM sec_product_eol pe WHERE pe.name = p.name))
ORDER BY p.name COLLATE "C"
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountEOLProducts :one
SELECT count(*)
FROM sec_eol_products p
WHERE (@q::text = '' OR position(lower(@q::text) in lower(p.name)) > 0 OR position(lower(@q::text) in lower(p.label)) > 0)
  AND (@linked::text = '' OR (@linked::text = 'yes') = EXISTS (SELECT 1 FROM sec_product_eol pe WHERE pe.name = p.name));

-- name: EOLProductByName :one
SELECT p.name, p.label, p.category, p.link,
    (SELECT count(*) FROM sec_eol_releases r WHERE r.name = p.name)::bigint AS releases,
    COALESCE((SELECT jsonb_agg(c.part || ':' || c.vendor || ':' || c.product ORDER BY c.part, c.vendor, c.product)
        FROM sec_eol_cpes c WHERE c.name = p.name), '[]'::jsonb)::jsonb AS cpes,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('key', x.key, 'name', x.pname) ORDER BY x.pname, x.key)
        FROM (SELECT DISTINCT pe.product_key AS key, pr.name AS pname FROM sec_product_eol pe
              JOIN products pr ON pr.key = pe.product_key AND pr.retired_at IS NULL WHERE pe.name = p.name) x), '[]'::jsonb)::jsonb AS products
FROM sec_eol_products p
WHERE p.name = @name::text;

-- A product's release cycles in the file's order; the dates are YYYY-MM-DD, '' when the file has none.

-- name: EOLReleases :many
SELECT cycle, label, COALESCE(release_date::text, '')::text AS release_date, COALESCE(eol_from::text, '')::text AS eol_from,
    COALESCE(eoas_from::text, '')::text AS eoas_from, is_eol, is_maintained, is_lts, latest,
    COALESCE(latest_date::text, '')::text AS latest_date
FROM sec_eol_releases
WHERE name = @name::text
ORDER BY ord;

-- The end-of-life products that name an application CPE of a catalogue product.

-- name: EntryEOLProducts :many
SELECT p.name, p.label, p.link
FROM sec_product_eol pe JOIN sec_eol_products p ON p.name = pe.name
WHERE pe.product_key = @product_key::text
ORDER BY p.name COLLATE "C";

-- name: ProductExists :one
SELECT EXISTS (SELECT 1 FROM products WHERE key = @product_key::text);
