-- name: SecFeed :one
SELECT * FROM sec_feeds WHERE name = $1;

-- Recording a list's version also ends its import that was not whole (sec_imports_open,
-- amendment 12), in this one statement: a view of the database holds either the version and no
-- mark, or the mark. A list with no mark (the six small ones) loses nothing.
-- name: SaveSecFeed :exec
WITH closed AS (DELETE FROM sec_imports_open WHERE feed = @name)
INSERT INTO sec_feeds (name, version, imported_at, counts) VALUES (@name, @version, @imported_at, @counts)
ON CONFLICT (name) DO UPDATE SET version = EXCLUDED.version, imported_at = EXCLUDED.imported_at,
    counts = EXCLUDED.counts;

-- An import of the CVE list or the NVD is about to write rows its recorded version does not
-- cover; a mark already there keeps its time. Only SaveSecFeed removes it.
-- name: OpenSecImport :exec
INSERT INTO sec_imports_open (feed, opened_at) VALUES (@feed, @opened_at) ON CONFLICT (feed) DO NOTHING;

-- name: HoldSecImportOpen :one
-- Holds the list's mark until the transaction ends: a SaveSecFeed of the list waits for it.
SELECT 1 FROM sec_imports_open WHERE feed = @feed FOR KEY SHARE;

-- name: SecImportOpen :one
SELECT EXISTS (SELECT 1 FROM sec_imports_open WHERE feed = @feed);

-- The lists whose import is not whole, cvelist before nvd.
-- name: SecImportsOpen :many
SELECT feed FROM sec_imports_open ORDER BY feed COLLATE "C";

-- The lists whose import is not whole and whose table has a row (sec_cves for cvelist, sec_nvd
-- for nvd), cvelist before nvd: the names for search wait for these. A list never imported
-- holds nothing back, mark or no mark.
-- name: SecImportsHoldingNames :many
SELECT feed FROM sec_imports_open
WHERE (feed = 'cvelist' AND EXISTS (SELECT 1 FROM sec_cves))
   OR (feed = 'nvd' AND EXISTS (SELECT 1 FROM sec_nvd))
ORDER BY feed COLLATE "C";

-- A run's longest wait for data joins the counts of the feed's last import (no row: nothing).
-- name: SetSecFeedLongestWait :exec
UPDATE sec_feeds SET counts = counts || jsonb_build_object('longest_wait_ms', @ms::bigint) WHERE name = @name;

-- When the feed's import last ended well, changed or not (no row: nothing).
-- name: MarkSecFeedChecked :exec
UPDATE sec_feeds SET checked_at = @checked_at WHERE name = @name;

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

-- An exploit list replaces only its own rows of sec_exploits. Its plan, measured on 2026-12-14
-- on the full import (33,619 Exploit-DB rows, 3,576 Metasploit, 30,621 PoC-in-GitHub):
-- Metasploit's and PoC-in-GitHub's rows by a Bitmap Index Scan on sec_exploits_source (4 and
-- 42 ms), Exploit-DB's, half the table, by a Seq Scan (69 ms).
-- name: DeleteExploitsOfSource :exec
DELETE FROM sec_exploits WHERE source = @source;

-- The rows come as a JSON array, all of one source; an empty date is stored as NULL, and a text
-- that is not a date, or a level outside 1 to 3, fails the statement.
-- name: InsertExploits :exec
INSERT INTO sec_exploits (cve_id, source, source_id, level, title, url, published, details)
SELECT u.cve_id, @source::text, u.source_id, u.level, u.title, u.url, NULLIF(u.published, '')::date, u.details
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, source_id text, level smallint, title text, url text,
    published text, details jsonb);

-- The rebuild of sec_exploit_levels is lock, delete, insert in one transaction. The lock is held
-- to the transaction's end, so two rebuilds that start together run one after the other (each
-- would otherwise insert the rows the other inserted). Key 7050240 is taken nowhere else.
-- name: LockExploitLevels :exec
SELECT pg_advisory_xact_lock(7050240);

-- name: DeleteExploitLevels :exec
DELETE FROM sec_exploit_levels;

-- The one place a CVE's level is worked out: the strongest of a KEV entry (4), CISA's SSVC
-- exploitation (active 4, poc 2) and its sec_exploits rows (their own level). entries counts
-- the sec_exploits rows only.
-- Measured on 2026-12-14 on the full import (a copy of the development database, a laptop's
-- Docker Postgres 18.6, 2 CPUs, 128 MB shared_buffers; no NVD in it): 1,825 KEV entries, 51,862
-- records with SSVC poc or active, 67,816 sec_exploits rows give 85,650 levels (1: 7,905; 2:
-- 73,800; 3: 2,115; 4: 1,830). EXPLAIN (ANALYZE, BUFFERS, WAL) in a rolled-back transaction,
-- three runs: DeleteExploitLevels 35 to 52 ms (4.6 to 12 MB of WAL), this statement 480 to 703 ms
-- (23 to 28 MB of WAL); the SSVC records are read by a Bitmap Index Scan on sec_cves_ssvc (51 to
-- 253 ms of it). In the imports' own runs it took 865 ms after the CVE list and 707 ms in
-- Exploit-DB's replace (the Postgres log).
-- name: InsertExploitLevels :exec
INSERT INTO sec_exploit_levels (cve_id, level, sources, entries)
SELECT e.cve_id, max(e.level), array_agg(DISTINCT e.source ORDER BY e.source), (count(*) FILTER (WHERE e.counted))::int
FROM (
    SELECT cve_id, 4 AS level, 'kev' AS source, false AS counted FROM sec_kev
    UNION ALL
    SELECT id, CASE ssvc_exploitation WHEN 'active' THEN 4 ELSE 2 END, 'ssvc', false
    FROM sec_cves WHERE ssvc_exploitation IN ('poc', 'active')
    UNION ALL
    SELECT cve_id, level, source, true FROM sec_exploits
) e
GROUP BY e.cve_id;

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

-- "update" is quoted: UPDATE is a reserved word. A JSON null configuration_ord or affected_entry
-- is NULL.
-- name: InsertNVDMatches :exec
INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product, version, "update", start_including,
    start_excluding, end_including, end_excluding, rest, configuration_ord, affected_entry)
SELECT u.cve_id, 'nvd', u.ord, u.part, u.vendor, u.product, u.version, u."update", u.start_including,
       u.start_excluding, u.end_including, u.end_excluding, u.rest, u.configuration_ord, u.affected_entry
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, ord int, part text, vendor text, product text, version text,
     "update" text, start_including text, start_excluding text, end_including text, end_excluding text, rest text,
     configuration_ord int, affected_entry int);

-- Only the configurations of source 'nvd' go; the CNA and ADP ones of the same CVEs stay.
-- name: DeleteNVDConfigurations :exec
DELETE FROM sec_cpe_configurations WHERE source = 'nvd' AND cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb));

-- The rows come as a JSON array; configuration is the expression's JSON object. The source comes
-- with each row.
-- name: InsertConfigurations :exec
INSERT INTO sec_cpe_configurations (cve_id, source, configuration_ord, container, configuration)
SELECT u.cve_id, u.source, u.configuration_ord, u.container, u.configuration
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, source text, configuration_ord int, container text,
     configuration jsonb);

-- Only the refused names of source 'nvd' go; the CNA and ADP ones of the same CVEs stay.
-- name: DeleteNVDRefused :exec
DELETE FROM sec_cpe_refused WHERE source = 'nvd' AND cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb));

-- The refused names come as a JSON array, the source with each row; a JSON null
-- configuration_ord or affected_entry is NULL.
-- name: InsertRefused :exec
INSERT INTO sec_cpe_refused (cve_id, source, ord, container, vulnerable, configuration_ord, affected_entry, criteria)
SELECT u.cve_id, u.source, u.ord, u.container, u.vulnerable, u.configuration_ord, u.affected_entry, u.criteria
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, source text, ord int, container text, vulnerable bool,
     configuration_ord int, affected_entry int, criteria text);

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
-- NULL (ssvc_at too), so is the score of a record with no score. cwes is a JSON array of texts.
-- name: UpsertCVEs :exec
INSERT INTO sec_cves (id, state, published_at, updated_at, assigner, title, summary, cwes, cvss_version, cvss_score,
    cvss_severity, cvss_vector, cvss_source, record_hash, ssvc_exploitation, ssvc_automatable,
    ssvc_technical_impact, ssvc_at)
SELECT u.id, u.state, NULLIF(u.published_at, '')::timestamptz, NULLIF(u.updated_at, '')::timestamptz, u.assigner,
       u.title, u.summary, ARRAY(SELECT jsonb_array_elements_text(u.cwes)), u.cvss_version,
       CASE WHEN u.cvss_version = '' THEN NULL ELSE u.cvss_score::numeric END, u.cvss_severity, u.cvss_vector,
       u.cvss_source, u.record_hash, u.ssvc_exploitation, u.ssvc_automatable, u.ssvc_technical_impact,
       NULLIF(u.ssvc_at, '')::timestamptz
FROM jsonb_to_recordset(@rows::jsonb) AS u (id text, state text, published_at text, updated_at text, assigner text,
     title text, summary text, cwes jsonb, cvss_version text, cvss_score text, cvss_severity text, cvss_vector text,
     cvss_source text, record_hash text, ssvc_exploitation text, ssvc_automatable text, ssvc_technical_impact text,
     ssvc_at text)
ON CONFLICT (id) DO UPDATE SET state = EXCLUDED.state, published_at = EXCLUDED.published_at,
    updated_at = EXCLUDED.updated_at, assigner = EXCLUDED.assigner, title = EXCLUDED.title,
    summary = EXCLUDED.summary, cwes = EXCLUDED.cwes, cvss_version = EXCLUDED.cvss_version,
    cvss_score = EXCLUDED.cvss_score, cvss_severity = EXCLUDED.cvss_severity, cvss_vector = EXCLUDED.cvss_vector,
    cvss_source = EXCLUDED.cvss_source, record_hash = EXCLUDED.record_hash,
    ssvc_exploitation = EXCLUDED.ssvc_exploitation, ssvc_automatable = EXCLUDED.ssvc_automatable,
    ssvc_technical_impact = EXCLUDED.ssvc_technical_impact, ssvc_at = EXCLUDED.ssvc_at;

-- name: DeleteCVEAffected :exec
DELETE FROM sec_cna_affected WHERE cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb));

-- Only the rows of sources 'cna' and 'adp' go; the NVD rows of the same CVEs stay.
-- name: DeleteCVEMatches :exec
DELETE FROM sec_cpe_matches WHERE source IN ('cna', 'adp') AND cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb));

-- Only the configurations of sources 'cna' and 'adp' go; the NVD ones of the same CVEs stay.
-- name: DeleteCVEConfigurations :exec
DELETE FROM sec_cpe_configurations WHERE source IN ('cna', 'adp') AND cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb));

-- Only the refused names of sources 'cna' and 'adp' go; the NVD's of the same CVEs stay.
-- name: DeleteCVERefused :exec
DELETE FROM sec_cpe_refused WHERE source IN ('cna', 'adp') AND cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb));

-- A row that gives no source is the CNA's. platforms and changes are JSON arrays; named is false
-- for a row stored only for its entry's CPE names.
-- name: InsertCVEAffected :exec
INSERT INTO sec_cna_affected (cve_id, source, ord, entry_ord, container, vendor, product, default_status, version,
    less_than, less_than_or_equal, version_type, status, platforms, changes, named)
SELECT u.cve_id, COALESCE(NULLIF(u.source, ''), 'cna'), u.ord, u.entry_ord, u.container, u.vendor, u.product,
       u.default_status, u.version, u.less_than, u.less_than_or_equal, u.version_type, u.status, u.platforms,
       u.changes, u.named
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, source text, ord int, entry_ord int, container text,
     vendor text, product text, default_status text, version text, less_than text, less_than_or_equal text,
     version_type text, status text, platforms jsonb, changes jsonb, named bool);

-- "update" is quoted: UPDATE is a reserved word. The source comes with each row. A JSON null
-- configuration_ord or affected_entry is NULL.
-- name: InsertCVEMatches :exec
INSERT INTO sec_cpe_matches (cve_id, source, ord, part, vendor, product, version, "update", start_including,
    start_excluding, end_including, end_excluding, rest, configuration_ord, affected_entry)
SELECT u.cve_id, u.source, u.ord, u.part, u.vendor, u.product, u.version, u."update", u.start_including,
       u.start_excluding, u.end_including, u.end_excluding, u.rest, u.configuration_ord, u.affected_entry
FROM jsonb_to_recordset(@rows::jsonb) AS u (cve_id text, source text, ord int, part text, vendor text, product text,
     version text, "update" text, start_including text, start_excluding text, end_including text, end_excluding text,
     rest text, configuration_ord int, affected_entry int);

-- The vulnerabilities list (internal/store/security_lists.go): published CVEs, filtered,
-- sorted and paged. A statement the driver keeps prepared falls to a generic plan, which is
-- chosen without the parameters' values, so a selective filter never sits in an optional
-- "(@x = '' OR ...)" form on a walk of all of sec_cves: each driving filter has a statement of
-- its own that starts from its table, and the store picks one in a fixed order (vendors or a
-- vendor's product, by the names of sec_cve_names (security_names.sql); a catalogue product; a
-- CVE id prefix; KEV; exploit evidence (a level or stronger, from sec_exploit_levels; with
-- linked, a pair of its own); else the whole table). Inside a driven statement the other
-- filters are plain conditions over its small set, and every order is a sort of it; the
-- whole-table statements never carry the filters that drive (the store reaches them only when
-- none is set). A CVE id prefix is a range of the text_pattern_ops index (~>=~ @id_from AND
-- ~<~ @id_to): LIKE with a parameter cannot use the index in a generic plan (measured on PG 18;
-- the pattern must be a constant), the range can (internal/store/security_lists_test.go,
-- TestCVEsUseIndexesInAGenericPlan).
--
-- Every list returns the same row: the score and severity are NVD's when NVD has a score, else
-- the record's; score_source says whose. "Linked" is a CPE name of a catalogue product (same part, vendor and product)
-- (the view sec_product_cves, written out so the CVE's id reaches sec_cpe_matches' key).
--
-- The order is a column (@sort) and a direction (@sign: -1 the newest or highest first, 1 the
-- oldest or lowest), the same through every statement:
--   ''          the publication date, newest first, then the id (as a text), last first
--   'published' the same turned round (only with @sign 1)
--   'severity'  the score (NVD's, else the record's); equal scores newest first
--   'epss'      the EPSS score; equal scores by the id (as a text), first first for the highest
--               first and turned round for the lowest: sec_epss_score read forward and backward
--   'cve'       the id by its year and its number (CVE-2025-10000 is after CVE-2025-9999)
-- A CVE without a score comes last in both directions of 'severity' and 'epss', newest first.
-- A second level (@second, @secondsign as @sort and @sign; '' none) is a key after the first: it
-- never comes with 'cve' as the first level, nor as the first level's own column. With it the
-- first key is coarsened so that ties exist: 'published' to the UTC day, 'epss' to whole
-- percent (round(score, 2)); the second key is exact. A CVE without a value is last at both
-- levels; the tie-breakers that depend on the first column alone (the id's text order of 'epss'
-- and of the oldest first) are not applied (@second <> ''): the newest first, then the id end
-- it. Without @second every key of it is NULL for every row: the order is the one-level order.
-- The whole list with a second level goes through ListCVEsSorted (any first column; the date
-- and EPSS keys are read there by key only when the column is asked for); no index holds it.
-- The whole list is read in its order from an index where one holds it (the date: ListCVEs and
-- ListCVEsOldest; EPSS: ListCVEsByEPSS and ListCVEsByEPSSAsc, then ListCVEsWithoutEPSS) and is
-- sorted otherwise (ListCVEsSorted). A driven statement sorts its set by one ORDER BY: the key
-- of the column times @sign (so one clause serves both directions), the id's number for 'cve',
-- the ties of 'epss' and of the oldest first, and at the end the newest first.
--
-- KEEP IN STEP: the SELECT list of every list statement (these and the four of
-- security_names.sql), the WHERE clauses of each list and its count, and the ORDER BY of the
-- seven driven list statements (five here, two in security_names.sql).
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
--   (removed: the exact CPE filter and its statements ListCVEsOfCPE and CountCVEsOfCPE; the name
--   filters of security_names.sql took their place; their figures, measured on the built tables
--   on 2026-12-11 on the same laptop, are in that file above ListCVEsOfVendors)
--   CVESummary 174 / 171
--   EntrySecurity of gitlab (1,587 CVEs, the most): CountCVEsOfProduct 11 / 18, with kev 11 / 12,
--     ListCVEsOfProduct 24 / 20, EntryEOLProducts 0.5 / 0.4
-- Every one is far inside the server's 22 s write timeout; those over a second are a deep OFFSET
-- (reached only by typing the page into the address: the page has Previous and Next) and the
-- generic plans of a range of every id and of the scored CVEs' count.
--
-- The orders (a column header of the page orders the list), measured on 2026-12-11 on a copy of
-- the development database with the NVD imported into it (425,524 published CVEs, 444,338 NVD
-- items, 424,895 EPSS scores; the same laptop's Docker Postgres 18, the laptop busy), in ms.
--   ListCVEsSorted, PREPAREd and EXECUTEd nine times under plan_cache_mode auto: severity 113 to
--     120 after a first run of 219, cve 48 to 61, severity with severity=critical 102 to 131,
--     with linked 506 to 630 (the linked check runs for every CVE before the sort; the date's
--     order stops at a full page), severity's page 2,000 221 to 279 and last page 280 to 327,
--     cve's last page 506 to 545. The tenth run of each, under EXPLAIN ANALYZE, was a custom
--     plan (for severity a parallel hash join of sec_cves and sec_nvd under a top-N sort; for
--     cve an index-only scan of sec_cves_published and no join). Its generic plan
--     (force_generic_plan; it reads sec_nvd by key for every CVE), five runs: severity 910 to
--     1,499, cve 1,016 to 1,046, severity=critical 849 to 999, linked 581 to 606, the last page
--     1,233 to 1,333.
--   The forms it is written against, measured the same day: the sort over the whole rows (the
--     page's columns inside the sort; each parallel worker sorted about 63 MB on disk) took 502
--     to 1,503 for severity and 430 to 489 for cve; one inner statement for all four columns
--     (it joins sec_epss too) had a generic plan of 1,315 to 1,500.
--   Through the API (one page: list, count, summary and names; 12 runs, min / median / max):
--     the date's order 159 / 169 / 503 and turned round 167 / 181 / 266; severity 291 / 412 /
--     613 and turned round 280 / 327 / 422; cve 249 / 307 / 520 and turned round 210 / 224 /
--     357; epss 172 / 178 / 273 and turned round 165 / 172 / 198.
--   Driven statements through the API (9 runs, median, the date's order / an order): microsoft
--     466 / severity 505, cve 468, epss turned round 472; linux + microsoft + google 889 /
--     severity 842, cve 896; kev 203 / severity 174; q=CVE-2026 183 / severity 397, cve 312,
--     the date turned round 255; q=CVE-2 (nearly every id) 246 / severity 843 (slowest run
--     1,729), epss 623 (slowest run 3,100): a sort of a set sorts whole rows, and here the set is
--     nearly the whole list. linked 335 / severity 778.
--   The figures of the driven statements above, and those of security_names.sql, were measured
--     with the ORDER BY of before (the date, or EPSS). Two were timed again with this one on
--     2026-12-11, in the review of the change (16 runs each, plan_cache_mode auto):
--     ListCVEsOfVendors of linux + microsoft + google 550 to 700, every run a custom plan (660
--     before); ListCVEsOfName of (linux, linux kernel) 80 to 200, generic after five runs (79
--     before). The review's own runs of ListCVEsSorted on the same copy, the laptop busier:
--     severity 133 to 156, cve 51 to 73, page 2,000 310 to 772, the last page 469 to 477.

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
  AND (@q::text = '' OR c.id LIKE @q::text || '%')
  AND (NOT @kev::bool OR EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id))
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (@exploit::int = 0 OR EXISTS (SELECT 1 FROM sec_exploit_levels x WHERE x.cve_id = c.id AND x.level >= @exploit::int))
ORDER BY (CASE @sort::text
        WHEN 'epss' THEN CASE WHEN @second::text = '' THEN e.score ELSE round(e.score, 2) END
        WHEN 'severity' THEN COALESCE(n.cvss_score, c.cvss_score)
        WHEN 'cve' THEN substr(c.id, 5, 4)::numeric
        WHEN 'published' THEN CASE WHEN @second::text = '' THEN extract(epoch FROM c.published_at)
            ELSE extract(epoch FROM date_trunc('day', c.published_at AT TIME ZONE 'UTC')) END END)
        * @sign::int NULLS LAST,
    CASE WHEN @sort::text = 'cve' THEN substr(c.id, 10)::numeric * @sign::int END,
    (CASE @second::text WHEN 'epss' THEN e.score WHEN 'severity' THEN COALESCE(n.cvss_score, c.cvss_score)
        WHEN 'cve' THEN substr(c.id, 5, 4)::numeric WHEN 'published' THEN extract(epoch FROM c.published_at) END)
        * @secondsign::int NULLS LAST,
    CASE WHEN @second::text = 'cve' THEN substr(c.id, 10)::numeric * @secondsign::int END,
    CASE WHEN @second::text = '' AND @sort::text = 'epss' AND @sign::int < 0 THEN e.cve_id
        WHEN @second::text = '' AND @sort::text = 'published' AND @sign::int > 0 THEN c.id END,
    CASE WHEN @second::text = '' AND @sort::text = 'epss' AND @sign::int > 0 THEN e.cve_id END DESC,
    c.published_at DESC, c.id DESC
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEsOfProduct :one
SELECT count(*)
FROM sec_product_cves pv
JOIN sec_cves c ON c.id = pv.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE pv.product_key = @product::text
  AND (@q::text = '' OR c.id LIKE @q::text || '%')
  AND (NOT @kev::bool OR EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id))
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (@exploit::int = 0 OR EXISTS (SELECT 1 FROM sec_exploit_levels x WHERE x.cve_id = c.id AND x.level >= @exploit::int));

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
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))
  AND (@exploit::int = 0 OR EXISTS (SELECT 1 FROM sec_exploit_levels x WHERE x.cve_id = c.id AND x.level >= @exploit::int))
ORDER BY (CASE @sort::text
        WHEN 'epss' THEN CASE WHEN @second::text = '' THEN e.score ELSE round(e.score, 2) END
        WHEN 'severity' THEN COALESCE(n.cvss_score, c.cvss_score)
        WHEN 'cve' THEN substr(c.id, 5, 4)::numeric
        WHEN 'published' THEN CASE WHEN @second::text = '' THEN extract(epoch FROM c.published_at)
            ELSE extract(epoch FROM date_trunc('day', c.published_at AT TIME ZONE 'UTC')) END END)
        * @sign::int NULLS LAST,
    CASE WHEN @sort::text = 'cve' THEN substr(c.id, 10)::numeric * @sign::int END,
    (CASE @second::text WHEN 'epss' THEN e.score WHEN 'severity' THEN COALESCE(n.cvss_score, c.cvss_score)
        WHEN 'cve' THEN substr(c.id, 5, 4)::numeric WHEN 'published' THEN extract(epoch FROM c.published_at) END)
        * @secondsign::int NULLS LAST,
    CASE WHEN @second::text = 'cve' THEN substr(c.id, 10)::numeric * @secondsign::int END,
    CASE WHEN @second::text = '' AND @sort::text = 'epss' AND @sign::int < 0 THEN e.cve_id
        WHEN @second::text = '' AND @sort::text = 'published' AND @sign::int > 0 THEN c.id END,
    CASE WHEN @second::text = '' AND @sort::text = 'epss' AND @sign::int > 0 THEN e.cve_id END DESC,
    c.published_at DESC, c.id DESC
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
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))
  AND (@exploit::int = 0 OR EXISTS (SELECT 1 FROM sec_exploit_levels x WHERE x.cve_id = c.id AND x.level >= @exploit::int));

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
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))
  AND (@exploit::int = 0 OR EXISTS (SELECT 1 FROM sec_exploit_levels x WHERE x.cve_id = c.id AND x.level >= @exploit::int))
ORDER BY (CASE @sort::text
        WHEN 'epss' THEN CASE WHEN @second::text = '' THEN e.score ELSE round(e.score, 2) END
        WHEN 'severity' THEN COALESCE(n.cvss_score, c.cvss_score)
        WHEN 'cve' THEN substr(c.id, 5, 4)::numeric
        WHEN 'published' THEN CASE WHEN @second::text = '' THEN extract(epoch FROM c.published_at)
            ELSE extract(epoch FROM date_trunc('day', c.published_at AT TIME ZONE 'UTC')) END END)
        * @sign::int NULLS LAST,
    CASE WHEN @sort::text = 'cve' THEN substr(c.id, 10)::numeric * @sign::int END,
    (CASE @second::text WHEN 'epss' THEN e.score WHEN 'severity' THEN COALESCE(n.cvss_score, c.cvss_score)
        WHEN 'cve' THEN substr(c.id, 5, 4)::numeric WHEN 'published' THEN extract(epoch FROM c.published_at) END)
        * @secondsign::int NULLS LAST,
    CASE WHEN @second::text = 'cve' THEN substr(c.id, 10)::numeric * @secondsign::int END,
    CASE WHEN @second::text = '' AND @sort::text = 'epss' AND @sign::int < 0 THEN e.cve_id
        WHEN @second::text = '' AND @sort::text = 'published' AND @sign::int > 0 THEN c.id END,
    CASE WHEN @second::text = '' AND @sort::text = 'epss' AND @sign::int > 0 THEN e.cve_id END DESC,
    c.published_at DESC, c.id DESC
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
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))
  AND (@exploit::int = 0 OR EXISTS (SELECT 1 FROM sec_exploit_levels x WHERE x.cve_id = c.id AND x.level >= @exploit::int));

-- The CVEs at a level of exploit evidence or stronger (@exploit, 1 to 4), read from
-- sec_exploit_levels and joined to sec_cves by id; a level of a CVE the CVE list does not hold
-- is no row. Linked (a catalogue product's CVEs) is a pair of its own, ListCVEsWithExploitLinked
-- below: as an optional condition, "(NOT @linked OR EXISTS ...)", it was costed on every row of
-- the generic plan, about 2.5 million, which JIT compiled, and a connection that had run the
-- statement with linked could keep that plan for the runs without it. Each pair has one honest
-- cost now. The generic plan of this one reads sec_exploit_levels_level for "level >=
-- @exploit" (a parallel index-only scan, estimated at a third of the levels), each CVE by its
-- key and sorts; the count, the same without the sort. Neither reaches jit_above_cost.
--
-- Measured on 2026-12-14 on the full import (the copy described above InsertExploitLevels;
-- 426,132 published CVEs, of them at level 1 or more 84,984, 2 or more 77,582, 3 or more 3,936,
-- 4 1,830; no NVD in the copy, so sec_nvd is read but empty), each statement PREPAREd, EXPLAIN
-- EXECUTE for the estimated cost, then EXECUTEd three times warm, in ms (a range: the laptop was
-- busy). Every level, the eight orders, and severity critical and unscored (newest first and
-- by severity). Custom plans (plan_cache_mode auto; estimated 526 to 90,674):
--   newest first: levels 1 and 2 walk sec_cves_published until a page is full, 1 to 5; levels 3
--     and 4 the same walk, longer, 54 to 133
--   every other order: levels 1 and 2 hash all of sec_cves (a Parallel Seq Scan) with the
--     levels, 85 to 151; levels 3 and 4 start from sec_exploit_levels_level (a Bitmap or Index
--     Only Scan), then sec_cves by key, 6 to 14
--   severity critical 7 to 76, unscored 113 to 179 (levels 1 and 2); levels 3 and 4 4 to 9
--   CountCVEsWithExploit (estimated 10,846 to 67,056): level 1 28 to 225 (the first run), 2 30
--     to 93 (a hash join over an index-only scan of sec_cves_published), 3 7 to 9, 4 4 to 5;
--     critical and unscored 60 to 149
-- Generic plans (force_generic_plan; estimated 53,220, the count 52,917):
--   levels 1 and 2 84 to 248 (the eight orders 115 to 248, critical and unscored 84 to 112);
--     levels 3 and 4 3 to 18. Over 200 ms only at levels 1 and 2, the list's broadest views.
--   CountCVEsWithExploit: levels 1 and 2 76 to 221, 3 6, 4 3 to 4
-- Before the split (one statement with "@linked"; estimated 2,568,621 generic, custom 527 to
-- 90,675 without linked and 46,415 to 7,616,220 with it): generic plans read all of
-- sec_exploit_levels (the list a Seq Scan, the count sec_exploit_levels_pkey whole), JIT took
-- 221 to 1,007 ms of each run: levels 1 and 2 615 to 1,933 (nine of the sixteen cases had a run
-- over a second; level 2 oldest first under EXPLAIN ANALYZE 2,893, of which 1,007 JIT), levels
-- 3 and 4 257 to 687; level 2 critical 587 to 1,076, critical by severity 544 to 563, linked 564
-- to 734, unscored 536 to 608, level 4 critical and linked 398 to 475; the count 124 to 437,
-- level 2 linked 471 to 519. With JIT switched off (the other way considered:
-- set_config('jit', 'off', true) in a transaction) the same plan took up to 630 (the count up to
-- 418) and kept its estimate of 2.5 million.
-- CVEExploitLevels of a page's 50 ids: 0.1 to 0.4.
-- name: ListCVEsWithExploit :many
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id) AS kev,
    e.score AS epss
FROM sec_exploit_levels x
JOIN sec_cves c ON c.id = x.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
WHERE x.level >= @exploit::int AND c.state = 'published'
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
ORDER BY (CASE @sort::text
        WHEN 'epss' THEN CASE WHEN @second::text = '' THEN e.score ELSE round(e.score, 2) END
        WHEN 'severity' THEN COALESCE(n.cvss_score, c.cvss_score)
        WHEN 'cve' THEN substr(c.id, 5, 4)::numeric
        WHEN 'published' THEN CASE WHEN @second::text = '' THEN extract(epoch FROM c.published_at)
            ELSE extract(epoch FROM date_trunc('day', c.published_at AT TIME ZONE 'UTC')) END END)
        * @sign::int NULLS LAST,
    CASE WHEN @sort::text = 'cve' THEN substr(c.id, 10)::numeric * @sign::int END,
    (CASE @second::text WHEN 'epss' THEN e.score WHEN 'severity' THEN COALESCE(n.cvss_score, c.cvss_score)
        WHEN 'cve' THEN substr(c.id, 5, 4)::numeric WHEN 'published' THEN extract(epoch FROM c.published_at) END)
        * @secondsign::int NULLS LAST,
    CASE WHEN @second::text = 'cve' THEN substr(c.id, 10)::numeric * @secondsign::int END,
    CASE WHEN @second::text = '' AND @sort::text = 'epss' AND @sign::int < 0 THEN e.cve_id
        WHEN @second::text = '' AND @sort::text = 'published' AND @sign::int > 0 THEN c.id END,
    CASE WHEN @second::text = '' AND @sort::text = 'epss' AND @sign::int > 0 THEN e.cve_id END DESC,
    c.published_at DESC, c.id DESC
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEsWithExploit :one
SELECT count(*)
FROM sec_exploit_levels x
JOIN sec_cves c ON c.id = x.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE x.level >= @exploit::int AND c.state = 'published'
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text);

-- The CVEs at a level of exploit evidence or stronger that are of a catalogue product (linked):
-- ListCVEsWithExploit with linked a plain condition. The planner turns the EXISTS into a join
-- from its small side: the catalogue products' CPE names (product_cpes, then
-- sec_cpe_matches_product, the distinct CVEs: 3,863 published on the full import, against
-- 77,582 at level 2 or more; the 3,863 was measured on 2026-12 data before operating-system
-- products existed, and the linked set is much larger with them), then each one's level by sec_exploit_levels_level and the CVE by
-- its key. Measured with ListCVEsWithExploit, the same cases (in ms): custom plans (estimated
-- 2,295 to 3,500) 4 to 23, the count (2,289 to 3,118) 3 to 12; generic plans (2,667; the count
-- 2,658) 7 to 23, the count 7 to 17. Driving from the linked side instead (a DISTINCT subquery
-- of sec_cpe_matches joined to the levels) took the same (7 to 27) with a higher estimate.
-- name: ListCVEsWithExploitLinked :many
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id) AS kev,
    e.score AS epss
FROM sec_exploit_levels x
JOIN sec_cves c ON c.id = x.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
WHERE x.level >= @exploit::int AND c.state = 'published'
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id)
ORDER BY (CASE @sort::text
        WHEN 'epss' THEN CASE WHEN @second::text = '' THEN e.score ELSE round(e.score, 2) END
        WHEN 'severity' THEN COALESCE(n.cvss_score, c.cvss_score)
        WHEN 'cve' THEN substr(c.id, 5, 4)::numeric
        WHEN 'published' THEN CASE WHEN @second::text = '' THEN extract(epoch FROM c.published_at)
            ELSE extract(epoch FROM date_trunc('day', c.published_at AT TIME ZONE 'UTC')) END END)
        * @sign::int NULLS LAST,
    CASE WHEN @sort::text = 'cve' THEN substr(c.id, 10)::numeric * @sign::int END,
    (CASE @second::text WHEN 'epss' THEN e.score WHEN 'severity' THEN COALESCE(n.cvss_score, c.cvss_score)
        WHEN 'cve' THEN substr(c.id, 5, 4)::numeric WHEN 'published' THEN extract(epoch FROM c.published_at) END)
        * @secondsign::int NULLS LAST,
    CASE WHEN @second::text = 'cve' THEN substr(c.id, 10)::numeric * @secondsign::int END,
    CASE WHEN @second::text = '' AND @sort::text = 'epss' AND @sign::int < 0 THEN e.cve_id
        WHEN @second::text = '' AND @sort::text = 'published' AND @sign::int > 0 THEN c.id END,
    CASE WHEN @second::text = '' AND @sort::text = 'epss' AND @sign::int > 0 THEN e.cve_id END DESC,
    c.published_at DESC, c.id DESC
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEsWithExploitLinked :one
SELECT count(*)
FROM sec_exploit_levels x
JOIN sec_cves c ON c.id = x.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE x.level >= @exploit::int AND c.state = 'published'
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id);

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
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))
ORDER BY c.published_at DESC, c.id DESC
LIMIT @page_limit::int OFFSET @page_offset::int;

-- The whole list, oldest first: the same walk, backward.
-- name: ListCVEsOldest :many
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
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))
ORDER BY c.published_at, c.id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- The whole list by score ('severity') or by id ('cve'): no index holds either order (the score is
-- the NVD's or the record's; the id's order is its year and number, not its text), so every
-- published CVE is read and sorted. The inner statement sorts only ids and keys and keeps one
-- page (a top-N sort); the page's columns are read after. Sorting the whole rows instead took 4
-- to 13 times as long for severity and 7 to 10 times for cve (the figures are above
-- ListCVEsOfProduct). @sign is -1 for the highest first and 1 for the lowest; CVEs without a
-- score come last either way; equal scores are newest first.
-- name: ListCVEsSorted :many
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id) AS kev,
    e.score AS epss
FROM (
    SELECT pc.id,
        (CASE @sort::text
            WHEN 'cve' THEN substr(pc.id, 5, 4)::numeric
            WHEN 'epss' THEN (SELECT round(pe.score, 2) FROM sec_epss pe WHERE pe.cve_id = pc.id)
            WHEN 'published' THEN extract(epoch FROM date_trunc('day', pc.published_at AT TIME ZONE 'UTC'))
            ELSE COALESCE(pn.cvss_score, pc.cvss_score) END) * @sign::int AS k1,
        (CASE WHEN @sort::text = 'cve' THEN substr(pc.id, 10)::numeric * @sign::int END)::numeric AS k2,
        (CASE @second::text
            WHEN 'cve' THEN substr(pc.id, 5, 4)::numeric
            WHEN 'epss' THEN (SELECT pe.score FROM sec_epss pe WHERE pe.cve_id = pc.id)
            WHEN 'published' THEN extract(epoch FROM pc.published_at)
            WHEN 'severity' THEN COALESCE(pn.cvss_score, pc.cvss_score) END) * @secondsign::int AS k3,
        (CASE WHEN @second::text = 'cve' THEN substr(pc.id, 10)::numeric * @secondsign::int END)::numeric AS k4
    FROM sec_cves pc
    LEFT JOIN sec_nvd pn ON pn.cve_id = pc.id
    WHERE pc.state = 'published'
      AND (@severity::text = '' OR (@severity::text = 'unscored' AND pn.cvss_score IS NULL AND pc.cvss_score IS NULL)
          OR COALESCE(NULLIF(pn.cvss_severity, ''), pc.cvss_severity) = @severity::text)
      AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
          JOIN product_cpes pc2 ON pc2.cpe_part = lm.part AND pc2.cpe_vendor = lm.vendor AND pc2.cpe_product = lm.product WHERE lm.cve_id = pc.id))
    ORDER BY k1 NULLS LAST, k2, k3 NULLS LAST, k4, pc.published_at DESC, pc.id DESC
    LIMIT @page_limit::int OFFSET @page_offset::int) p
JOIN sec_cves c ON c.id = p.id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
ORDER BY p.k1 NULLS LAST, p.k2, p.k3 NULLS LAST, p.k4, c.published_at DESC, c.id DESC;

-- The whole list's count, whatever the sort (the CVEs with an EPSS score and those without).
-- name: CountCVEs :one
SELECT count(*)
FROM sec_cves c
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE c.state = 'published'
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id));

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
          JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))
    OFFSET 0) x
ORDER BY e.score DESC, e.cve_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- The same walk, backward: the lowest score first.
-- name: ListCVEsByEPSSAsc :many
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
          JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))
    OFFSET 0) x
ORDER BY e.score, e.cve_id DESC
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
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id));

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
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))
ORDER BY c.published_at DESC, c.id DESC
LIMIT @page_limit::int OFFSET @page_offset::int;

-- The catalogue products of a page's CVEs (a JSON array of ids): sec_product_cves' rows of
-- those CVEs, written out so the ids reach sec_cpe_matches' key.
-- name: CVEProducts :many
SELECT DISTINCT m.cve_id, p.key, p.name
FROM sec_cpe_matches m
JOIN product_cpes pc ON pc.cpe_part = m.part AND pc.cpe_vendor = m.vendor AND pc.cpe_product = m.product
JOIN products p ON p.key = pc.product_key
JOIN sec_cves c ON c.id = m.cve_id AND c.state = 'published'
WHERE m.cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb))
ORDER BY m.cve_id, p.name, p.key;

-- The exploit evidence level of a page's CVEs (a JSON array of ids); a CVE without a row has none.
-- name: CVEExploitLevels :many
SELECT l.cve_id, l.level FROM sec_exploit_levels l WHERE l.cve_id IN (SELECT jsonb_array_elements_text(@ids::jsonb));

-- The page's summary: what the last imports of the CVE list and the NVD counted, and the
-- published CVEs in KEV, of a catalogue product and with a public exploit or stronger (level 2
-- or more; level 1 is an unverified GitHub listing), as the list's filters count them.
-- with_exploit is a join: the planner hashes the levels and reads the published ids from
-- sec_cves_published (a parallel index-only scan, three processes). Measured on 2026-12-14 on
-- the full import (the copy described above InsertExploitLevels: 77,745 levels of 2 or more, of
-- 426,132 published CVEs), warm, in ms: with_exploit alone as this join 48 to 77, as the form
-- it had before (each level's CVE read by its key in a LATERAL ... OFFSET 0 subquery, one
-- process) 230 to 415; the whole summary, PREPAREd, six runs twice over: 60 to 150 with the
-- join, 338 to 600 with the LATERAL form (its cost, 678,000, made JIT compile it: 91 ms of each
-- run). On made-up data with a third of the levels (24,525) the two had taken about the same
-- (LATERAL 74 to 102, the join 81 to 87), and the LATERAL form was chosen to keep to one process.
-- name: CVESummary :one
SELECT COALESCE((SELECT (f.counts->>'published')::bigint FROM sec_feeds f WHERE f.name = 'cvelist'), 0)::bigint AS published,
    COALESCE((SELECT (f.counts->>'with_cpe')::bigint FROM sec_feeds f WHERE f.name = 'nvd'), 0)::bigint AS with_cpe,
    (SELECT count(*) FROM sec_kev kv JOIN sec_cves c ON c.id = kv.cve_id WHERE c.state = 'published')::bigint AS in_kev,
    (SELECT count(*) FROM sec_cves c WHERE c.state = 'published' AND EXISTS (SELECT 1 FROM sec_cpe_matches lm
        JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))::bigint AS linked,
    (SELECT count(*) FROM sec_exploit_levels x JOIN sec_cves c ON c.id = x.cve_id
        WHERE x.level >= 2 AND c.state = 'published')::bigint AS with_exploit;

-- One CVE, published or rejected, with NVD's item, its KEV entry and its EPSS score when there
-- are. The record's own score is NULL when it has none, so is NVD's. The exploit level and its
-- sources come from the one row of sec_exploit_levels (level 0 and no sources: none), so a
-- rebuild between two reads can never show a level with another rebuild's sources.
-- record_pending says the record was not read since the last upgrade (its record_hash is empty).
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
    e.percentile AS epss_percentile,
    c.ssvc_exploitation, c.ssvc_automatable, c.ssvc_technical_impact, c.ssvc_at,
    COALESCE(xl.level, 0)::smallint AS exploit_level,
    COALESCE(to_jsonb(xl.sources), '[]'::jsonb)::jsonb AS exploit_sources,
    (c.record_hash = '')::bool AS record_pending
FROM sec_cves c
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_kev kv ON kv.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
LEFT JOIN sec_exploit_levels xl ON xl.cve_id = c.id
WHERE c.id = @id::text;

-- A CVE's rows of the exploit lists but PoC-in-GitHub (Exploit-DB and Metasploit have some tens
-- for a CVE at most, so it is not paged): the strongest level first, then by source, the newest,
-- the id. published is YYYY-MM-DD, '' when the list gave no date.
-- Measured on 2026-12-14 on the full import (a copy with no NVD, so sec_nvd was read but empty):
-- the most rows of one CVE outside PoC-in-GitHub is 38 (CVE-2006-5911, CVE-2012-1199); the CVE
-- with the most rows of all, CVE-2026-109618 (798 of PoC-in-GitHub, 2 others), and
-- CVE-2021-44228 (481 + 8): CVEByID, CVEExploits, CVEGitHubPoCs (pages 1 and 16) and
-- CountCVEGitHubPoCs each take 0.1 to 2 ms warm under either plan (the first run of a new
-- connection up to 9).
-- name: CVEExploits :many
SELECT x.source, x.source_id, x.level, x.title, x.url, COALESCE(to_char(x.published, 'YYYY-MM-DD'), '')::text AS published, x.details
FROM sec_exploits x
WHERE x.cve_id = @cve_id::text AND x.source <> 'pocgithub'
ORDER BY x.level DESC, x.source, x.published DESC NULLS LAST, x.source_id;

-- A CVE's PoC-in-GitHub repositories by stars, the most first, then by id; a count that is no
-- number, or too large for an int, sorts as none.
-- name: CVEGitHubPoCs :many
SELECT x.source, x.source_id, x.level, x.title, x.url, COALESCE(to_char(x.published, 'YYYY-MM-DD'), '')::text AS published, x.details
FROM sec_exploits x
WHERE x.cve_id = @cve_id::text AND x.source = 'pocgithub'
ORDER BY (CASE WHEN x.details->>'stargazers_count' ~ '^[0-9]{1,9}$' THEN (x.details->>'stargazers_count')::int END) DESC NULLS LAST,
    x.source_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEGitHubPoCs :one
SELECT count(*) FROM sec_exploits x WHERE x.cve_id = @cve_id::text AND x.source = 'pocgithub';

-- When each of the feeds named (a JSON array of names) last ended well; a feed without a row is
-- not returned.
-- name: SecFeedsCheckedAt :many
SELECT f.name, f.checked_at FROM sec_feeds f WHERE f.name IN (SELECT jsonb_array_elements_text(@names::jsonb));

-- A CVE's CPE match rows by source and order, each with the catalogue product that owns its
-- CPE name (same part, vendor and product), if one does. configuration_ord and affected_entry are NULL when the row has
-- none (see CVEConfigurations and the CVE's "affected" rows). pending says the row was not read
-- since the last upgrade, so it may lack its conditions and its entry: a row of the record ('cna',
-- 'adp') whose record_hash is empty, a row of the NVD whose item_hash is empty; no sec_cves or
-- sec_nvd row at all is pending too.
-- name: CVEMatches :many
SELECT m.source, m.part, m.vendor, m.product, m.version, m."update", m.start_including, m.start_excluding,
    m.end_including, m.end_excluding, m.rest, COALESCE(p.key, '')::text AS owner_key, COALESCE(p.name, '')::text AS owner_name,
    m.configuration_ord, m.affected_entry,
    (CASE WHEN m.source = 'nvd' THEN COALESCE(n.item_hash, '') ELSE COALESCE(c.record_hash, '') END = '')::bool AS pending
FROM sec_cpe_matches m
LEFT JOIN product_cpes pc ON pc.cpe_part = m.part AND pc.cpe_vendor = m.vendor AND pc.cpe_product = m.product
LEFT JOIN products p ON p.key = pc.product_key
LEFT JOIN sec_cves c ON c.id = m.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = m.cve_id
WHERE m.cve_id = @cve_id::text
ORDER BY m.source, m.ord
LIMIT @page_limit::int OFFSET @page_offset::int;

-- The stored configurations of one CVE named by a page's match rows: pairs is a JSON array of
-- {"source": "nvd", "ord": 0}. One statement per page, at most a page's worth of pairs.
-- name: CVEConfigurations :many
SELECT c.source, c.configuration_ord, c.configuration
FROM sec_cpe_configurations c
WHERE c.cve_id = @cve_id::text
  AND (c.source, c.configuration_ord) IN (SELECT p.source, p.ord FROM jsonb_to_recordset(@pairs::jsonb) AS p(source text, ord int));

-- name: CountCVEMatches :one
SELECT count(*) FROM sec_cpe_matches m WHERE m.cve_id = @cve_id::text;

-- The CPE names of a CVE the cpe package refused, the first page_limit of them by source and
-- order (a byte order of the source, whatever the database's collation).
-- name: CVERefused :many
SELECT r.source, r.container, r.vulnerable, r.criteria
FROM sec_cpe_refused r
WHERE r.cve_id = @cve_id::text
ORDER BY r.source COLLATE "C", r.ord
LIMIT @page_limit::int;

-- name: CountCVERefused :one
SELECT count(*) FROM sec_cpe_refused r WHERE r.cve_id = @cve_id::text;

-- Every "affected" statement of a CVE record, the publisher's first, then the ADP containers',
-- each in the record's order.
-- counts says whether the row names its CVE (sec_affected_counts, as the names for search read
-- it), and the column named whether the publisher's row has a usable product name. The row's
-- keys are for the lists that read the names, so the caller sets them only when both are true.
-- pending says the record was not read since the last upgrade (its record_hash is empty): the
-- rows are all the record's, and may lack their platforms and changes.
-- name: CVEAffected :many
SELECT a.vendor, a.product, a.default_status, a.version, a.less_than, a.less_than_or_equal, a.version_type, a.status,
    sec_affected_counts(a.status, a.default_status)::bool AS counts, a.named, a.source, a.entry_ord, a.container,
    a.platforms, a.changes, (COALESCE(c.record_hash, '') = '')::bool AS pending
FROM sec_cna_affected a
LEFT JOIN sec_cves c ON c.id = a.cve_id
WHERE a.cve_id = @cve_id::text
ORDER BY (a.source <> 'cna'), a.ord
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountCVEAffected :one
SELECT count(*) FROM sec_cna_affected a WHERE a.cve_id = @cve_id::text;

-- The end-of-life list: one row per endoflife.date product, by name, all of them (about 500; the page
-- filters, sorts and pages them in the browser). A release is end of life on @today when the file
-- flags it or its eol_from is that day or before. Supported: not end of life and (eol_from after @today, or
-- no date and the file marks it maintained); unknown: not end of life, no date, not marked maintained
-- (support is not known, so it is neither supported nor end of life). next_eol is the soonest eol_from
-- after @today among the supported (empty when none has a date).
-- name: ListEOLProducts :many
SELECT p.name, p.label, p.category, p.link,
    (SELECT count(*) FROM sec_eol_releases r WHERE r.name = p.name)::bigint AS releases,
    (SELECT count(*) FROM sec_eol_releases r WHERE r.name = p.name AND NOT r.is_eol
        AND (r.eol_from > @today::date OR (r.eol_from IS NULL AND r.is_maintained)))::bigint AS supported,
    (SELECT count(*) FROM sec_eol_releases r WHERE r.name = p.name AND NOT r.is_eol
        AND r.eol_from IS NULL AND NOT r.is_maintained)::bigint AS unknown,
    COALESCE((SELECT min(r.eol_from) FROM sec_eol_releases r WHERE r.name = p.name AND NOT r.is_eol
        AND r.eol_from > @today::date)::text, '')::text AS next_eol,
    COALESCE((SELECT jsonb_agg(c.part || ':' || c.vendor || ':' || c.product ORDER BY c.part, c.vendor, c.product)
        FROM sec_eol_cpes c WHERE c.name = p.name), '[]'::jsonb)::jsonb AS cpes,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('key', x.key, 'name', x.pname) ORDER BY x.pname, x.key)
        FROM (SELECT DISTINCT pe.product_key AS key, pr.name AS pname FROM sec_product_eol pe
              JOIN products pr ON pr.key = pe.product_key WHERE pe.name = p.name) x), '[]'::jsonb)::jsonb AS products
FROM sec_eol_products p
ORDER BY p.name COLLATE "C";

-- name: EOLProductByName :one
SELECT p.name, p.label, p.category, p.link,
    (SELECT count(*) FROM sec_eol_releases r WHERE r.name = p.name)::bigint AS releases,
    (SELECT count(*) FROM sec_eol_releases r WHERE r.name = p.name AND NOT r.is_eol
        AND (r.eol_from > @today::date OR (r.eol_from IS NULL AND r.is_maintained)))::bigint AS supported,
    (SELECT count(*) FROM sec_eol_releases r WHERE r.name = p.name AND NOT r.is_eol
        AND r.eol_from IS NULL AND NOT r.is_maintained)::bigint AS unknown,
    COALESCE((SELECT min(r.eol_from) FROM sec_eol_releases r WHERE r.name = p.name AND NOT r.is_eol
        AND r.eol_from > @today::date)::text, '')::text AS next_eol,
    COALESCE((SELECT jsonb_agg(c.part || ':' || c.vendor || ':' || c.product ORDER BY c.part, c.vendor, c.product)
        FROM sec_eol_cpes c WHERE c.name = p.name), '[]'::jsonb)::jsonb AS cpes,
    COALESCE((SELECT jsonb_agg(jsonb_build_object('key', x.key, 'name', x.pname) ORDER BY x.pname, x.key)
        FROM (SELECT DISTINCT pe.product_key AS key, pr.name AS pname FROM sec_product_eol pe
              JOIN products pr ON pr.key = pe.product_key WHERE pe.name = p.name) x), '[]'::jsonb)::jsonb AS products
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

-- The end-of-life products that name a CPE name of a catalogue product.

-- name: EntryEOLProducts :many
SELECT p.name, p.label, p.link
FROM sec_product_eol pe JOIN sec_eol_products p ON p.name = pe.name
WHERE pe.product_key = @product_key::text
ORDER BY p.name COLLATE "C";

-- name: ProductExists :one
SELECT EXISTS (SELECT 1 FROM products WHERE key = @product_key::text);
