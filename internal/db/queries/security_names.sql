-- The names for search (docs/superpowers/specs/2026-12-11-security-name-search-design.md): the
-- vendor and product names of the published CVEs, from the publishers' statements
-- (sec_cna_affected) and the CPE matches (sec_cpe_matches), grouped by the keys of
-- internal/security/namekey. sec_cve_names holds one row per (name, CVE), sec_names one per name
-- with a product, sec_vendors one per vendor; the list and the search read them. The build
-- (internal/store/security_names.go) rebuilds them all in one transaction.
--
-- The rows that count: a publisher's row unless it is marked unaffected (status 'unaffected',
-- or no status and default_status 'unaffected': the SQL function sec_affected_counts of
-- migration 0025, the only place that rule is written), and every CPE row; of published CVEs
-- only. A publisher's row is read only when named (migration 0030): a row stored only for its
-- entry's CPE names names nothing.

-- name: SecVendorSpellingsInUse :many
SELECT vendor FROM sec_cna_affected
WHERE named AND sec_affected_counts(status, default_status)
UNION
SELECT vendor FROM sec_cpe_matches;

-- name: SecProductSpellingsInUse :many
SELECT product FROM sec_cna_affected
WHERE named AND sec_affected_counts(status, default_status)
UNION
SELECT product FROM sec_cpe_matches;

-- name: DeleteSecVendorSpellings :exec
DELETE FROM sec_vendor_spellings;

-- name: DeleteSecProductSpellings :exec
DELETE FROM sec_product_spellings;

-- The rows come as a JSON array, the keys made in Go (namekey).
-- name: InsertSecVendorSpellings :exec
INSERT INTO sec_vendor_spellings (vendor, vendor_key, vendor_words)
SELECT u.vendor, u.vendor_key, u.vendor_words
FROM jsonb_to_recordset(@rows::jsonb) AS u (vendor text, vendor_key text, vendor_words text);

-- name: InsertSecProductSpellings :exec
INSERT INTO sec_product_spellings (product, product_key)
SELECT u.product, u.product_key
FROM jsonb_to_recordset(@rows::jsonb) AS u (product text, product_key text);

-- name: DeleteSecCVENames :exec
DELETE FROM sec_cve_names;

-- One row per distinct (vendor key, product key, CVE) of the rows that count; a row whose two
-- keys are both empty names nothing. A CPE row whose CVE is not in sec_cves gives no pair. The
-- spellings too long for an index are not in the spelling tables; max_key_bytes (the store's
-- secNameKeyMaxBytes) also leaves out a pair of a CVE id longer than the CVE schema allows.
-- name: InsertSecCVENames :execrows
INSERT INTO sec_cve_names (vendor_key, product_key, cve_id)
SELECT DISTINCT vs.vendor_key, ps.product_key, r.cve_id
FROM (
    SELECT a.cve_id, a.vendor, a.product FROM sec_cna_affected a
    WHERE a.named AND sec_affected_counts(a.status, a.default_status)
    UNION ALL
    SELECT m.cve_id, m.vendor, m.product FROM sec_cpe_matches m
) r
JOIN sec_cves c ON c.id = r.cve_id AND c.state = 'published'
JOIN sec_vendor_spellings vs ON vs.vendor = r.vendor
JOIN sec_product_spellings ps ON ps.product = r.product
WHERE (vs.vendor_key <> '' OR ps.product_key <> '')
  AND octet_length(vs.vendor_key) + octet_length(ps.product_key) + octet_length(r.cve_id) <= @max_key_bytes::int;

-- name: DeleteSecVendors :exec
DELETE FROM sec_vendors;

-- One row per vendor key but the empty one, with its distinct CVEs. The spelling shown: among
-- the publishers' spellings of the key (src 0), the one most distinct CVEs use; when no
-- publisher spelling has the key, among the CPE spellings (src 1); equal counts by byte order.
-- name: InsertSecVendors :execrows
WITH uses AS (
    SELECT r.src, r.vendor, count(DISTINCT r.cve_id) AS cves
    FROM (
        SELECT 0 AS src, a.cve_id, a.vendor FROM sec_cna_affected a
        WHERE a.named AND sec_affected_counts(a.status, a.default_status)
        UNION ALL
        SELECT 1, m.cve_id, m.vendor FROM sec_cpe_matches m
    ) r
    JOIN sec_cves c ON c.id = r.cve_id AND c.state = 'published'
    GROUP BY r.src, r.vendor
), shown AS (
    SELECT DISTINCT ON (vs.vendor_key) vs.vendor_key, u.vendor
    FROM uses u JOIN sec_vendor_spellings vs ON vs.vendor = u.vendor
    WHERE vs.vendor_key <> ''
    ORDER BY vs.vendor_key, u.src, u.cves DESC, u.vendor COLLATE "C"
)
INSERT INTO sec_vendors (vendor_key, vendor, cves)
SELECT n.vendor_key, s.vendor, count(DISTINCT n.cve_id)
FROM sec_cve_names n JOIN shown s ON s.vendor_key = n.vendor_key
GROUP BY n.vendor_key, s.vendor;

-- name: DeleteSecNames :exec
DELETE FROM sec_names;

-- One row per (vendor key, product key) with a product. The product shown follows the vendors'
-- rule within the name. The vendor shown is sec_vendors' (read after it is filled); the empty
-- vendor key has no row there, so its names keep vendor '' and search the product key.
-- name: InsertSecNames :execrows
WITH uses AS (
    SELECT r.src, vs.vendor_key, r.product, count(DISTINCT r.cve_id) AS cves
    FROM (
        SELECT 0 AS src, a.cve_id, a.vendor, a.product FROM sec_cna_affected a
        WHERE a.named AND sec_affected_counts(a.status, a.default_status)
        UNION ALL
        SELECT 1, m.cve_id, m.vendor, m.product FROM sec_cpe_matches m
    ) r
    JOIN sec_cves c ON c.id = r.cve_id AND c.state = 'published'
    JOIN sec_vendor_spellings vs ON vs.vendor = r.vendor
    GROUP BY r.src, vs.vendor_key, r.product
), keyed AS (
    SELECT u.src, u.vendor_key, ps.product_key, u.product, u.cves
    FROM uses u JOIN sec_product_spellings ps ON ps.product = u.product
    WHERE ps.product_key <> ''
), shown AS (
    SELECT DISTINCT ON (k.vendor_key, k.product_key) k.vendor_key, k.product_key, k.product
    FROM keyed k
    ORDER BY k.vendor_key, k.product_key, k.src, k.cves DESC, k.product COLLATE "C"
), sources AS (
    SELECT k.vendor_key, k.product_key, bool_or(k.src = 1) AS has_cpe, bool_or(k.src = 0) AS has_publisher
    FROM keyed k
    GROUP BY k.vendor_key, k.product_key
), counted AS (
    SELECT n.vendor_key, n.product_key, count(*) AS cves
    FROM sec_cve_names n
    WHERE n.product_key <> ''
    GROUP BY n.vendor_key, n.product_key
)
INSERT INTO sec_names (vendor_key, product_key, vendor, product, search, cves, has_cpe, has_publisher)
SELECT n.vendor_key, n.product_key, COALESCE(v.vendor, ''), s.product,
       btrim(COALESCE(vs.vendor_words, '') || ' ' || n.product_key), n.cves, src.has_cpe, src.has_publisher
FROM counted n
JOIN shown s ON s.vendor_key = n.vendor_key AND s.product_key = n.product_key
JOIN sources src ON src.vendor_key = n.vendor_key AND src.product_key = n.product_key
LEFT JOIN sec_vendors v ON v.vendor_key = n.vendor_key
LEFT JOIN sec_vendor_spellings vs ON vs.vendor = v.vendor;

-- The one row of the last build, replaced by the next; rule is the namekey.Version it used.
-- name: SaveSecNamesBuild :exec
INSERT INTO sec_names_build (one, cvelist_version, nvd_version, built_at, counts, rule)
VALUES (TRUE, @cvelist_version, @nvd_version, @built_at, @counts, @rule)
ON CONFLICT (one) DO UPDATE SET cvelist_version = EXCLUDED.cvelist_version, nvd_version = EXCLUDED.nvd_version,
    built_at = EXCLUDED.built_at, counts = EXCLUDED.counts, rule = EXCLUDED.rule;

-- name: SecNamesBuild :one
SELECT cvelist_version, nvd_version, built_at, counts, rule FROM sec_names_build;

-- Whether the names were ever built (since the last restore): the pages say so when not.
-- name: SecNamesBuilt :one
SELECT EXISTS (SELECT 1 FROM sec_names_build);

-- The suggestions of the "Vendor or product" field (store.SearchSecNames): four statements, as a
-- statement the driver keeps prepared runs under a generic plan, so the similarity test a key
-- under three characters must not run is left out by a statement of its own, never by a flag.
-- The thresholds of % and <% are set by the caller's transaction (set_config).
--
-- Measured on 2026-12-11 on the built tables (55,719 vendors, 206,163 names; the machine and the
-- way as for the list statements below), in a transaction with the store's thresholds, median of
-- five runs in ms (no run before them), custom plan / generic plan. Under the generic plan every statement reads
-- its trigram index (Bitmap Index Scan on sec_vendors_key_trgm, on sec_names_search_trgm):
--   SearchSecVendors: microsft 0.8 / 0.6, fortin 0.7 / 0.5, soft 1.3 / 1.2, server 1.4 / 2.3,
--     openshh 1.2 / 0.9, windws server 1.1 / 1.0, a 300-character text 2.0 / 1.3
--   SearchSecVendorsShort: a 4.0 / 16.5, ne 3.3 / 16.4; with the exact key first (the same copy, a
--     later run, median of five): a 6.1 / 19.9, ne 3.4 / 17.0, hp 3.0 / 16.0, f5 2.8 / 15.8
--   SearchSecProducts: microsft 41.7 / 39.6, fortin 15.5 / 15.1, soft 26.0 / 25.2, server 47.8 / 44.5,
--     openshh 19.4 / 20.7, windws server 61.0 / 60.7, fortinet fortios 8.1 / 7.8, 300 characters 27.3 / 25.0
--   SearchSecProductsShort: a 21.4 / 150.2, ne 15.2 / 143.6, % 11.7 / 135.2
-- Through GET /api/vulnerabilities/names (both groups, median of five): 12 to 71 ms; ne 165 ms
-- and % 152 ms, once the driver's prepared statements had turned to generic plans.
--
-- Since then SearchSecVendors and SearchSecProducts read each of their two tests as a set of
-- its own (UNION) and run under generic plans (store.SearchSecNames). Measured on 2026-12-11 on
-- the same copy and laptop (Docker Postgres 18, Apple M3 Pro, busy), each statement PREPAREd,
-- three runs, median ms, custom / generic plan; every generic plan reads only the trigram
-- indexes, one bitmap index scan per set:
--   SearchSecVendors: server 1 / 1, microsft 1 / 1, fortin 1 / 1, openshh 1 / 1, windws server
--     1 / 1; the key of "server" and 1,000 two-letter tokens (2,006 characters) 4,739 / 11, and
--     of 200 tokens 856 / 2: the custom plan reads the whole table, and so did the OR form's
--     (4,743 / 11)
--   SearchSecProducts: server 60 / 68, microsft 33 / 28, soft 60 / 58, openshh 17 / 15, windws
--     server 48 / 49, fortinet fortios 7 / 9, fortin 15 / 15; "server" and 1,000 tokens 43 / 34
--     (the OR form 2,617 / 35), 1,000 times "ab" 48 / 45; a text without a trigram, 2,000
--     times "%" 894 / 206 (the OR form 855 / 2,623) and "!!!" 150 / 158: no trigram to look up,
--     the generic plan reads the whole index
-- The rows were those of the OR form for all of them and for the 25 example searches.
-- Through the API (5 runs, median): server 67, microsft 31, windws server 51, openshh 19, fortin
-- 17, fortinet fortios 10, a 25, ne 119; "server" and 1,000 tokens 51, the vendor key of 2,006
-- characters 35, 2,000 times "%" 218, "!!!" 164.

-- A vendor whose key contains k or is similar to it; the exact key first. A key holds letters and
-- digits only, so k needs no LIKE escaping. The two tests are two sets, each read from
-- sec_vendors_key_trgm, joined by UNION (a vendor in both comes once); the caller runs it under a
-- generic plan (store.SearchSecNames says why).
-- name: SearchSecVendors :many
SELECT v.vendor_key, v.vendor, v.cves FROM (
    SELECT vendor_key, vendor, cves FROM sec_vendors WHERE vendor_key LIKE '%' || @k::text || '%'
    UNION
    SELECT vendor_key, vendor, cves FROM sec_vendors WHERE vendor_key % @k::text
) v
ORDER BY v.vendor_key = @k::text DESC, v.cves DESC, v.vendor_key
LIMIT 10;

-- A key of one or two characters: containing only (at the threshold of 0.3 a text of three
-- trigrams is similar to no key that does not contain it: they share at most one); the exact
-- key first, as above, so "hp", "f5" and "ge" are not buried under the bigger vendors that
-- contain them.
-- name: SearchSecVendorsShort :many
SELECT vendor_key, vendor, cves FROM sec_vendors
WHERE vendor_key LIKE '%' || @k::text || '%'
ORDER BY vendor_key = @k::text DESC, cves DESC, vendor_key
LIMIT 10;

-- A name whose search text contains the product key (pattern: the whole key with \, % and _
-- escaped) or holds a word similar to it (q: the key's first words, store.secNamesRankWords): two
-- sets, each read from sec_names_search_trgm, joined by UNION (a name in both comes once); the
-- caller runs it under a generic plan (store.SearchSecNames says why). Ordered by the edit
-- distance of the typed words, each distinct word once: for each the nearest word of the name, a
-- word that begins with the typed word counting zero; left(..., 64) keeps levenshtein inside its
-- 255-character limit.
-- name: SearchSecProducts :many
SELECT n.vendor_key, n.vendor, n.product_key, n.product, n.cves FROM (
    SELECT vendor_key, vendor, product_key, product, cves, search FROM sec_names
    WHERE search LIKE '%' || @pattern::text || '%' ESCAPE '\'
    UNION
    SELECT vendor_key, vendor, product_key, product, cves, search FROM sec_names
    WHERE @q::text <% search
) n
ORDER BY (SELECT sum(d) FROM (
            SELECT (SELECT min(CASE WHEN left(sw, length(qw)) = qw THEN 0
                               ELSE levenshtein(left(qw, 64), left(sw, 64)) END)
                    FROM unnest(string_to_array(n.search, ' ')) AS sw) AS d
            FROM (SELECT DISTINCT unnest(string_to_array(@q::text, ' ')) AS qw) w) x),
         n.cves DESC, n.vendor_key, n.product_key
LIMIT 10;

-- A key of one or two characters: containing only.
-- name: SearchSecProductsShort :many
SELECT n.vendor_key, n.vendor, n.product_key, n.product, n.cves FROM sec_names n
WHERE n.search LIKE '%' || @pattern::text || '%' ESCAPE '\'
ORDER BY n.cves DESC, n.vendor_key, n.product_key
LIMIT 10;

-- The vulnerabilities list filtered by names (store.CVEs; the header of security.sql says why
-- each driving filter has statements of its own): the CVEs of one or more vendors, or of one
-- vendor's product, read from sec_cve_names by its key and then joined to sec_cves by id. The
-- other filters and both sorts are plain conditions over that set, as in ListCVEsOfProduct.
-- c.state = 'published' stays: between an import that rejects a CVE and the end of the next
-- build, the pairs still hold it. KEEP IN STEP with the list statements of security.sql.
--
-- The vendors come as a JSON array of keys: a text[] parameter would make sqlc use lib/pq,
-- which this module does not use. Measured on the copy database under a generic plan,
-- 2026-12-11: "= ANY(ARRAY(SELECT ...))" read the pairs' key for microsoft in 49 ms and for the
-- three largest vendors in 71 ms; "IN (SELECT ...)" took 52 ms and 116 ms.
--
-- Measured on 2026-12-11 on the built tables (the copy database: the CVE list and NVD of that day,
-- 425,524 published CVEs, 1,479,990 pairs; a laptop's Docker Postgres 18 with fsync off and
-- shared_buffers 128 MB, the laptop busy), each statement PREPAREd and EXECUTEd five times (no
-- run before them), median ms: the custom plan (plan_cache_mode auto) / the generic plan
-- (force_generic_plan, the worst case); list, then count. The copy holds no EPSS: the runs held
-- one made-up score per published CVE in sec_epss, in a transaction rolled back after. The
-- generic plans of the vendor statements are estimated past jit_above_cost: 144 to 385 ms of
-- each is JIT.
--
-- The plan the service runs (checked on the same copy, 2026-12-11: each statement PREPAREd,
-- executed nine times under plan_cache_mode auto, the tenth under EXPLAIN ANALYZE; with and
-- without the made-up EPSS scores): the vendors statements stay on custom plans, plain and with
-- linked, for one vendor and for the three: Postgres keeps a custom plan while the generic one
-- costs more (custom: count 14,150, list 21,069 to 22,393; with linked 858,575 and 859,830 to
-- 860,560; generic: 933,336 to 933,352). So the custom figures are the ones the page sees for
-- them; a custom plan is JIT-compiled only with linked (71 to 198 ms in those tenth runs). The
-- name statements were on a generic plan at that tenth run, costed as their custom plans (count
-- 333, list 346 to 349) and never JIT-compiled; their two figures above are alike.
--   linux (24,553 CVEs) 135 / 339, 46 / 222; microsoft (20,499) 193 / 386, 104 / 323; linux +
--     microsoft + google (63,012) 660 / 847, 83 / 605, their last page (OFFSET 63,000) 679 / 933
--   with kev: linux 52 / 249, 55 / 214; microsoft 85 / 271, 76 / 227; the three 308 / 509, 289 / 476
--   severity=critical: linux 80 / 282, 76 / 235; microsoft 134 / 318, 109 / 266; the three
--     511 / 1,623, 1,043 / 574
--   linked: linux 335 / 355, 238 / 307; microsoft 473 / 471, 312 / 410; the three 1,228 / 1,675,
--     984 / 1,100
--   q=CVE-2026: linux 55 / 274, 36 / 237; microsoft 67 / 311, 57 / 256; the three 222 / 575, 92 / 454
--   sort=epss: linux 153 / 339; microsoft 227 / 426; the three 940 / 995
--   product=microsoft-sharepoint: linux 43 / 271, 43 / 208; microsoft 82 / 287, 75 / 280; the three
--     237 / 463, 234 / 423
--   the name (linux, linux kernel) (24,505): 79 / 78, 26 / 53; with kev 37 / 37, 39 / 37; critical
--     52 / 54, 49 / 51; linked 119 / 128, 114 / 110; q=CVE-2026 40 / 51, 14 / 51; sort=epss 77 / 79;
--     product=gitlab 36 / 36, 36 / 37
--   the names (fortinet, fortios) (295), ('', android) (2,442), (microsoft, sharepoint server) (713):
--     every combination above under 15 ms in both plans
-- The generic plans check a catalogue product through a hashed sub-plan, run once, and "of
-- catalogue products" through a sub-plan per CVE of the set. Over a second, all with the three
-- largest vendors together: with linked and with severity=critical (the medians above), sorted by
-- EPSS (slowest runs 2,165 / 1,215 ms), the plain list (slowest generic run 1,090 ms) and its last
-- page (1,155 ms). Through the API (one page: summary, list and count; sec_epss without rows) the
-- three with linked took 2.1 to 3.4 s, the three with severity=critical 1.1 to 1.7 s, and
-- microsoft with linked 0.9 to 2.2 s.

-- name: ListCVEsOfVendors :many
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id) AS kev,
    e.score AS epss
FROM (SELECT DISTINCT cn.cve_id FROM sec_cve_names cn
      WHERE cn.vendor_key = ANY(ARRAY(SELECT jsonb_array_elements_text(@vendors::jsonb)))) d
JOIN sec_cves c ON c.id = d.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
WHERE c.state = 'published'
  AND (@product::text = '' OR EXISTS (SELECT 1 FROM sec_product_cves pv WHERE pv.product_key = @product::text AND pv.cve_id = c.id))
  AND (@q::text = '' OR c.id LIKE @q::text || '%')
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

-- name: CountCVEsOfVendors :one
SELECT count(*)
FROM (SELECT DISTINCT cn.cve_id FROM sec_cve_names cn
      WHERE cn.vendor_key = ANY(ARRAY(SELECT jsonb_array_elements_text(@vendors::jsonb)))) d
JOIN sec_cves c ON c.id = d.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE c.state = 'published'
  AND (@product::text = '' OR EXISTS (SELECT 1 FROM sec_product_cves pv WHERE pv.product_key = @product::text AND pv.cve_id = c.id))
  AND (@q::text = '' OR c.id LIKE @q::text || '%')
  AND (NOT @kev::bool OR EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id))
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))
  AND (@exploit::int = 0 OR EXISTS (SELECT 1 FROM sec_exploit_levels x WHERE x.cve_id = c.id AND x.level >= @exploit::int));

-- A vendor's product; the empty vendor key is the names without a vendor. The key holds each CVE of a
-- (vendor, product) once, so no DISTINCT is needed.
-- name: ListCVEsOfName :many
SELECT c.id, c.published_at, c.title, c.summary,
    COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity)::text AS severity,
    COALESCE(n.cvss_score, c.cvss_score) AS score,
    (CASE WHEN n.cvss_score IS NOT NULL THEN 'nvd' ELSE c.cvss_source END)::text AS score_source,
    EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id) AS kev,
    e.score AS epss
FROM sec_cve_names cn
JOIN sec_cves c ON c.id = cn.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
LEFT JOIN sec_epss e ON e.cve_id = c.id
WHERE cn.vendor_key = @vendor::text AND cn.product_key = @vproduct::text AND c.state = 'published'
  AND (@product::text = '' OR EXISTS (SELECT 1 FROM sec_product_cves pv WHERE pv.product_key = @product::text AND pv.cve_id = c.id))
  AND (@q::text = '' OR c.id LIKE @q::text || '%')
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

-- name: CountCVEsOfName :one
SELECT count(*)
FROM sec_cve_names cn
JOIN sec_cves c ON c.id = cn.cve_id
LEFT JOIN sec_nvd n ON n.cve_id = c.id
WHERE cn.vendor_key = @vendor::text AND cn.product_key = @vproduct::text AND c.state = 'published'
  AND (@product::text = '' OR EXISTS (SELECT 1 FROM sec_product_cves pv WHERE pv.product_key = @product::text AND pv.cve_id = c.id))
  AND (@q::text = '' OR c.id LIKE @q::text || '%')
  AND (NOT @kev::bool OR EXISTS (SELECT 1 FROM sec_kev k WHERE k.cve_id = c.id))
  AND (@severity::text = '' OR (@severity::text = 'unscored' AND n.cvss_score IS NULL AND c.cvss_score IS NULL)
      OR COALESCE(NULLIF(n.cvss_severity, ''), c.cvss_severity) = @severity::text)
  AND (NOT @linked::bool OR EXISTS (SELECT 1 FROM sec_cpe_matches lm
      JOIN product_cpes pc ON pc.cpe_part = lm.part AND pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id))
  AND (@exploit::int = 0 OR EXISTS (SELECT 1 FROM sec_exploit_levels x WHERE x.cve_id = c.id AND x.level >= @exploit::int));

-- The shown spellings of the list's name filters (store.FilterNames): the vendors of a JSON
-- array of keys, and one name. A key with no row has none.
-- name: SecVendorLabels :many
SELECT vendor_key, vendor FROM sec_vendors WHERE vendor_key IN (SELECT jsonb_array_elements_text(@keys::jsonb));

-- name: SecNameLabel :one
SELECT vendor, product FROM sec_names WHERE vendor_key = @vendor_key::text AND product_key = @product_key::text;
