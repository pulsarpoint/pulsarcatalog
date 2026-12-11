-- The names for search (docs/superpowers/specs/2026-12-11-security-name-search-design.md): the
-- vendor and product names of the published CVEs, from the publishers' statements
-- (sec_cna_affected) and the CPE matches (sec_cpe_matches), grouped by the keys of
-- internal/security/namekey. sec_cve_names holds one row per (name, CVE), sec_names one per name
-- with a product, sec_vendors one per vendor; the list and the search read them. The build
-- (internal/store/security_names.go) rebuilds them all in one transaction.
--
-- The rows that count: a publisher's row unless it is marked unaffected (status 'unaffected',
-- or no status and default_status 'unaffected'), and every CPE row; of published CVEs only. The
-- statements below that read the two lists repeat that test; keep them alike.

-- name: SecVendorSpellingsInUse :many
SELECT vendor FROM sec_cna_affected
WHERE NOT (status = 'unaffected' OR (status = '' AND default_status = 'unaffected'))
UNION
SELECT vendor FROM sec_cpe_matches;

-- name: SecProductSpellingsInUse :many
SELECT product FROM sec_cna_affected
WHERE NOT (status = 'unaffected' OR (status = '' AND default_status = 'unaffected'))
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
-- keys are both empty names nothing. A CPE row whose CVE is not in sec_cves gives no pair.
-- name: InsertSecCVENames :execrows
INSERT INTO sec_cve_names (vendor_key, product_key, cve_id)
SELECT DISTINCT vs.vendor_key, ps.product_key, r.cve_id
FROM (
    SELECT a.cve_id, a.vendor, a.product FROM sec_cna_affected a
    WHERE NOT (a.status = 'unaffected' OR (a.status = '' AND a.default_status = 'unaffected'))
    UNION ALL
    SELECT m.cve_id, m.vendor, m.product FROM sec_cpe_matches m
) r
JOIN sec_cves c ON c.id = r.cve_id AND c.state = 'published'
JOIN sec_vendor_spellings vs ON vs.vendor = r.vendor
JOIN sec_product_spellings ps ON ps.product = r.product
WHERE vs.vendor_key <> '' OR ps.product_key <> '';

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
        WHERE NOT (a.status = 'unaffected' OR (a.status = '' AND a.default_status = 'unaffected'))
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
        WHERE NOT (a.status = 'unaffected' OR (a.status = '' AND a.default_status = 'unaffected'))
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

-- The one row of the last build, replaced by the next.
-- name: SaveSecNamesBuild :exec
INSERT INTO sec_names_build (one, cvelist_version, nvd_version, built_at, counts)
VALUES (TRUE, @cvelist_version, @nvd_version, @built_at, @counts)
ON CONFLICT (one) DO UPDATE SET cvelist_version = EXCLUDED.cvelist_version, nvd_version = EXCLUDED.nvd_version,
    built_at = EXCLUDED.built_at, counts = EXCLUDED.counts;

-- name: SecNamesBuild :one
SELECT cvelist_version, nvd_version, built_at, counts FROM sec_names_build;

-- The suggestions of the "Vendor or product" field (store.SearchSecNames): four statements, as a
-- statement the driver keeps prepared runs under a generic plan, so the similarity test a key
-- under three characters must not run is left out by a statement of its own, never by a flag.
-- The thresholds of % and <% are set by the caller's transaction (set_config).

-- A vendor whose key contains k or is similar to it; the exact key first. A key holds letters and
-- digits only, so k needs no LIKE escaping.
-- name: SearchSecVendors :many
SELECT vendor_key, vendor, cves FROM sec_vendors
WHERE vendor_key LIKE '%' || @k::text || '%' OR vendor_key % @k::text
ORDER BY vendor_key = @k::text DESC, cves DESC, vendor_key
LIMIT 10;

-- A key of one or two characters: containing only.
-- name: SearchSecVendorsShort :many
SELECT vendor_key, vendor, cves FROM sec_vendors
WHERE vendor_key LIKE '%' || @k::text || '%'
ORDER BY cves DESC, vendor_key
LIMIT 10;

-- A name whose search text contains the product key (pattern: the key with \, % and _ escaped)
-- or holds a word similar to it (q: the key). Ordered by the edit distance of the typed words:
-- for each the nearest word of the name, a word that begins with the typed word counting zero;
-- left(..., 64) keeps levenshtein inside its 255-character limit.
-- name: SearchSecProducts :many
SELECT n.vendor_key, n.vendor, n.product_key, n.product, n.cves FROM sec_names n
WHERE n.search LIKE '%' || @pattern::text || '%' ESCAPE '\' OR @q::text <% n.search
ORDER BY (SELECT sum(d) FROM (
            SELECT (SELECT min(CASE WHEN left(sw, length(qw)) = qw THEN 0
                               ELSE levenshtein(left(qw, 64), left(sw, 64)) END)
                    FROM unnest(string_to_array(n.search, ' ')) AS sw) AS d
            FROM unnest(string_to_array(@q::text, ' ')) AS qw) x),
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
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'))
ORDER BY CASE WHEN @sort::text = 'epss' THEN e.score END DESC NULLS LAST,
    CASE WHEN @sort::text = 'epss' THEN e.cve_id END, c.published_at DESC, c.id DESC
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
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'));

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
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'))
ORDER BY CASE WHEN @sort::text = 'epss' THEN e.score END DESC NULLS LAST,
    CASE WHEN @sort::text = 'epss' THEN e.cve_id END, c.published_at DESC, c.id DESC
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
      JOIN product_cpes pc ON pc.cpe_vendor = lm.vendor AND pc.cpe_product = lm.product WHERE lm.cve_id = c.id AND lm.part = 'a'));

-- The shown spellings of the list's name filters (store.FilterNames): the vendors of a JSON
-- array of keys, and one name. A key with no row has none.
-- name: SecVendorLabels :many
SELECT vendor_key, vendor FROM sec_vendors WHERE vendor_key IN (SELECT jsonb_array_elements_text(@keys::jsonb));

-- name: SecNameLabel :one
SELECT vendor, product FROM sec_names WHERE vendor_key = @vendor_key::text AND product_key = @product_key::text;
