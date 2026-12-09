-- The Providers pages. They read the registry's provider records: source_records of source
-- 'registry' and kind 'provider', whose document is registry.Provider ({"document": the
-- provider document without its address ranges, "ranges": a summary per service}), and the
-- stored address ranges (provider_ranges, queries/ranges.sql). These queries and
-- internal/store/providers.go are the only readers of that data for the pages: when
-- PulsarCatalog has provider tables of its own, only they are re-pointed.
--
-- A rule is an item of a service's evidence lists other than the address ranges (asns,
-- dns_rules, http_rules, ptr_rules, certificate_identities, envfrom_rules, banner_rules,
-- probe_rules) whose status is not 'removed'; removed_rule_count counts the removed ones. The
-- paths are lax, so a list a document leaves out or writes as null is empty; only objects (and,
-- for names, strings) are taken.
--
-- Active address ranges are the stored ranges whose status is 'active', on every page (the
-- record's summary, which counts every range not removed, is read by no page); missing_ranges
-- are those whose status is 'missing'; feeds are the collectors of the active ones. A provider's
-- counts are all its stored ranges; a service's are the ranges under its key, counted on the
-- first service of a key the document lists twice.
--
-- Counts are jsonb_array_length of jsonb_path_query_array, never count(*) over jsonb_path_query:
-- the planner takes a set-returning function for 1000 rows (jsonb_array_elements: 100), and with
-- jsonb_path_query the services list was costed so high that JIT compiled it on every request
-- (measured: 359 ms of JIT in a 15 ms query on the 185 providers; see
-- internal/store/providers_measure_test.go).
--
-- KEEP IN STEP: the CTE "p" of ListProviders, CountProviders and ProviderTotals, and the CTE
-- "s" of ListProviderServices and CountProviderServices, must be edited together, and so must
-- the WHERE clauses of each list and its count. sqlc cannot share a SQL fragment between two
-- queries; if they differ, a list's rows, its total and the KPIs disagree.

-- name: ListProviders :many
WITH p AS (
    SELECT sr.key AS slug, sr.document AS doc,
        COALESCE(sr.document #>> '{document,display_name}', '')::text AS display_name,
        COALESCE(sr.document #>> '{document,category}', '')::text AS category,
        COALESCE(sr.document #>> '{document,country}', '')::text AS country,
        jsonb_array_length(jsonb_path_query_array(sr.document, 'lax $.document.services[*] ? (@.type() == "object")'))::int AS service_count,
        jsonb_array_length(jsonb_path_query_array(sr.document, 'lax $.document.services[*].evidence.keyvalue() ? (@.key == "asns" || @.key == "dns_rules" || @.key == "http_rules" || @.key == "ptr_rules" || @.key == "certificate_identities" || @.key == "envfrom_rules" || @.key == "banner_rules" || @.key == "probe_rules").value[*] ? (@.type() == "object" && !(@.status == "removed"))'))::int AS rule_count,
        jsonb_array_length(jsonb_path_query_array(sr.document, 'lax $.document.services[*].evidence.keyvalue() ? (@.key == "asns" || @.key == "dns_rules" || @.key == "http_rules" || @.key == "ptr_rules" || @.key == "certificate_identities" || @.key == "envfrom_rules" || @.key == "banner_rules" || @.key == "probe_rules").value[*] ? (@.type() == "object" && @.status == "removed")'))::int AS removed_rule_count,
        COALESCE(rc.active, 0)::int AS active_ranges, COALESCE(rc.missing, 0)::int AS missing_ranges,
        COALESCE(rc.feeds, '[]'::jsonb)::jsonb AS feeds
    FROM source_records sr LEFT JOIN (
        SELECT r.provider, count(*) FILTER (WHERE r.status = 'active') AS active, count(*) FILTER (WHERE r.status = 'missing') AS missing,
            jsonb_agg(DISTINCT r.collector COLLATE "C" ORDER BY r.collector COLLATE "C") FILTER (WHERE r.status = 'active' AND r.collector <> '') AS feeds
        FROM provider_ranges r GROUP BY r.provider
    ) rc ON rc.provider = sr.key
    WHERE sr.source = 'registry' AND sr.kind = 'provider'
)
SELECT p.slug, p.display_name, p.category, p.country, p.service_count, p.rule_count, p.removed_rule_count, p.active_ranges,
    p.missing_ranges, p.feeds,
    v.key AS vendor_key
FROM p LEFT JOIN vendors v ON v.key = p.slug
WHERE (@search::text = '' OR strpos(lower(p.display_name), lower(@search::text)) > 0 OR strpos(lower(p.slug), lower(@search::text)) > 0
       OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(jsonb_path_query_array(p.doc,
                      'lax $.document.aliases[*] ? (@.type() == "string")')) a WHERE strpos(lower(a), lower(@search::text)) > 0)
       OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(jsonb_path_query_array(p.doc,
                      'lax $.document.provider_keys[*] ? (@.type() == "string")')) k WHERE strpos(lower(k), lower(@search::text)) > 0))
  AND (@category::text = '' OR p.category = @category::text)
  AND (@has_ranges::text = '' OR (p.active_ranges > 0) = (@has_ranges::text = '1'))
ORDER BY
    CASE WHEN @sort::text = 'services' THEN p.service_count END DESC,
    CASE WHEN @sort::text = 'rules' THEN p.rule_count END DESC,
    CASE WHEN @sort::text = 'ranges' THEN p.active_ranges END DESC,
    lower(p.display_name) COLLATE "C", p.slug COLLATE "C"
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountProviders :one
WITH p AS (
    SELECT sr.key AS slug, sr.document AS doc,
        COALESCE(sr.document #>> '{document,display_name}', '')::text AS display_name,
        COALESCE(sr.document #>> '{document,category}', '')::text AS category,
        COALESCE(sr.document #>> '{document,country}', '')::text AS country,
        jsonb_array_length(jsonb_path_query_array(sr.document, 'lax $.document.services[*] ? (@.type() == "object")'))::int AS service_count,
        jsonb_array_length(jsonb_path_query_array(sr.document, 'lax $.document.services[*].evidence.keyvalue() ? (@.key == "asns" || @.key == "dns_rules" || @.key == "http_rules" || @.key == "ptr_rules" || @.key == "certificate_identities" || @.key == "envfrom_rules" || @.key == "banner_rules" || @.key == "probe_rules").value[*] ? (@.type() == "object" && !(@.status == "removed"))'))::int AS rule_count,
        jsonb_array_length(jsonb_path_query_array(sr.document, 'lax $.document.services[*].evidence.keyvalue() ? (@.key == "asns" || @.key == "dns_rules" || @.key == "http_rules" || @.key == "ptr_rules" || @.key == "certificate_identities" || @.key == "envfrom_rules" || @.key == "banner_rules" || @.key == "probe_rules").value[*] ? (@.type() == "object" && @.status == "removed")'))::int AS removed_rule_count,
        COALESCE(rc.active, 0)::int AS active_ranges, COALESCE(rc.missing, 0)::int AS missing_ranges,
        COALESCE(rc.feeds, '[]'::jsonb)::jsonb AS feeds
    FROM source_records sr LEFT JOIN (
        SELECT r.provider, count(*) FILTER (WHERE r.status = 'active') AS active, count(*) FILTER (WHERE r.status = 'missing') AS missing,
            jsonb_agg(DISTINCT r.collector COLLATE "C" ORDER BY r.collector COLLATE "C") FILTER (WHERE r.status = 'active' AND r.collector <> '') AS feeds
        FROM provider_ranges r GROUP BY r.provider
    ) rc ON rc.provider = sr.key
    WHERE sr.source = 'registry' AND sr.kind = 'provider'
)
SELECT count(*) FROM p
WHERE (@search::text = '' OR strpos(lower(p.display_name), lower(@search::text)) > 0 OR strpos(lower(p.slug), lower(@search::text)) > 0
       OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(jsonb_path_query_array(p.doc,
                      'lax $.document.aliases[*] ? (@.type() == "string")')) a WHERE strpos(lower(a), lower(@search::text)) > 0)
       OR EXISTS (SELECT 1 FROM jsonb_array_elements_text(jsonb_path_query_array(p.doc,
                      'lax $.document.provider_keys[*] ? (@.type() == "string")')) k WHERE strpos(lower(k), lower(@search::text)) > 0))
  AND (@category::text = '' OR p.category = @category::text)
  AND (@has_ranges::text = '' OR (p.active_ranges > 0) = (@has_ranges::text = '1'));

-- The KPIs: every provider, whatever the filter.
-- name: ProviderTotals :one
WITH p AS (
    SELECT sr.key AS slug, sr.document AS doc,
        COALESCE(sr.document #>> '{document,display_name}', '')::text AS display_name,
        COALESCE(sr.document #>> '{document,category}', '')::text AS category,
        COALESCE(sr.document #>> '{document,country}', '')::text AS country,
        jsonb_array_length(jsonb_path_query_array(sr.document, 'lax $.document.services[*] ? (@.type() == "object")'))::int AS service_count,
        jsonb_array_length(jsonb_path_query_array(sr.document, 'lax $.document.services[*].evidence.keyvalue() ? (@.key == "asns" || @.key == "dns_rules" || @.key == "http_rules" || @.key == "ptr_rules" || @.key == "certificate_identities" || @.key == "envfrom_rules" || @.key == "banner_rules" || @.key == "probe_rules").value[*] ? (@.type() == "object" && !(@.status == "removed"))'))::int AS rule_count,
        jsonb_array_length(jsonb_path_query_array(sr.document, 'lax $.document.services[*].evidence.keyvalue() ? (@.key == "asns" || @.key == "dns_rules" || @.key == "http_rules" || @.key == "ptr_rules" || @.key == "certificate_identities" || @.key == "envfrom_rules" || @.key == "banner_rules" || @.key == "probe_rules").value[*] ? (@.type() == "object" && @.status == "removed")'))::int AS removed_rule_count,
        COALESCE(rc.active, 0)::int AS active_ranges, COALESCE(rc.missing, 0)::int AS missing_ranges,
        COALESCE(rc.feeds, '[]'::jsonb)::jsonb AS feeds
    FROM source_records sr LEFT JOIN (
        SELECT r.provider, count(*) FILTER (WHERE r.status = 'active') AS active, count(*) FILTER (WHERE r.status = 'missing') AS missing,
            jsonb_agg(DISTINCT r.collector COLLATE "C" ORDER BY r.collector COLLATE "C") FILTER (WHERE r.status = 'active' AND r.collector <> '') AS feeds
        FROM provider_ranges r GROUP BY r.provider
    ) rc ON rc.provider = sr.key
    WHERE sr.source = 'registry' AND sr.kind = 'provider'
)
SELECT count(*)::int AS providers, COALESCE(sum(p.service_count), 0)::int AS services,
    COALESCE(sum(p.active_ranges), 0)::int AS active_ranges
FROM p;

-- name: ProviderCategories :many
SELECT (sr.document #>> '{document,category}')::text AS category
FROM source_records sr
WHERE sr.source = 'registry' AND sr.kind = 'provider' AND COALESCE(sr.document #>> '{document,category}', '') <> ''
GROUP BY sr.document #>> '{document,category}'
ORDER BY (sr.document #>> '{document,category}') COLLATE "C";

-- Every provider by name, for the services list's provider filter.
-- name: ProviderNames :many
SELECT sr.key AS slug, COALESCE(sr.document #>> '{document,display_name}', '')::text AS display_name
FROM source_records sr WHERE sr.source = 'registry' AND sr.kind = 'provider'
ORDER BY lower(COALESCE(sr.document #>> '{document,display_name}', '')) COLLATE "C", sr.key COLLATE "C";

-- One provider's record and the vendor it is merged into (none when no vendor has its slug).
-- name: ProviderRecord :one
SELECT sr.document, v.key AS vendor_key
FROM source_records sr LEFT JOIN vendors v ON v.key = sr.key
WHERE sr.source = 'registry' AND sr.kind = 'provider' AND sr.key = $1;

-- The entries a provider's services became: an entry holds a service when product_services has
-- the service's key under it and the entry was made from this provider's record (a service key
-- two providers list is kept by one of them only).
-- name: ProviderServiceEntries :many
SELECT ps.key AS service_key, p.key AS entry_key, p.name AS entry_name
FROM product_services ps JOIN products p ON p.key = ps.product_key
JOIN product_source_records psr ON psr.product_key = p.key AND psr.source = 'registry' AND psr.record_kind = 'provider'
WHERE psr.record_key = $1
ORDER BY ps.key COLLATE "C";

-- The newest import of the registry that read the bucket or a file (not one running or failed).
-- name: ProvidersImport :one
SELECT version, COALESCE(finished_at, started_at)::timestamptz AS imported_at
FROM imports WHERE source = 'registry' AND status NOT IN ('running', 'failed') ORDER BY id DESC LIMIT 1;

-- The entry of a service is found as in ProviderServiceEntries, for every provider at once; a
-- removed service has none (the merge leaves removed services out).
-- name: ListProviderServices :many
WITH s AS (
    SELECT sr.key AS provider_slug, svc.ord,
        COALESCE(sr.document #>> '{document,display_name}', '')::text AS provider_name,
        svc.value::jsonb AS svc,
        COALESCE(svc.value ->> 'service_key', '')::text AS service_key,
        COALESCE(svc.value ->> 'display_name', '')::text AS display_name,
        jsonb_array_length(jsonb_path_query_array(svc.value, 'lax $.evidence.keyvalue() ? (@.key == "asns" || @.key == "dns_rules" || @.key == "http_rules" || @.key == "ptr_rules" || @.key == "certificate_identities" || @.key == "envfrom_rules" || @.key == "banner_rules" || @.key == "probe_rules").value[*] ? (@.type() == "object" && !(@.status == "removed"))'))::int AS rule_count,
        jsonb_array_length(jsonb_path_query_array(svc.value, 'lax $.evidence.keyvalue() ? (@.key == "asns" || @.key == "dns_rules" || @.key == "http_rules" || @.key == "ptr_rules" || @.key == "certificate_identities" || @.key == "envfrom_rules" || @.key == "banner_rules" || @.key == "probe_rules").value[*] ? (@.type() == "object" && @.status == "removed")'))::int AS removed_rule_count,
        -- a key the document lists twice is one set of ranges, counted on its first service
        (CASE WHEN svc.ord = min(svc.ord) OVER (PARTITION BY sr.key, svc.value ->> 'service_key') THEN COALESCE(rs.active, 0) ELSE 0 END)::int AS active_ranges
    FROM source_records sr
    CROSS JOIN LATERAL jsonb_array_elements(jsonb_path_query_array(sr.document, 'lax $.document.services[*] ? (@.type() == "object")')) WITH ORDINALITY AS svc (value, ord)
    LEFT JOIN (
        SELECT r.provider, r.service_key, count(*) FILTER (WHERE r.status = 'active') AS active
        FROM provider_ranges r GROUP BY r.provider, r.service_key
    ) rs ON rs.provider = sr.key AND rs.service_key = svc.value ->> 'service_key'
    WHERE sr.source = 'registry' AND sr.kind = 'provider'
), e AS (
    SELECT ps.key AS service_key, psr.record_key, p.key, p.name
    FROM product_services ps JOIN products p ON p.key = ps.product_key
    JOIN product_source_records psr ON psr.product_key = p.key AND psr.source = 'registry' AND psr.record_kind = 'provider'
)
SELECT s.provider_slug, s.provider_name, s.service_key, s.display_name, s.rule_count, s.removed_rule_count, s.active_ranges,
    jsonb_path_query_array(s.svc, 'lax $.service_types[*] ? (@.type() == "string")')::jsonb AS service_types,
    (COALESCE(s.svc ->> 'removed_at', '') <> '')::boolean AS removed,
    COALESCE(e.key, '')::text AS entry_key, COALESCE(e.name, '')::text AS entry_name
FROM s LEFT JOIN e ON e.service_key = s.service_key AND e.record_key = s.provider_slug AND COALESCE(s.svc ->> 'removed_at', '') = ''
WHERE (@search::text = '' OR strpos(lower(s.display_name), lower(@search::text)) > 0 OR strpos(lower(s.service_key), lower(@search::text)) > 0
       OR strpos(lower(s.provider_name), lower(@search::text)) > 0 OR strpos(lower(s.provider_slug), lower(@search::text)) > 0)
  AND (@service_type::text = '' OR jsonb_exists(s.svc -> 'service_types', @service_type::text))
  AND (@provider::text = '' OR s.provider_slug = @provider::text)
ORDER BY
    CASE WHEN @sort::text = 'provider' THEN lower(s.provider_name) COLLATE "C" END,
    CASE WHEN @sort::text = 'provider' THEN s.provider_slug COLLATE "C" END,
    CASE WHEN @sort::text = 'provider' THEN s.ord END,
    CASE WHEN @sort::text = 'rules' THEN s.rule_count END DESC,
    CASE WHEN @sort::text = 'ranges' THEN s.active_ranges END DESC,
    lower(s.display_name) COLLATE "C", s.service_key COLLATE "C", s.provider_slug COLLATE "C"
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountProviderServices :one
WITH s AS (
    SELECT sr.key AS provider_slug, svc.ord,
        COALESCE(sr.document #>> '{document,display_name}', '')::text AS provider_name,
        svc.value::jsonb AS svc,
        COALESCE(svc.value ->> 'service_key', '')::text AS service_key,
        COALESCE(svc.value ->> 'display_name', '')::text AS display_name,
        jsonb_array_length(jsonb_path_query_array(svc.value, 'lax $.evidence.keyvalue() ? (@.key == "asns" || @.key == "dns_rules" || @.key == "http_rules" || @.key == "ptr_rules" || @.key == "certificate_identities" || @.key == "envfrom_rules" || @.key == "banner_rules" || @.key == "probe_rules").value[*] ? (@.type() == "object" && !(@.status == "removed"))'))::int AS rule_count,
        jsonb_array_length(jsonb_path_query_array(svc.value, 'lax $.evidence.keyvalue() ? (@.key == "asns" || @.key == "dns_rules" || @.key == "http_rules" || @.key == "ptr_rules" || @.key == "certificate_identities" || @.key == "envfrom_rules" || @.key == "banner_rules" || @.key == "probe_rules").value[*] ? (@.type() == "object" && @.status == "removed")'))::int AS removed_rule_count,
        -- a key the document lists twice is one set of ranges, counted on its first service
        (CASE WHEN svc.ord = min(svc.ord) OVER (PARTITION BY sr.key, svc.value ->> 'service_key') THEN COALESCE(rs.active, 0) ELSE 0 END)::int AS active_ranges
    FROM source_records sr
    CROSS JOIN LATERAL jsonb_array_elements(jsonb_path_query_array(sr.document, 'lax $.document.services[*] ? (@.type() == "object")')) WITH ORDINALITY AS svc (value, ord)
    LEFT JOIN (
        SELECT r.provider, r.service_key, count(*) FILTER (WHERE r.status = 'active') AS active
        FROM provider_ranges r GROUP BY r.provider, r.service_key
    ) rs ON rs.provider = sr.key AND rs.service_key = svc.value ->> 'service_key'
    WHERE sr.source = 'registry' AND sr.kind = 'provider'
)
SELECT count(*) FROM s
WHERE (@search::text = '' OR strpos(lower(s.display_name), lower(@search::text)) > 0 OR strpos(lower(s.service_key), lower(@search::text)) > 0
       OR strpos(lower(s.provider_name), lower(@search::text)) > 0 OR strpos(lower(s.provider_slug), lower(@search::text)) > 0)
  AND (@service_type::text = '' OR jsonb_exists(s.svc -> 'service_types', @service_type::text))
  AND (@provider::text = '' OR s.provider_slug = @provider::text);

-- name: ProviderServiceTypes :many
SELECT t::text AS service_type
FROM source_records sr
CROSS JOIN LATERAL jsonb_array_elements_text(jsonb_path_query_array(sr.document,
    'lax $.document.services[*].service_types[*] ? (@.type() == "string")')) t
WHERE sr.source = 'registry' AND sr.kind = 'provider'
GROUP BY t
ORDER BY t COLLATE "C";
