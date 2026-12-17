-- The rows of the security lists' tables (GET /api/security-lists/{key}); the store is
-- internal/store/security_feed_lists.go. Every list is one table, so no statement joins.
--
-- How the order is chosen. sqlc has no dynamic ORDER BY, so a statement takes the sort column
-- (@sort, then @second) and its sign (@sign, @secondsign: -1 the highest first, 1 the lowest) and
-- orders by CASE keys, as the Vulnerabilities list does. Four key slots per level: a number
-- (dates as days or seconds, scores, levels), a text (the vendor and product, lowercased; the
-- id's year), the id's length and the id; each slot is written twice, ASC and DESC, because a
-- direction cannot be a parameter, and only the slot of the chosen column is not NULL. A row
-- without the value is NULL and NULLS LAST puts it last in either direction. The id is ordered
-- by its year, its length and its text, which is the order of its number without a cast that a
-- malformed id could break. Ties end by the id (and the entry's id for the exploits).
-- A first page of
--   - a CVE id typed as a prefix reads the table's text_pattern_ops index (…ByPrefix);
--   - the default order of the CVE list, the NVD and EPSS reads an index in its order (…Walk:
--     sec_cves_listed, sec_nvd_modified, sec_epss_score), whatever facets are chosen;
--   - any other sort is a top-N sort of the table's rows (a first page is the 51 best of them).
-- A facet is a JSON array of the chosen values ('[]' none); several values are any of them.

-- name: FeedCVEsList :many
SELECT c.id, c.state, c.published_at, c.updated_at, c.assigner, c.cvss_severity AS severity, c.cvss_score AS score, c.title
FROM sec_cves c
WHERE (@states::jsonb = '[]'::jsonb OR @states::jsonb @> to_jsonb(c.state)) AND (@severities::jsonb = '[]'::jsonb OR @severities::jsonb @> to_jsonb(c.cvss_severity))
ORDER BY
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'published_at' THEN extract(epoch FROM c.published_at) WHEN 'updated_at' THEN extract(epoch FROM c.updated_at) WHEN 'score' THEN c.cvss_score END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'published_at' THEN extract(epoch FROM c.published_at) WHEN 'updated_at' THEN extract(epoch FROM c.updated_at) WHEN 'score' THEN c.cvss_score END) END DESC NULLS LAST,
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'id' THEN substr(c.id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'id' THEN substr(c.id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN length(c.id) END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN length(c.id) END DESC,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN c.id END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN c.id END DESC,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'published_at' THEN extract(epoch FROM c.published_at) WHEN 'updated_at' THEN extract(epoch FROM c.updated_at) WHEN 'score' THEN c.cvss_score END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'published_at' THEN extract(epoch FROM c.published_at) WHEN 'updated_at' THEN extract(epoch FROM c.updated_at) WHEN 'score' THEN c.cvss_score END) END DESC NULLS LAST,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'id' THEN substr(c.id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'id' THEN substr(c.id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN length(c.id) END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN length(c.id) END DESC,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN c.id END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN c.id END DESC,
    c.id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedCVEsCount :one
SELECT count(*)
FROM sec_cves c
WHERE (@states::jsonb = '[]'::jsonb OR @states::jsonb @> to_jsonb(c.state)) AND (@severities::jsonb = '[]'::jsonb OR @severities::jsonb @> to_jsonb(c.cvss_severity));

-- name: FeedCVEsListByPrefix :many
SELECT c.id, c.state, c.published_at, c.updated_at, c.assigner, c.cvss_severity AS severity, c.cvss_score AS score, c.title
FROM sec_cves c
WHERE c.id ~>=~ @id_from::text AND c.id ~<~ @id_to::text
  AND (@states::jsonb = '[]'::jsonb OR @states::jsonb @> to_jsonb(c.state)) AND (@severities::jsonb = '[]'::jsonb OR @severities::jsonb @> to_jsonb(c.cvss_severity))
ORDER BY
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'published_at' THEN extract(epoch FROM c.published_at) WHEN 'updated_at' THEN extract(epoch FROM c.updated_at) WHEN 'score' THEN c.cvss_score END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'published_at' THEN extract(epoch FROM c.published_at) WHEN 'updated_at' THEN extract(epoch FROM c.updated_at) WHEN 'score' THEN c.cvss_score END) END DESC NULLS LAST,
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'id' THEN substr(c.id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'id' THEN substr(c.id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN length(c.id) END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN length(c.id) END DESC,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN c.id END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN c.id END DESC,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'published_at' THEN extract(epoch FROM c.published_at) WHEN 'updated_at' THEN extract(epoch FROM c.updated_at) WHEN 'score' THEN c.cvss_score END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'published_at' THEN extract(epoch FROM c.published_at) WHEN 'updated_at' THEN extract(epoch FROM c.updated_at) WHEN 'score' THEN c.cvss_score END) END DESC NULLS LAST,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'id' THEN substr(c.id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'id' THEN substr(c.id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN length(c.id) END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN length(c.id) END DESC,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN c.id END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN c.id END DESC,
    c.id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedCVEsCountByPrefix :one
SELECT count(*)
FROM sec_cves c
WHERE c.id ~>=~ @id_from::text AND c.id ~<~ @id_to::text
  AND (@states::jsonb = '[]'::jsonb OR @states::jsonb @> to_jsonb(c.state)) AND (@severities::jsonb = '[]'::jsonb OR @severities::jsonb @> to_jsonb(c.cvss_severity));

-- name: FeedCVEsListWalk :many
SELECT c.id, c.state, c.published_at, c.updated_at, c.assigner, c.cvss_severity AS severity, c.cvss_score AS score, c.title
FROM sec_cves c
WHERE (@states::jsonb = '[]'::jsonb OR @states::jsonb @> to_jsonb(c.state)) AND (@severities::jsonb = '[]'::jsonb OR @severities::jsonb @> to_jsonb(c.cvss_severity))
ORDER BY c.published_at DESC NULLS LAST, c.id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedNVDList :many
SELECT n.cve_id AS id, n.status, n.modified_at, n.cvss_severity AS severity, n.cvss_score AS score, n.cvss_version
FROM sec_nvd n
WHERE (@statuses::jsonb = '[]'::jsonb OR @statuses::jsonb @> to_jsonb(n.status)) AND (@severities::jsonb = '[]'::jsonb OR @severities::jsonb @> to_jsonb(n.cvss_severity))
ORDER BY
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'modified_at' THEN extract(epoch FROM n.modified_at) WHEN 'score' THEN n.cvss_score END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'modified_at' THEN extract(epoch FROM n.modified_at) WHEN 'score' THEN n.cvss_score END) END DESC NULLS LAST,
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'id' THEN substr(n.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'id' THEN substr(n.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN length(n.cve_id) END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN length(n.cve_id) END DESC,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN n.cve_id END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN n.cve_id END DESC,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'modified_at' THEN extract(epoch FROM n.modified_at) WHEN 'score' THEN n.cvss_score END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'modified_at' THEN extract(epoch FROM n.modified_at) WHEN 'score' THEN n.cvss_score END) END DESC NULLS LAST,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'id' THEN substr(n.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'id' THEN substr(n.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN length(n.cve_id) END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN length(n.cve_id) END DESC,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN n.cve_id END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN n.cve_id END DESC,
    n.cve_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedNVDCount :one
SELECT count(*)
FROM sec_nvd n
WHERE (@statuses::jsonb = '[]'::jsonb OR @statuses::jsonb @> to_jsonb(n.status)) AND (@severities::jsonb = '[]'::jsonb OR @severities::jsonb @> to_jsonb(n.cvss_severity));

-- name: FeedNVDListByPrefix :many
SELECT n.cve_id AS id, n.status, n.modified_at, n.cvss_severity AS severity, n.cvss_score AS score, n.cvss_version
FROM sec_nvd n
WHERE n.cve_id ~>=~ @id_from::text AND n.cve_id ~<~ @id_to::text
  AND (@statuses::jsonb = '[]'::jsonb OR @statuses::jsonb @> to_jsonb(n.status)) AND (@severities::jsonb = '[]'::jsonb OR @severities::jsonb @> to_jsonb(n.cvss_severity))
ORDER BY
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'modified_at' THEN extract(epoch FROM n.modified_at) WHEN 'score' THEN n.cvss_score END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'modified_at' THEN extract(epoch FROM n.modified_at) WHEN 'score' THEN n.cvss_score END) END DESC NULLS LAST,
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'id' THEN substr(n.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'id' THEN substr(n.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN length(n.cve_id) END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN length(n.cve_id) END DESC,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN n.cve_id END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN n.cve_id END DESC,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'modified_at' THEN extract(epoch FROM n.modified_at) WHEN 'score' THEN n.cvss_score END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'modified_at' THEN extract(epoch FROM n.modified_at) WHEN 'score' THEN n.cvss_score END) END DESC NULLS LAST,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'id' THEN substr(n.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'id' THEN substr(n.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN length(n.cve_id) END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN length(n.cve_id) END DESC,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN n.cve_id END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN n.cve_id END DESC,
    n.cve_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedNVDCountByPrefix :one
SELECT count(*)
FROM sec_nvd n
WHERE n.cve_id ~>=~ @id_from::text AND n.cve_id ~<~ @id_to::text
  AND (@statuses::jsonb = '[]'::jsonb OR @statuses::jsonb @> to_jsonb(n.status)) AND (@severities::jsonb = '[]'::jsonb OR @severities::jsonb @> to_jsonb(n.cvss_severity));

-- name: FeedNVDListWalk :many
SELECT n.cve_id AS id, n.status, n.modified_at, n.cvss_severity AS severity, n.cvss_score AS score, n.cvss_version
FROM sec_nvd n
WHERE (@statuses::jsonb = '[]'::jsonb OR @statuses::jsonb @> to_jsonb(n.status)) AND (@severities::jsonb = '[]'::jsonb OR @severities::jsonb @> to_jsonb(n.cvss_severity))
ORDER BY n.modified_at DESC NULLS LAST, n.cve_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedKEVList :many
SELECT k.cve_id AS id, k.vendor_project AS vendor, k.product, k.name, k.date_added::text AS date_added, COALESCE(k.due_date::text, '')::text AS due_date, k.ransomware
FROM sec_kev k
WHERE (@ransomware::jsonb = '[]'::jsonb OR @ransomware::jsonb @> to_jsonb(CASE WHEN k.ransomware THEN 'known' ELSE 'unknown' END)) AND (@q::text = '' OR strpos(lower(k.cve_id), lower(@q::text)) > 0 OR strpos(lower(k.vendor_project), lower(@q::text)) > 0 OR strpos(lower(k.product), lower(@q::text)) > 0 OR strpos(lower(k.name), lower(@q::text)) > 0)
ORDER BY
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'date_added' THEN k.date_added - DATE '1970-01-01' WHEN 'due_date' THEN k.due_date - DATE '1970-01-01' END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'date_added' THEN k.date_added - DATE '1970-01-01' WHEN 'due_date' THEN k.due_date - DATE '1970-01-01' END) END DESC NULLS LAST,
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'vendor' THEN lower(NULLIF(k.vendor_project, '')) WHEN 'product' THEN lower(NULLIF(k.product, '')) WHEN 'id' THEN substr(k.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'vendor' THEN lower(NULLIF(k.vendor_project, '')) WHEN 'product' THEN lower(NULLIF(k.product, '')) WHEN 'id' THEN substr(k.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN length(k.cve_id) END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN length(k.cve_id) END DESC,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN k.cve_id END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN k.cve_id END DESC,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'date_added' THEN k.date_added - DATE '1970-01-01' WHEN 'due_date' THEN k.due_date - DATE '1970-01-01' END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'date_added' THEN k.date_added - DATE '1970-01-01' WHEN 'due_date' THEN k.due_date - DATE '1970-01-01' END) END DESC NULLS LAST,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'vendor' THEN lower(NULLIF(k.vendor_project, '')) WHEN 'product' THEN lower(NULLIF(k.product, '')) WHEN 'id' THEN substr(k.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'vendor' THEN lower(NULLIF(k.vendor_project, '')) WHEN 'product' THEN lower(NULLIF(k.product, '')) WHEN 'id' THEN substr(k.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN length(k.cve_id) END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN length(k.cve_id) END DESC,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN k.cve_id END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN k.cve_id END DESC,
    k.cve_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedKEVCount :one
SELECT count(*)
FROM sec_kev k
WHERE (@ransomware::jsonb = '[]'::jsonb OR @ransomware::jsonb @> to_jsonb(CASE WHEN k.ransomware THEN 'known' ELSE 'unknown' END)) AND (@q::text = '' OR strpos(lower(k.cve_id), lower(@q::text)) > 0 OR strpos(lower(k.vendor_project), lower(@q::text)) > 0 OR strpos(lower(k.product), lower(@q::text)) > 0 OR strpos(lower(k.name), lower(@q::text)) > 0);

-- name: FeedEPSSList :many
SELECT e.cve_id AS id, e.score, e.percentile
FROM sec_epss e
WHERE (@bands::jsonb = '[]'::jsonb OR @bands::jsonb @> to_jsonb(CASE WHEN e.score >= 0.5 THEN 50 WHEN e.score >= 0.1 THEN 10 WHEN e.score >= 0.01 THEN 1 ELSE 0 END))
ORDER BY
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'score' THEN e.score WHEN 'percentile' THEN e.percentile END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'score' THEN e.score WHEN 'percentile' THEN e.percentile END) END DESC NULLS LAST,
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'id' THEN substr(e.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'id' THEN substr(e.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN length(e.cve_id) END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN length(e.cve_id) END DESC,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN e.cve_id END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN e.cve_id END DESC,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'score' THEN e.score WHEN 'percentile' THEN e.percentile END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'score' THEN e.score WHEN 'percentile' THEN e.percentile END) END DESC NULLS LAST,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'id' THEN substr(e.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'id' THEN substr(e.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN length(e.cve_id) END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN length(e.cve_id) END DESC,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN e.cve_id END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN e.cve_id END DESC,
    e.cve_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedEPSSCount :one
SELECT count(*)
FROM sec_epss e
WHERE (@bands::jsonb = '[]'::jsonb OR @bands::jsonb @> to_jsonb(CASE WHEN e.score >= 0.5 THEN 50 WHEN e.score >= 0.1 THEN 10 WHEN e.score >= 0.01 THEN 1 ELSE 0 END));

-- name: FeedEPSSListByPrefix :many
SELECT e.cve_id AS id, e.score, e.percentile
FROM sec_epss e
WHERE e.cve_id ~>=~ @id_from::text AND e.cve_id ~<~ @id_to::text
  AND (@bands::jsonb = '[]'::jsonb OR @bands::jsonb @> to_jsonb(CASE WHEN e.score >= 0.5 THEN 50 WHEN e.score >= 0.1 THEN 10 WHEN e.score >= 0.01 THEN 1 ELSE 0 END))
ORDER BY
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'score' THEN e.score WHEN 'percentile' THEN e.percentile END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'score' THEN e.score WHEN 'percentile' THEN e.percentile END) END DESC NULLS LAST,
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'id' THEN substr(e.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'id' THEN substr(e.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN length(e.cve_id) END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN length(e.cve_id) END DESC,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN e.cve_id END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN e.cve_id END DESC,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'score' THEN e.score WHEN 'percentile' THEN e.percentile END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'score' THEN e.score WHEN 'percentile' THEN e.percentile END) END DESC NULLS LAST,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'id' THEN substr(e.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'id' THEN substr(e.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN length(e.cve_id) END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN length(e.cve_id) END DESC,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN e.cve_id END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN e.cve_id END DESC,
    e.cve_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedEPSSCountByPrefix :one
SELECT count(*)
FROM sec_epss e
WHERE e.cve_id ~>=~ @id_from::text AND e.cve_id ~<~ @id_to::text
  AND (@bands::jsonb = '[]'::jsonb OR @bands::jsonb @> to_jsonb(CASE WHEN e.score >= 0.5 THEN 50 WHEN e.score >= 0.1 THEN 10 WHEN e.score >= 0.01 THEN 1 ELSE 0 END));

-- name: FeedEPSSListWalk :many
SELECT e.cve_id AS id, e.score, e.percentile
FROM sec_epss e
WHERE (@bands::jsonb = '[]'::jsonb OR @bands::jsonb @> to_jsonb(CASE WHEN e.score >= 0.5 THEN 50 WHEN e.score >= 0.1 THEN 10 WHEN e.score >= 0.01 THEN 1 ELSE 0 END))
ORDER BY e.score DESC, e.cve_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedExploitList :many
SELECT x.cve_id AS id, x.source_id, x.title, COALESCE(x.published::text, '')::text AS published, x.level, x.url
FROM sec_exploits x
WHERE x.source = @source::text
  AND (@levels::jsonb = '[]'::jsonb OR @levels::jsonb @> to_jsonb(x.level))
ORDER BY
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END DESC NULLS LAST,
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN length(x.cve_id) END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN length(x.cve_id) END DESC,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN x.cve_id END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN x.cve_id END DESC,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END DESC NULLS LAST,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN length(x.cve_id) END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN length(x.cve_id) END DESC,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN x.cve_id END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN x.cve_id END DESC,
    x.cve_id,
    x.source_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedExploitCount :one
SELECT count(*)
FROM sec_exploits x
WHERE x.source = @source::text
  AND (@levels::jsonb = '[]'::jsonb OR @levels::jsonb @> to_jsonb(x.level));

-- name: FeedExploitListByPrefix :many
SELECT x.cve_id AS id, x.source_id, x.title, COALESCE(x.published::text, '')::text AS published, x.level, x.url
FROM sec_exploits x
WHERE x.source = @source::text AND x.cve_id ~>=~ @id_from::text AND x.cve_id ~<~ @id_to::text
  AND (@levels::jsonb = '[]'::jsonb OR @levels::jsonb @> to_jsonb(x.level))
ORDER BY
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END DESC NULLS LAST,
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN length(x.cve_id) END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN length(x.cve_id) END DESC,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN x.cve_id END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN x.cve_id END DESC,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END DESC NULLS LAST,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN length(x.cve_id) END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN length(x.cve_id) END DESC,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN x.cve_id END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN x.cve_id END DESC,
    x.cve_id,
    x.source_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedExploitCountByPrefix :one
SELECT count(*)
FROM sec_exploits x
WHERE x.source = @source::text AND x.cve_id ~>=~ @id_from::text AND x.cve_id ~<~ @id_to::text
  AND (@levels::jsonb = '[]'::jsonb OR @levels::jsonb @> to_jsonb(x.level));

-- name: FeedExploitListByTitle :many
SELECT x.cve_id AS id, x.source_id, x.title, COALESCE(x.published::text, '')::text AS published, x.level, x.url
FROM sec_exploits x
WHERE x.source = @source::text AND strpos(lower(x.title), lower(@q::text)) > 0
  AND (@levels::jsonb = '[]'::jsonb OR @levels::jsonb @> to_jsonb(x.level))
ORDER BY
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END DESC NULLS LAST,
    CASE WHEN @sign::int > 0 THEN (CASE @sort::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @sign::int < 0 THEN (CASE @sort::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN length(x.cve_id) END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN length(x.cve_id) END DESC,
    CASE WHEN @sort::text = 'id' AND @sign::int > 0 THEN x.cve_id END ASC,
    CASE WHEN @sort::text = 'id' AND @sign::int < 0 THEN x.cve_id END DESC,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'published' THEN x.published - DATE '1970-01-01' WHEN 'level' THEN x.level END) END DESC NULLS LAST,
    CASE WHEN @secondsign::int > 0 THEN (CASE @second::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END ASC NULLS LAST,
    CASE WHEN @secondsign::int < 0 THEN (CASE @second::text WHEN 'id' THEN substr(x.cve_id, 5, 4) END) END DESC NULLS LAST,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN length(x.cve_id) END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN length(x.cve_id) END DESC,
    CASE WHEN @second::text = 'id' AND @secondsign::int > 0 THEN x.cve_id END ASC,
    CASE WHEN @second::text = 'id' AND @secondsign::int < 0 THEN x.cve_id END DESC,
    x.cve_id,
    x.source_id
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: FeedExploitCountByTitle :one
SELECT count(*)
FROM sec_exploits x
WHERE x.source = @source::text AND strpos(lower(x.title), lower(@q::text)) > 0
  AND (@levels::jsonb = '[]'::jsonb OR @levels::jsonb @> to_jsonb(x.level));

-- The facets' counts, of the whole list.
-- name: FeedCVEsStates :many
SELECT state AS value, count(*)::bigint AS n FROM sec_cves GROUP BY state;

-- name: FeedCVEsSeverities :many
SELECT cvss_severity AS value, count(*)::bigint AS n FROM sec_cves WHERE cvss_severity <> '' GROUP BY cvss_severity;

-- name: FeedNVDStatuses :many
SELECT status AS value, count(*)::bigint AS n FROM sec_nvd WHERE status <> '' GROUP BY status;

-- name: FeedNVDSeverities :many
SELECT cvss_severity AS value, count(*)::bigint AS n FROM sec_nvd WHERE cvss_severity <> '' GROUP BY cvss_severity;

-- name: FeedKEVRansomware :many
SELECT (CASE WHEN ransomware THEN 'known' ELSE 'unknown' END)::text AS value, count(*)::bigint AS n FROM sec_kev GROUP BY 1;

-- name: FeedEPSSBands :many
SELECT (CASE WHEN score >= 0.5 THEN 50 WHEN score >= 0.1 THEN 10 WHEN score >= 0.01 THEN 1 ELSE 0 END)::int AS value, count(*)::bigint AS n
FROM sec_epss GROUP BY 1;

-- name: FeedExploitLevels :many
SELECT level::int AS value, count(*)::bigint AS n FROM sec_exploits WHERE source = @source::text GROUP BY level;

-- The rows of a list that has no filter, for the index of the lists.
-- name: FeedTotals :one
SELECT (SELECT count(*) FROM sec_kev)::bigint AS kev, (SELECT count(*) FROM sec_eol_products)::bigint AS eol;

-- name: FeedCVEsTotal :one
SELECT count(*)::bigint FROM sec_cves;

-- name: FeedNVDTotal :one
SELECT count(*)::bigint FROM sec_nvd;

-- name: FeedEPSSTotal :one
SELECT count(*)::bigint FROM sec_epss;

-- name: FeedExploitTotal :one
SELECT count(*)::bigint FROM sec_exploits WHERE source = @source::text;

-- Every feed's state, for the index.
-- name: SecFeedsAll :many
SELECT name, version, imported_at FROM sec_feeds;
