-- name: DeleteNmapEntries :exec
DELETE FROM nmap_entries;

-- name: InsertNmapEntries :exec
INSERT INTO nmap_entries (
    kind, key, display_name, cpe_vendor, cpe_product,
    match_count, softmatch_count, services, evidence_lines,
    single_cpe_names, co_occurring_cpes,
    lines_with_no_app_cpe, lines_with_dynamic_cpe, lines_with_multi_cpe,
    approved_product_key, approved_via,
    resolution, inferred_product_key, resolution_detail,
    ignored, ignore_reason, ignore_note
)
SELECT
    kind, key, display_name, cpe_vendor, cpe_product,
    match_count, softmatch_count, services, evidence_lines,
    single_cpe_names, co_occurring_cpes,
    lines_with_no_app_cpe, lines_with_dynamic_cpe, lines_with_multi_cpe,
    NULLIF(approved_product_key, ''), approved_via,
    resolution, NULLIF(inferred_product_key, ''), resolution_detail,
    ignored, ignore_reason, ignore_note
FROM jsonb_to_recordset(@rows::jsonb) AS r(
    kind text, key text, display_name text, cpe_vendor text, cpe_product text,
    match_count int, softmatch_count int, services jsonb, evidence_lines jsonb,
    single_cpe_names jsonb, co_occurring_cpes jsonb,
    lines_with_no_app_cpe int, lines_with_dynamic_cpe int, lines_with_multi_cpe int,
    approved_product_key text, approved_via text,
    resolution text, inferred_product_key text, resolution_detail text,
    ignored boolean, ignore_reason text, ignore_note text
);

-- name: NmapEntryByKey :one
SELECT
    e.kind, e.key, e.display_name, e.cpe_vendor, e.cpe_product,
    e.match_count, e.softmatch_count, e.services, e.evidence_lines,
    e.single_cpe_names, e.co_occurring_cpes,
    e.lines_with_no_app_cpe, e.lines_with_dynamic_cpe, e.lines_with_multi_cpe,
    COALESCE(e.approved_product_key, '')::text AS approved_product_key,
    COALESCE(ap.name, '')::text AS approved_product_name,
    e.approved_via,
    e.resolution,
    COALESCE(e.inferred_product_key, '')::text AS inferred_product_key,
    COALESCE(ip.name, '')::text AS inferred_product_name,
    e.resolution_detail,
    e.ignored, e.ignore_reason, e.ignore_note
FROM nmap_entries e
LEFT JOIN products ap ON ap.key = e.approved_product_key
LEFT JOIN products ip ON ip.key = e.inferred_product_key
WHERE e.kind = @kind AND e.key = @key;

-- name: ListNmapEntries :many
SELECT
    e.kind, e.key, e.display_name, e.cpe_vendor, e.cpe_product,
    e.match_count, e.softmatch_count, e.services, e.evidence_lines,
    e.single_cpe_names, e.co_occurring_cpes,
    e.lines_with_no_app_cpe, e.lines_with_dynamic_cpe, e.lines_with_multi_cpe,
    COALESCE(e.approved_product_key, '')::text AS approved_product_key,
    COALESCE(ap.name, '')::text AS approved_product_name,
    e.approved_via,
    e.resolution,
    COALESCE(e.inferred_product_key, '')::text AS inferred_product_key,
    COALESCE(ip.name, '')::text AS inferred_product_name,
    e.resolution_detail,
    e.ignored, e.ignore_reason, e.ignore_note
FROM nmap_entries e
LEFT JOIN products ap ON ap.key = e.approved_product_key
LEFT JOIN products ip ON ip.key = e.inferred_product_key
WHERE (@kind::text = '' OR e.kind = @kind::text)
  AND (
      @resolution::text = ''
      OR (@resolution::text = 'needs_review' AND e.resolution IN ('contested', 'ambiguous_evidence', 'disagreement'))
      OR (@resolution::text = 'inferred' AND e.resolution IN ('inferred_cpe', 'inferred_name'))
      OR (@resolution::text = 'unapproved' AND e.approved_product_key IS NULL)
      OR e.resolution = @resolution::text
  )
  AND (
      @ignored_mode::text = 'all'
      OR (@ignored_mode::text = 'only' AND e.ignored)
      OR (@ignored_mode::text <> 'only' AND NOT e.ignored)
  )
  AND (@service::text = '' OR jsonb_exists(e.services, @service::text))
  AND (
      @search::text = ''
      OR strpos(lower(e.key), lower(@search::text)) > 0
      OR strpos(lower(e.display_name), lower(@search::text)) > 0
      OR strpos(lower(e.cpe_vendor), lower(@search::text)) > 0
      OR strpos(lower(e.cpe_product), lower(@search::text)) > 0
      OR strpos(lower(COALESCE(ap.name, '')), lower(@search::text)) > 0
      OR strpos(lower(COALESCE(ip.name, '')), lower(@search::text)) > 0
  )
ORDER BY
    CASE WHEN @sort::text = 'name' THEN lower(e.display_name) END ASC,
    CASE WHEN @sort::text <> 'name' THEN e.match_count END DESC,
    e.key ASC
LIMIT @page_limit OFFSET @page_offset;

-- name: CountNmapEntries :one
SELECT count(*)
FROM nmap_entries e
LEFT JOIN products ap ON ap.key = e.approved_product_key
LEFT JOIN products ip ON ip.key = e.inferred_product_key
WHERE (@kind::text = '' OR e.kind = @kind::text)
  AND (
      @resolution::text = ''
      OR (@resolution::text = 'needs_review' AND e.resolution IN ('contested', 'ambiguous_evidence', 'disagreement'))
      OR (@resolution::text = 'inferred' AND e.resolution IN ('inferred_cpe', 'inferred_name'))
      OR (@resolution::text = 'unapproved' AND e.approved_product_key IS NULL)
      OR e.resolution = @resolution::text
  )
  AND (
      @ignored_mode::text = 'all'
      OR (@ignored_mode::text = 'only' AND e.ignored)
      OR (@ignored_mode::text <> 'only' AND NOT e.ignored)
  )
  AND (@service::text = '' OR jsonb_exists(e.services, @service::text))
  AND (
      @search::text = ''
      OR strpos(lower(e.key), lower(@search::text)) > 0
      OR strpos(lower(e.display_name), lower(@search::text)) > 0
      OR strpos(lower(e.cpe_vendor), lower(@search::text)) > 0
      OR strpos(lower(e.cpe_product), lower(@search::text)) > 0
      OR strpos(lower(COALESCE(ap.name, '')), lower(@search::text)) > 0
      OR strpos(lower(COALESCE(ip.name, '')), lower(@search::text)) > 0
  );

-- name: NmapEntrySummary :one
SELECT
    count(*)::bigint AS total,
    count(*) FILTER (WHERE kind = 'cpe')::bigint AS cpes,
    count(*) FILTER (WHERE kind = 'product_name')::bigint AS product_names,
    count(*) FILTER (WHERE approved_product_key IS NOT NULL)::bigint AS approved,
    count(*) FILTER (WHERE NOT ignored AND resolution IN ('inferred_cpe', 'inferred_name'))::bigint AS inferred,
    count(*) FILTER (WHERE NOT ignored AND resolution IN ('contested', 'ambiguous_evidence', 'disagreement'))::bigint AS needs_review,
    count(*) FILTER (WHERE NOT ignored AND resolution IN ('contested', 'disagreement'))::bigint AS conflicts,
    count(*) FILTER (WHERE NOT ignored AND resolution = 'unmatched')::bigint AS unmatched,
    count(*) FILTER (WHERE ignored)::bigint AS ignored,
    count(*) FILTER (WHERE ignored AND approved_product_key IS NOT NULL)::bigint AS ignored_and_approved
FROM nmap_entries;

-- name: NmapEntryServices :many
SELECT DISTINCT s.service::text AS service
FROM nmap_entries e,
     LATERAL jsonb_array_elements_text(e.services) AS s(service)
ORDER BY service;

-- name: EntryNmapEntries :many
SELECT
    e.kind, e.key, e.display_name, e.cpe_vendor, e.cpe_product,
    e.match_count, e.softmatch_count, e.services, e.evidence_lines,
    e.single_cpe_names, e.co_occurring_cpes,
    e.lines_with_no_app_cpe, e.lines_with_dynamic_cpe, e.lines_with_multi_cpe,
    COALESCE(e.approved_product_key, '')::text AS approved_product_key,
    COALESCE(ap.name, '')::text AS approved_product_name,
    e.approved_via,
    e.resolution,
    COALESCE(e.inferred_product_key, '')::text AS inferred_product_key,
    COALESCE(ip.name, '')::text AS inferred_product_name,
    e.resolution_detail,
    e.ignored, e.ignore_reason, e.ignore_note
FROM nmap_entries e
LEFT JOIN products ap ON ap.key = e.approved_product_key
LEFT JOIN products ip ON ip.key = e.inferred_product_key
WHERE e.approved_product_key = @product_key OR e.inferred_product_key = @product_key
ORDER BY (e.approved_product_key IS NOT NULL) DESC, e.match_count DESC, e.kind ASC, e.key ASC;
