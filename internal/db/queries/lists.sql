-- The entries list. The filters are the same in the page query and the count; a parameter
-- left empty (empty text, false, 0 for a category) is off. The search is literal: strpos, never LIKE.

-- KEEP IN STEP: the WHERE clause of ListEntries and of CountEntries must be edited together. sqlc cannot
-- share a SQL fragment between two queries, so the filters are written twice; if they differ, the
-- list's rows and its total disagree.
-- icon_sha256 is the stored file of the entry's icon ('' when there is none), taken as the
-- snapshot takes it when two sources name the same icon (source.FieldOrder: local, custom,
-- wappalyzer); the icon filter is 'yes' (a stored file), 'no' or '' (any). The vendors list does
-- the same with the vendor's logo.
-- name: ListEntries :many
SELECT p.key, p.name, p.name_from, p.cpe_part, p.cpe_vendor, p.vendor_key, v.name AS vendor_name, p.saas, p.oss, p.protocol, p.delivery, to_jsonb(p.sources) AS sources,
    p.methods, p.detection_count, p.service_count, p.disagreement_count, p.first_seen, p.retired_at,
    p.replaced_by, r.name AS replaced_by_name, p.icon,
    COALESCE((SELECT ir.sha256 FROM icon_refs ir WHERE ir.kind = 'product' AND ir.name = p.icon
        ORDER BY array_position(ARRAY['local', 'custom', 'wappalyzer']::text[], ir.source), ir.source LIMIT 1), '')::text AS icon_sha256,
    COALESCE((SELECT jsonb_agg(c.name ORDER BY lower(c.name), c.id) FROM product_categories pc
        JOIN categories c ON c.id = pc.category_id WHERE pc.product_key = p.key), '[]'::jsonb)::jsonb AS category_names
FROM products p LEFT JOIN vendors v ON v.key = p.vendor_key LEFT JOIN products r ON r.key = p.replaced_by
WHERE (@retired::boolean = (p.retired_at IS NOT NULL))
  AND (@search::text = '' OR strpos(lower(p.name), lower(@search::text)) > 0 OR strpos(lower(p.key), lower(@search::text)) > 0
       OR EXISTS (SELECT 1 FROM product_aliases a WHERE a.product_key = p.key AND strpos(lower(a.alias), lower(@search::text)) > 0)
       OR EXISTS (SELECT 1 FROM product_cpes pc WHERE pc.product_key = p.key AND (
           strpos(lower(pc.cpe_vendor), lower(@search::text)) > 0
           OR strpos(lower(pc.cpe_product), lower(@search::text)) > 0
           OR strpos(lower('cpe:2.3:' || pc.cpe_part || ':' || pc.cpe_vendor || ':' || pc.cpe_product), lower(@search::text)) > 0
       ))
       OR strpos(lower(COALESCE(v.name, '')), lower(@search::text)) > 0)
  AND (
      @source::text = ''
      OR (@source::text = 'nmap' AND EXISTS (SELECT 1 FROM nmap_entries ne WHERE ne.approved_product_key = p.key))
      OR (@source::text = 'internal' AND p.sources && ARRAY['local', 'custom']::text[])
      OR (@source::text NOT IN ('nmap', 'internal') AND @source::text = ANY (p.sources))
  )
  AND (
      (@cpe_part::text = '' AND @cpe_vendor::text = '' AND @cpe_product::text = '')
      OR (
          EXISTS (
              SELECT 1 FROM product_cpes pc
              WHERE pc.product_key = p.key
                AND (@cpe_part::text = '' OR pc.cpe_part = @cpe_part::text)
                AND (@cpe_vendor::text = '' OR pc.cpe_vendor = @cpe_vendor::text)
                AND (@cpe_product::text = '' OR pc.cpe_product = @cpe_product::text)
          )
      )
  )
  AND (@method::text = '' OR jsonb_exists(p.methods, @method::text))
  AND (@category::int = 0 OR EXISTS (SELECT 1 FROM product_categories pc WHERE pc.product_key = p.key AND pc.category_id = @category::int))
  AND (@vendor::text = '' OR p.vendor_key = @vendor::text)
  AND (NOT @has_service::boolean OR p.service_count > 0)
  AND (NOT @no_vendor::boolean OR p.vendor_key IS NULL)
  AND (NOT @no_detection::boolean OR p.detection_count = 0)
  AND (NOT @disagree::boolean OR p.disagreement_count > 0)
  AND (NOT @protocol::boolean OR p.protocol)
  AND (@icon::text = '' OR (@icon::text = 'yes') = EXISTS (SELECT 1 FROM icon_refs ir WHERE ir.kind = 'product' AND ir.name = p.icon))
ORDER BY
    CASE WHEN @sort::text = 'vendor' AND v.name IS NULL THEN 1 ELSE 0 END,
    CASE WHEN @sort::text = 'vendor' THEN lower(v.name) END,
    CASE WHEN @sort::text = 'detections' THEN p.detection_count END DESC,
    lower(p.name), p.key
LIMIT @page_limit::int OFFSET @page_offset::int;

-- KEEP IN STEP: the WHERE clause of CountEntries and of ListEntries must be edited together. sqlc cannot
-- share a SQL fragment between two queries, so the filters are written twice; if they differ, the
-- list's rows and its total disagree.
-- name: CountEntries :one
SELECT count(*) FROM products p LEFT JOIN vendors v ON v.key = p.vendor_key
WHERE (@retired::boolean = (p.retired_at IS NOT NULL))
  AND (@search::text = '' OR strpos(lower(p.name), lower(@search::text)) > 0 OR strpos(lower(p.key), lower(@search::text)) > 0
       OR EXISTS (SELECT 1 FROM product_aliases a WHERE a.product_key = p.key AND strpos(lower(a.alias), lower(@search::text)) > 0)
       OR EXISTS (SELECT 1 FROM product_cpes pc WHERE pc.product_key = p.key AND (
           strpos(lower(pc.cpe_vendor), lower(@search::text)) > 0
           OR strpos(lower(pc.cpe_product), lower(@search::text)) > 0
           OR strpos(lower('cpe:2.3:' || pc.cpe_part || ':' || pc.cpe_vendor || ':' || pc.cpe_product), lower(@search::text)) > 0
       ))
       OR strpos(lower(COALESCE(v.name, '')), lower(@search::text)) > 0)
  AND (
      @source::text = ''
      OR (@source::text = 'nmap' AND EXISTS (SELECT 1 FROM nmap_entries ne WHERE ne.approved_product_key = p.key))
      OR (@source::text = 'internal' AND p.sources && ARRAY['local', 'custom']::text[])
      OR (@source::text NOT IN ('nmap', 'internal') AND @source::text = ANY (p.sources))
  )
  AND (
      (@cpe_part::text = '' AND @cpe_vendor::text = '' AND @cpe_product::text = '')
      OR (
          EXISTS (
              SELECT 1 FROM product_cpes pc
              WHERE pc.product_key = p.key
                AND (@cpe_part::text = '' OR pc.cpe_part = @cpe_part::text)
                AND (@cpe_vendor::text = '' OR pc.cpe_vendor = @cpe_vendor::text)
                AND (@cpe_product::text = '' OR pc.cpe_product = @cpe_product::text)
          )
      )
  )
  AND (@method::text = '' OR jsonb_exists(p.methods, @method::text))
  AND (@category::int = 0 OR EXISTS (SELECT 1 FROM product_categories pc WHERE pc.product_key = p.key AND pc.category_id = @category::int))
  AND (@vendor::text = '' OR p.vendor_key = @vendor::text)
  AND (NOT @has_service::boolean OR p.service_count > 0)
  AND (NOT @no_vendor::boolean OR p.vendor_key IS NULL)
  AND (NOT @no_detection::boolean OR p.detection_count = 0)
  AND (NOT @disagree::boolean OR p.disagreement_count > 0)
  AND (NOT @protocol::boolean OR p.protocol)
  AND (@icon::text = '' OR (@icon::text = 'yes') = EXISTS (SELECT 1 FROM icon_refs ir WHERE ir.kind = 'product' AND ir.name = p.icon));

-- name: FilterMethods :many
SELECT method FROM detections WHERE evaluated GROUP BY method ORDER BY method COLLATE "C";

-- name: FilterCategories :many
SELECT c.id, c.name FROM categories c
WHERE EXISTS (SELECT 1 FROM product_categories pc JOIN products p ON p.key = pc.product_key
              WHERE pc.category_id = c.id AND p.retired_at IS NULL)
ORDER BY lower(c.name), c.id;

-- name: CountProductsByCPEPart :many
SELECT pc.cpe_part AS part, count(DISTINCT pc.product_key)::bigint AS count
FROM product_cpes pc
JOIN products p ON p.key = pc.product_key
WHERE (@retired::boolean = (p.retired_at IS NOT NULL))
GROUP BY pc.cpe_part
ORDER BY pc.cpe_part;

-- name: FilterCPEVendors :many
SELECT pc.cpe_vendor AS value, count(DISTINCT pc.product_key)::bigint AS count
FROM product_cpes pc
JOIN products p ON p.key = pc.product_key
WHERE (@retired::boolean = (p.retired_at IS NOT NULL))
  AND (@cpe_part::text = '' OR pc.cpe_part = @cpe_part::text)
  AND (@search::text = '' OR strpos(lower(pc.cpe_vendor), lower(@search::text)) > 0)
GROUP BY pc.cpe_vendor
ORDER BY pc.cpe_vendor COLLATE "C"
LIMIT 200;

-- name: FilterCPEProducts :many
SELECT pc.cpe_product AS value, count(DISTINCT pc.product_key)::bigint AS count
FROM product_cpes pc
JOIN products p ON p.key = pc.product_key
WHERE (@retired::boolean = (p.retired_at IS NOT NULL))
  AND (@cpe_part::text = '' OR pc.cpe_part = @cpe_part::text)
  AND pc.cpe_vendor = @cpe_vendor::text
  AND (@search::text = '' OR strpos(lower(pc.cpe_product), lower(@search::text)) > 0)
GROUP BY pc.cpe_product
ORDER BY pc.cpe_product COLLATE "C"
LIMIT 200;

-- The entry's detail: one query per part.

-- name: EntryProduct :one
SELECT p.key, p.name, p.name_from, p.description, p.website, p.icon, p.saas, p.oss, p.protocol, p.delivery, to_jsonb(p.pricing) AS pricing,
    p.cpe_part, p.cpe_vendor, p.cpe_product, to_jsonb(p.sources) AS sources, p.methods, p.detection_count, p.service_count, p.disagreement_count,
    p.first_seen, p.retired_at, p.vendor_key, v.name AS vendor_name, p.replaced_by, r.name AS replaced_by_name,
    COALESCE((SELECT ir.sha256 FROM icon_refs ir WHERE ir.kind = 'product' AND ir.name = p.icon
        ORDER BY array_position(ARRAY['local', 'custom', 'wappalyzer']::text[], ir.source), ir.source LIMIT 1), '')::text AS icon_sha256
FROM products p LEFT JOIN vendors v ON v.key = p.vendor_key LEFT JOIN products r ON r.key = p.replaced_by WHERE p.key = $1;

-- name: EntryNames :many
SELECT name, source FROM product_names WHERE product_key = $1 ORDER BY name COLLATE "C", source COLLATE "C";

-- name: EntryAliases :many
SELECT alias, source FROM product_aliases WHERE product_key = $1 ORDER BY alias COLLATE "C", source COLLATE "C";

-- name: EntryCategories :many
SELECT c.id, c.name FROM product_categories pc JOIN categories c ON c.id = pc.category_id
WHERE pc.product_key = $1 ORDER BY lower(c.name), c.id;

-- The name of every category id written in any source's categories field of the entry (a
-- comma-separated list of ids); an id with no category row is left out.
-- name: EntryCategoryNames :many
SELECT DISTINCT c.id, c.name FROM field_values f
CROSS JOIN LATERAL unnest(string_to_array(f.value, ',')) AS part (id)
JOIN categories c ON c.id::text = trim(part.id)
WHERE f.owner_kind = 'product' AND f.owner_key = $1 AND f.field = 'categories'
ORDER BY c.id;

-- name: EntryFields :many
SELECT field, source, value, wins FROM field_values WHERE owner_kind = 'product' AND owner_key = $1
ORDER BY array_position(ARRAY['description','website','saas','oss','pricing','cpe','icon','categories'], field),
    array_position(ARRAY['local','custom','wappalyzer'], source), source COLLATE "C";

-- name: EntryServices :many
SELECT key, display_name, to_jsonb(service_types) AS service_types, to_jsonb(traits) AS traits,
    to_jsonb(legacy_keys) AS legacy_keys, guidance, range_count, to_jsonb(range_feeds) AS range_feeds
FROM product_services WHERE product_key = $1 ORDER BY key COLLATE "C";

-- name: EntryRelations :many
SELECT kind, target, target_key, target_name, confidence, version FROM product_relations WHERE product_key = $1
ORDER BY kind COLLATE "C", target COLLATE "C";

-- name: EntryDetections :many
SELECT fingerprint, service_key, source, method, subject, matcher_type, pattern, constraints, attributes, confidence,
    version_capture, raw, evaluated, record_kind, record_key
FROM detections WHERE product_key = $1
ORDER BY method COLLATE "C", subject COLLATE "C", pattern COLLATE "C", service_key COLLATE "C", fingerprint COLLATE "C";

-- name: EntryRecords :many
SELECT psr.source, psr.record_kind, psr.record_key, sr.document
FROM product_source_records psr
JOIN source_records sr ON sr.source = psr.source AND sr.kind = psr.record_kind AND sr.key = psr.record_key
WHERE psr.product_key = $1
ORDER BY psr.source COLLATE "C", psr.record_kind COLLATE "C", psr.record_key COLLATE "C";

-- name: EntryCPEs :many
SELECT cpe_part, cpe_vendor, cpe_product, source
FROM product_cpes
WHERE product_key = $1
ORDER BY cpe_part COLLATE "C", cpe_vendor COLLATE "C", cpe_product COLLATE "C";

-- name: EntryNmapAliases :many
SELECT alias
FROM product_nmap_aliases
WHERE product_key = $1
ORDER BY alias COLLATE "C";

-- The vendors list. KEEP IN STEP: the WHERE clause of ListVendors and of CountVendors must be
-- edited together (sqlc cannot share a fragment). An empty text or false is off.

-- name: ListVendors :many
SELECT v.key, v.name, v.website, v.country, to_jsonb(v.sources) AS sources, v.retired_at,
    (SELECT count(*) FROM products p WHERE p.vendor_key = v.key AND p.retired_at IS NULL)::int AS product_count, v.icon,
    COALESCE((SELECT ir.sha256 FROM icon_refs ir WHERE ir.kind = 'vendor' AND ir.name = v.icon
        ORDER BY array_position(ARRAY['local', 'custom', 'wappalyzer']::text[], ir.source), ir.source LIMIT 1), '')::text AS icon_sha256
FROM vendors v
WHERE (@retired::boolean = (v.retired_at IS NOT NULL))
  AND (@search::text = '' OR strpos(lower(v.name), lower(@search::text)) > 0 OR strpos(lower(v.key), lower(@search::text)) > 0
       OR EXISTS (SELECT 1 FROM unnest(v.aliases) AS a WHERE strpos(lower(a), lower(@search::text)) > 0)
       OR strpos(lower(v.country), lower(@search::text)) > 0)
  AND (@source::text = '' OR @source::text = ANY (v.sources)
       OR (@source::text = 'internal' AND v.sources && ARRAY['local', 'custom']::text[]))
  AND (@icon::text = '' OR (@icon::text = 'yes') = EXISTS (SELECT 1 FROM icon_refs ir WHERE ir.kind = 'vendor' AND ir.name = v.icon))
ORDER BY
    CASE WHEN @sort::text = 'products'
        THEN (SELECT count(*) FROM products p WHERE p.vendor_key = v.key AND p.retired_at IS NULL) END DESC,
    lower(v.name), v.key
LIMIT @page_limit::int OFFSET @page_offset::int;

-- KEEP IN STEP with ListVendors: the two WHERE clauses must be edited together.

-- name: CountVendors :one
SELECT count(*) FROM vendors v
WHERE (@retired::boolean = (v.retired_at IS NOT NULL))
  AND (@search::text = '' OR strpos(lower(v.name), lower(@search::text)) > 0 OR strpos(lower(v.key), lower(@search::text)) > 0
       OR EXISTS (SELECT 1 FROM unnest(v.aliases) AS a WHERE strpos(lower(a), lower(@search::text)) > 0)
       OR strpos(lower(v.country), lower(@search::text)) > 0)
  AND (@source::text = '' OR @source::text = ANY (v.sources)
       OR (@source::text = 'internal' AND v.sources && ARRAY['local', 'custom']::text[]))
  AND (@icon::text = '' OR (@icon::text = 'yes') = EXISTS (SELECT 1 FROM icon_refs ir WHERE ir.kind = 'vendor' AND ir.name = v.icon));

-- name: VendorByKey :one
SELECT v.key, v.name, v.description, v.website, v.country, v.icon, to_jsonb(v.cpe_vendors) AS cpe_vendors,
    to_jsonb(v.provider_keys) AS provider_keys, to_jsonb(v.aliases) AS aliases, to_jsonb(v.sources) AS sources, v.retired_at,
    COALESCE((SELECT ir.sha256 FROM icon_refs ir WHERE ir.kind = 'vendor' AND ir.name = v.icon
        ORDER BY array_position(ARRAY['local', 'custom', 'wappalyzer']::text[], ir.source), ir.source LIMIT 1), '')::text AS icon_sha256
FROM vendors v WHERE v.key = $1;

-- name: VendorFields :many
SELECT field, source, value, wins FROM field_values WHERE owner_kind = 'vendor' AND owner_key = $1
ORDER BY array_position(ARRAY['name','description','website','country','icon'], field),
    array_position(ARRAY['custom','registry'], source), source COLLATE "C";

-- name: VendorProducts :many
SELECT key, name, detection_count, service_count, retired_at FROM products WHERE vendor_key = $1
ORDER BY (retired_at IS NOT NULL), lower(name), key;

-- The detections search across all rules of living products. KEEP IN STEP: the WHERE clause of
-- ListDetections and of CountDetections must be edited together (sqlc cannot share a fragment).
-- @evaluated is '' (both), '1' or '0'.

-- name: ListDetections :many
SELECT d.fingerprint, p.key AS product_key, p.name AS product_name, d.service_key, d.source, d.method, d.subject,
    d.matcher_type, d.pattern, d.constraints, d.attributes, d.confidence, d.version_capture, d.evaluated
FROM detections d JOIN products p ON p.key = d.product_key AND p.retired_at IS NULL
WHERE (@search::text = '' OR strpos(lower(d.subject), lower(@search::text)) > 0 OR strpos(lower(d.pattern), lower(@search::text)) > 0)
  AND (@method::text = '' OR d.method = @method::text)
  AND (@source::text = '' OR d.source = @source::text OR (@source::text = 'internal' AND d.source IN ('local', 'custom')))
  AND (@evaluated::text = '' OR d.evaluated = (@evaluated::text = '1'))
ORDER BY d.method COLLATE "C", d.subject COLLATE "C", d.pattern COLLATE "C", p.key COLLATE "C", d.fingerprint COLLATE "C"
LIMIT @page_limit::int OFFSET @page_offset::int;

-- KEEP IN STEP with ListDetections: the two WHERE clauses must be edited together.

-- not_evaluated is how many of the rules that match no scanner evaluates.
-- name: CountDetections :one
SELECT count(*) AS total, count(*) FILTER (WHERE NOT d.evaluated) AS not_evaluated FROM detections d JOIN products p ON p.key = d.product_key AND p.retired_at IS NULL
WHERE (@search::text = '' OR strpos(lower(d.subject), lower(@search::text)) > 0 OR strpos(lower(d.pattern), lower(@search::text)) > 0)
  AND (@method::text = '' OR d.method = @method::text)
  AND (@source::text = '' OR d.source = @source::text OR (@source::text = 'internal' AND d.source IN ('local', 'custom')))
  AND (@evaluated::text = '' OR d.evaluated = (@evaluated::text = '1'));

-- name: DetectionMethods :many
SELECT d.method FROM detections d JOIN products p ON p.key = d.product_key AND p.retired_at IS NULL
GROUP BY d.method ORDER BY d.method COLLATE "C";

-- The imports page: the newest import of each source and the total of the history. The history
-- itself is ListImports (imports.sql). The imports list has no filter, so no pair to keep in step.

-- Neither counts the internal definitions (local, custom): see ListImports.
-- name: NewestImports :many
SELECT DISTINCT ON (source) * FROM imports WHERE source NOT IN ('local', 'custom') ORDER BY source, id DESC;

-- name: CountImports :one
SELECT count(*) FROM imports WHERE source NOT IN ('local', 'custom');
