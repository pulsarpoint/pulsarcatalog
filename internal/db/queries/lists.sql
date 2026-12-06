-- The entries list. The filters are the same in the page query and the count; a parameter
-- left empty (empty text, false, 0 for a category) is off. The search is literal: strpos, never LIKE.

-- name: ListEntries :many
SELECT p.key, p.name, p.name_from, p.vendor_key, v.name AS vendor_name, p.saas, p.oss, p.protocol, to_jsonb(p.sources) AS sources,
    p.methods, p.detection_count, p.service_count, p.disagreement_count, p.first_seen, p.retired_at,
    COALESCE((SELECT jsonb_agg(c.name ORDER BY lower(c.name), c.id) FROM product_categories pc
        JOIN categories c ON c.id = pc.category_id WHERE pc.product_key = p.key), '[]'::jsonb)::jsonb AS category_names
FROM products p LEFT JOIN vendors v ON v.key = p.vendor_key
WHERE (@retired::boolean = (p.retired_at IS NOT NULL))
  AND (@search::text = '' OR strpos(lower(p.name), lower(@search::text)) > 0 OR strpos(lower(p.key), lower(@search::text)) > 0
       OR EXISTS (SELECT 1 FROM product_aliases a WHERE a.product_key = p.key AND strpos(lower(a.alias), lower(@search::text)) > 0)
       OR strpos(lower(COALESCE(v.name, '')), lower(@search::text)) > 0)
  AND (@source::text = '' OR @source::text = ANY (p.sources))
  AND (@method::text = '' OR jsonb_exists(p.methods, @method::text))
  AND (@category::int = 0 OR EXISTS (SELECT 1 FROM product_categories pc WHERE pc.product_key = p.key AND pc.category_id = @category::int))
  AND (@vendor::text = '' OR p.vendor_key = @vendor::text)
  AND (NOT @has_service::boolean OR p.service_count > 0)
  AND (NOT @no_vendor::boolean OR p.vendor_key IS NULL)
  AND (NOT @no_detection::boolean OR p.detection_count = 0)
  AND (NOT @disagree::boolean OR p.disagreement_count > 0)
  AND (NOT @protocol::boolean OR p.protocol)
ORDER BY
    CASE WHEN @sort::text = 'vendor' AND v.name IS NULL THEN 1 ELSE 0 END,
    CASE WHEN @sort::text = 'vendor' THEN lower(v.name) END,
    CASE WHEN @sort::text = 'detections' THEN p.detection_count END DESC,
    lower(p.name), p.key
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountEntries :one
SELECT count(*) FROM products p LEFT JOIN vendors v ON v.key = p.vendor_key
WHERE (@retired::boolean = (p.retired_at IS NOT NULL))
  AND (@search::text = '' OR strpos(lower(p.name), lower(@search::text)) > 0 OR strpos(lower(p.key), lower(@search::text)) > 0
       OR EXISTS (SELECT 1 FROM product_aliases a WHERE a.product_key = p.key AND strpos(lower(a.alias), lower(@search::text)) > 0)
       OR strpos(lower(COALESCE(v.name, '')), lower(@search::text)) > 0)
  AND (@source::text = '' OR @source::text = ANY (p.sources))
  AND (@method::text = '' OR jsonb_exists(p.methods, @method::text))
  AND (@category::int = 0 OR EXISTS (SELECT 1 FROM product_categories pc WHERE pc.product_key = p.key AND pc.category_id = @category::int))
  AND (@vendor::text = '' OR p.vendor_key = @vendor::text)
  AND (NOT @has_service::boolean OR p.service_count > 0)
  AND (NOT @no_vendor::boolean OR p.vendor_key IS NULL)
  AND (NOT @no_detection::boolean OR p.detection_count = 0)
  AND (NOT @disagree::boolean OR p.disagreement_count > 0)
  AND (NOT @protocol::boolean OR p.protocol);

-- name: FilterMethods :many
SELECT method FROM detections WHERE evaluated GROUP BY method ORDER BY method COLLATE "C";

-- name: FilterCategories :many
SELECT c.id, c.name FROM categories c
WHERE EXISTS (SELECT 1 FROM product_categories pc JOIN products p ON p.key = pc.product_key
              WHERE pc.category_id = c.id AND p.retired_at IS NULL)
ORDER BY lower(c.name), c.id;

-- The entry's detail: one query per part.

-- name: EntryProduct :one
SELECT p.key, p.name, p.name_from, p.description, p.website, p.icon, p.saas, p.oss, p.protocol, to_jsonb(p.pricing) AS pricing,
    p.cpe_vendor, p.cpe_product, to_jsonb(p.sources) AS sources, p.methods, p.detection_count, p.service_count, p.disagreement_count,
    p.first_seen, p.retired_at, p.vendor_key, v.name AS vendor_name
FROM products p LEFT JOIN vendors v ON v.key = p.vendor_key WHERE p.key = $1;

-- name: EntryNames :many
SELECT name, source FROM product_names WHERE product_key = $1 ORDER BY name COLLATE "C", source COLLATE "C";

-- name: EntryAliases :many
SELECT alias, source FROM product_aliases WHERE product_key = $1 ORDER BY alias COLLATE "C", source COLLATE "C";

-- name: EntryCategories :many
SELECT c.id, c.name FROM product_categories pc JOIN categories c ON c.id = pc.category_id
WHERE pc.product_key = $1 ORDER BY lower(c.name), c.id;

-- name: EntryFields :many
SELECT field, source, value, wins FROM field_values WHERE owner_kind = 'product' AND owner_key = $1
ORDER BY array_position(ARRAY['description','website','saas','oss','pricing','cpe','icon','categories'], field),
    array_position(ARRAY['pulsarprotect','companycollect','wappalyzer'], source), source COLLATE "C";

-- name: EntryServices :many
SELECT key, display_name, to_jsonb(service_types) AS service_types, to_jsonb(traits) AS traits,
    to_jsonb(legacy_keys) AS legacy_keys, guidance, range_count, to_jsonb(range_feeds) AS range_feeds
FROM product_services WHERE product_key = $1 ORDER BY key COLLATE "C";

-- name: EntryRelations :many
SELECT kind, target, confidence, version FROM product_relations WHERE product_key = $1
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
