-- The snapshot's reads (internal/publish). Arrays come as JSON; Go sorts every list again,
-- so the order here only keeps the reads stable.

-- name: PublishVendors :many
SELECT key, name, website, icon, to_jsonb(aliases)::jsonb AS aliases, to_jsonb(provider_keys)::jsonb AS provider_keys
FROM vendors WHERE retired_at IS NULL ORDER BY key COLLATE "C";

-- name: PublishCategories :many
SELECT id, name, to_jsonb(group_names)::jsonb AS group_names, priority FROM categories ORDER BY id;

-- name: PublishProducts :many
SELECT p.key, p.name, COALESCE(v.key, '')::text AS vendor_key, p.description, p.website, p.icon, p.saas, p.oss, p.protocol,
    (p.retired_at IS NOT NULL)::boolean AS retired, COALESCE(p.replaced_by, '')::text AS replaced_by
FROM products p LEFT JOIN vendors v ON v.key = p.vendor_key AND v.retired_at IS NULL
ORDER BY p.key COLLATE "C";

-- name: PublishProductNames :many
SELECT product_key, name FROM product_names GROUP BY product_key, name ORDER BY product_key COLLATE "C", name COLLATE "C";

-- name: PublishProductAliases :many
SELECT product_key, alias FROM product_aliases GROUP BY product_key, alias ORDER BY product_key COLLATE "C", alias COLLATE "C";

-- name: PublishProductCategories :many
SELECT product_key, category_id FROM product_categories ORDER BY product_key COLLATE "C", category_id;

-- name: PublishServices :many
SELECT key, product_key, display_name, to_jsonb(service_types)::jsonb AS service_types, to_jsonb(traits)::jsonb AS traits,
    to_jsonb(legacy_keys)::jsonb AS legacy_keys, guidance
FROM product_services ORDER BY key COLLATE "C";

-- The evaluated rules of the given methods (@methods, a JSON array of names).
-- name: PublishRules :many
SELECT product_key, service_key, source, method, subject, matcher_type, pattern, constraints, attributes, confidence, version_capture
FROM detections
WHERE evaluated AND method IN (SELECT jsonb_array_elements_text(@methods::jsonb))
ORDER BY product_key COLLATE "C", method COLLATE "C", subject COLLATE "C", pattern COLLATE "C", service_key COLLATE "C",
    source COLLATE "C", matcher_type COLLATE "C", fingerprint COLLATE "C";

-- The evaluated rules of the given page methods (@methods) of living products, as the
-- source wrote each pattern (raw).
-- name: PublishPageRules :many
SELECT d.product_key, d.method, d.subject, d.raw
FROM detections d JOIN products p ON p.key = d.product_key
WHERE d.evaluated AND p.retired_at IS NULL AND d.method IN (SELECT jsonb_array_elements_text(@methods::jsonb))
ORDER BY d.product_key COLLATE "C", d.method COLLATE "C", d.subject COLLATE "C", d.raw COLLATE "C";

-- name: PublishRelations :many
SELECT r.product_key, r.kind, r.target, COALESCE(r.target_key, '')::text AS target_key, r.target_name, r.confidence, r.version
FROM product_relations r
ORDER BY r.product_key COLLATE "C", r.kind COLLATE "C", r.target COLLATE "C";
