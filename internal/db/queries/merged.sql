-- name: KnownProducts :many
SELECT key, identity_key, name, (retired_at IS NOT NULL)::boolean AS retired
FROM products ORDER BY key COLLATE "C";

-- name: KnownProductNames :many
SELECT product_key, name FROM product_names GROUP BY product_key, name
ORDER BY product_key COLLATE "C", name COLLATE "C";

-- name: VendorKeys :many
SELECT key FROM vendors ORDER BY key COLLATE "C";

-- name: RetireProducts :exec
UPDATE products SET retired_at = @now::timestamptz
WHERE retired_at IS NULL AND key NOT IN (SELECT jsonb_array_elements_text(@keys::jsonb));

-- name: RetireVendors :exec
UPDATE vendors SET retired_at = @now::timestamptz
WHERE retired_at IS NULL AND key NOT IN (SELECT jsonb_array_elements_text(@keys::jsonb));

-- The merge's writes pass a list of rows as one JSON array (@rows) read with
-- jsonb_to_recordset, so a table is written in one statement whatever its size.
-- name: UpsertVendors :exec
INSERT INTO vendors (key, name, description, website, country, icon, cpe_vendors, provider_keys, aliases, sources, retired_at)
SELECT r.key, r.name, r.description, r.website, r.country, r.icon, r.cpe_vendors, r.provider_keys, r.aliases, r.sources, NULL
FROM jsonb_to_recordset(@rows::jsonb) AS r (key text, name text, description text, website text, country text, icon text,
    cpe_vendors text[], provider_keys text[], aliases text[], sources text[])
ON CONFLICT (key) DO UPDATE SET
    name = EXCLUDED.name, description = EXCLUDED.description, website = EXCLUDED.website, country = EXCLUDED.country,
    icon = EXCLUDED.icon, cpe_vendors = EXCLUDED.cpe_vendors, provider_keys = EXCLUDED.provider_keys,
    aliases = EXCLUDED.aliases, sources = EXCLUDED.sources, retired_at = NULL;

-- ParkIdentityKeys gives every living product whose identity key changes a temporary one
-- (tmp:<key>), so the upsert can hand identity keys between living rows: the partial unique
-- index is checked row by row, not at the end of the statement.
-- name: ParkIdentityKeys :exec
UPDATE products p SET identity_key = 'tmp:' || p.key
FROM jsonb_to_recordset(@rows::jsonb) AS r (key text, identity_key text)
WHERE p.key = r.key AND p.retired_at IS NULL AND p.identity_key <> r.identity_key;

-- name: UpsertProducts :exec
INSERT INTO products (key, identity_key, vendor_key, name, name_from, description, website, icon, saas, oss, protocol,
    delivery, pricing, cpe_part, cpe_vendor, cpe_product, sources, methods, detection_count, service_count, disagreement_count, first_seen, retired_at)
SELECT r.key, r.identity_key, NULLIF(r.vendor_key, ''), r.name, r.name_from, r.description, r.website, r.icon, r.saas, r.oss,
    r.protocol, r.delivery, r.pricing, r.cpe_part, r.cpe_vendor, r.cpe_product, r.sources, r.methods, r.detection_count, r.service_count,
    r.disagreement_count, @now::timestamptz, NULL
FROM jsonb_to_recordset(@rows::jsonb) AS r (key text, identity_key text, vendor_key text, name text, name_from text,
    description text, website text, icon text, saas boolean, oss boolean, protocol boolean, delivery text, pricing text[], cpe_part text, cpe_vendor text,
    cpe_product text, sources text[], methods jsonb, detection_count int, service_count int, disagreement_count int)
ON CONFLICT (key) DO UPDATE SET
    identity_key = EXCLUDED.identity_key, vendor_key = EXCLUDED.vendor_key, name = EXCLUDED.name,
    name_from = EXCLUDED.name_from, description = EXCLUDED.description, website = EXCLUDED.website, icon = EXCLUDED.icon,
    saas = EXCLUDED.saas, oss = EXCLUDED.oss, protocol = EXCLUDED.protocol, delivery = EXCLUDED.delivery, pricing = EXCLUDED.pricing,
    cpe_part = EXCLUDED.cpe_part, cpe_vendor = EXCLUDED.cpe_vendor, cpe_product = EXCLUDED.cpe_product, sources = EXCLUDED.sources,
    methods = EXCLUDED.methods, detection_count = EXCLUDED.detection_count, service_count = EXCLUDED.service_count,
    disagreement_count = EXCLUDED.disagreement_count, retired_at = NULL;

-- ClearRetiredCounts: a retired product has no detections, no services and no field values.
-- name: ClearRetiredCounts :exec
UPDATE products SET detection_count = 0, service_count = 0, disagreement_count = 0, methods = '{}'
WHERE retired_at IS NOT NULL AND (detection_count <> 0 OR service_count <> 0 OR disagreement_count <> 0 OR methods <> '{}');

-- name: DeleteLivingProductNames :exec
DELETE FROM product_names WHERE product_key IN (SELECT key FROM products WHERE retired_at IS NULL);

-- name: InsertProductNames :exec
INSERT INTO product_names (product_key, name, source)
SELECT r.product_key, r.name, r.source FROM jsonb_to_recordset(@rows::jsonb) AS r (product_key text, name text, source text);

-- name: DeleteProductServices :exec
DELETE FROM product_services;

-- name: InsertProductServices :exec
INSERT INTO product_services (key, product_key, display_name, service_types, traits, legacy_keys, guidance, range_count, range_feeds)
SELECT r.key, r.product_key, r.display_name, r.service_types, r.traits, r.legacy_keys, r.guidance, r.range_count, r.range_feeds
FROM jsonb_to_recordset(@rows::jsonb) AS r (key text, product_key text, display_name text, service_types text[],
    traits text[], legacy_keys text[], guidance jsonb, range_count int, range_feeds text[]);

-- name: DeleteProductAliases :exec
DELETE FROM product_aliases;

-- name: InsertProductAliases :exec
INSERT INTO product_aliases (product_key, alias, source)
SELECT r.product_key, r.alias, r.source FROM jsonb_to_recordset(@rows::jsonb) AS r (product_key text, alias text, source text);

-- name: DeleteProductCPEs :exec
DELETE FROM product_cpes;

-- name: InsertProductCPEs :exec
INSERT INTO product_cpes (cpe_part, cpe_vendor, cpe_product, product_key, source)
SELECT r.cpe_part, r.cpe_vendor, r.cpe_product, r.product_key, r.source
FROM jsonb_to_recordset(@rows::jsonb) AS r (cpe_part text, cpe_vendor text, cpe_product text, product_key text, source text);

-- name: DeleteProductNmapAliases :exec
DELETE FROM product_nmap_aliases;

-- name: InsertProductNmapAliases :exec
INSERT INTO product_nmap_aliases (normalized, alias, product_key)
SELECT r.normalized, r.alias, r.product_key
FROM jsonb_to_recordset(@rows::jsonb) AS r (normalized text, alias text, product_key text);

-- name: DeleteProductCategories :exec
DELETE FROM product_categories;

-- name: InsertProductCategories :exec
INSERT INTO product_categories (product_key, category_id)
SELECT r.product_key, r.category_id FROM jsonb_to_recordset(@rows::jsonb) AS r (product_key text, category_id int);

-- name: DeleteProductRelations :exec
DELETE FROM product_relations;

-- name: InsertProductRelations :exec
INSERT INTO product_relations (product_key, kind, target, target_key, target_name, confidence, version)
SELECT r.product_key, r.kind, r.target, NULLIF(r.target_key, ''), r.target_name, r.confidence, r.version
FROM jsonb_to_recordset(@rows::jsonb) AS r (product_key text, kind text, target text, target_key text, target_name text,
    confidence int, version text);

-- name: DeleteProductSourceRecords :exec
DELETE FROM product_source_records;

-- name: InsertProductSourceRecords :exec
INSERT INTO product_source_records (product_key, source, record_kind, record_key)
SELECT r.product_key, r.source, r.record_kind, r.record_key
FROM jsonb_to_recordset(@rows::jsonb) AS r (product_key text, source text, record_kind text, record_key text);

-- name: DeleteFieldValues :exec
DELETE FROM field_values;

-- name: InsertFieldValues :exec
INSERT INTO field_values (owner_kind, owner_key, field, source, value, wins)
SELECT r.owner_kind, r.owner_key, r.field, r.source, r.value, r.wins
FROM jsonb_to_recordset(@rows::jsonb) AS r (owner_kind text, owner_key text, field text, source text, value text, wins boolean);

-- name: DeleteCategories :exec
DELETE FROM categories;

-- name: InsertCategories :exec
INSERT INTO categories (id, name, group_names, priority, source)
SELECT r.id, r.name, r.group_names, r.priority, r.source
FROM jsonb_to_recordset(@rows::jsonb) AS r (id int, name text, group_names text[], priority int, source text);

-- name: DeleteDetectionsNotIn :exec
DELETE FROM detections WHERE fingerprint NOT IN (SELECT jsonb_array_elements_text(@fingerprints::jsonb));

-- name: UpsertDetections :exec
INSERT INTO detections (fingerprint, product_key, service_key, source, method, subject, matcher_type, pattern, constraints,
    attributes, confidence, version_capture, raw, evaluated, record_kind, record_key)
SELECT r.fingerprint, r.product_key, r.service_key, r.source, r.method, r.subject, r.matcher_type, r.pattern, r.constraints,
    r.attributes, r.confidence, r.version_capture, r.raw, r.evaluated, r.record_kind, r.record_key
FROM jsonb_to_recordset(@rows::jsonb) AS r (fingerprint text, product_key text, service_key text, source text, method text,
    subject text, matcher_type text, pattern text, constraints jsonb, attributes jsonb, confidence double precision,
    version_capture text, raw text, evaluated boolean, record_kind text, record_key text)
ON CONFLICT (fingerprint) DO UPDATE SET
    product_key = EXCLUDED.product_key, service_key = EXCLUDED.service_key, source = EXCLUDED.source,
    method = EXCLUDED.method, subject = EXCLUDED.subject, matcher_type = EXCLUDED.matcher_type, pattern = EXCLUDED.pattern,
    constraints = EXCLUDED.constraints, attributes = EXCLUDED.attributes, confidence = EXCLUDED.confidence,
    version_capture = EXCLUDED.version_capture, raw = EXCLUDED.raw, evaluated = EXCLUDED.evaluated,
    record_kind = EXCLUDED.record_kind, record_key = EXCLUDED.record_key;

-- name: InsertMergeImport :one
INSERT INTO imports (source, version, started_at, finished_at, imported_by, status, counts, report, error)
VALUES ('merge', '', @started_at, @finished_at, 'cli', @status, @counts, @report, @error)
RETURNING id;

-- A merge into an import's row keeps the import's end; a merge's own row ("Merge now", which
-- was running) ends here.
-- name: FinishMerge :execrows
UPDATE imports SET status = 'merged', counts = counts || @counts::jsonb, report = @report, error = '',
    finished_at = COALESCE(finished_at, @finished_at)
WHERE id = @id;

-- name: FailMerge :exec
UPDATE imports SET status = 'merge_failed', error = @error, finished_at = COALESCE(finished_at, @finished_at) WHERE id = @id;

-- A product that is living after the merge has no replaced_by: the merge clears it and says
-- which products it cleared, so the merge can log it.
-- name: ClearReplacedByOfLiving :many
UPDATE products SET replaced_by = NULL
WHERE replaced_by IS NOT NULL AND key IN (SELECT jsonb_array_elements_text(@keys::jsonb))
RETURNING key;

-- Record the exact source input heads consumed by a successful merge.
-- name: DeleteStaleCatalogueSourceHeads :exec
DELETE FROM catalogue_source_heads
WHERE source NOT IN (SELECT source FROM source_input_heads);

-- name: SyncCatalogueSourceHeads :exec
INSERT INTO catalogue_source_heads (source, import_id, version, generation, merged_at)
SELECT source, import_id, version, generation, @merged_at::timestamptz
FROM source_input_heads
ON CONFLICT (source) DO UPDATE SET
    import_id  = EXCLUDED.import_id,
    version    = EXCLUDED.version,
    generation = EXCLUDED.generation,
    merged_at  = EXCLUDED.merged_at;
