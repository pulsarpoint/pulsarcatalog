-- The snapshot's reads (internal/publish). Arrays come as JSON; Go sorts every list again,
-- so the order here only keeps the reads stable.

-- name: PublishVendors :many
SELECT key, name, website, icon, to_jsonb(aliases)::jsonb AS aliases, to_jsonb(provider_keys)::jsonb AS provider_keys
FROM vendors WHERE retired_at IS NULL ORDER BY key COLLATE "C";

-- name: PublishCategories :many
SELECT id, name, to_jsonb(group_names)::jsonb AS group_names, priority FROM categories ORDER BY id;

-- name: PublishProducts :many
SELECT p.key, p.name, COALESCE(v.key, '')::text AS vendor_key, p.description, p.website, p.icon, p.saas, p.oss, p.protocol,
    p.delivery, (p.retired_at IS NOT NULL)::boolean AS retired, COALESCE(p.replaced_by, '')::text AS replaced_by
FROM products p LEFT JOIN vendors v ON v.key = p.vendor_key AND v.retired_at IS NULL
ORDER BY p.key COLLATE "C";

-- name: PublishProductNames :many
SELECT product_key, name FROM product_names GROUP BY product_key, name ORDER BY product_key COLLATE "C", name COLLATE "C";

-- name: PublishProductAliases :many
SELECT product_key, alias FROM product_aliases GROUP BY product_key, alias ORDER BY product_key COLLATE "C", alias COLLATE "C";

-- name: PublishProductCategories :many
SELECT product_key, category_id FROM product_categories ORDER BY product_key COLLATE "C", category_id;

-- name: PublishProductCPEs :many
SELECT product_key, cpe_part, cpe_vendor, cpe_product FROM product_cpes
ORDER BY product_key COLLATE "C", cpe_part COLLATE "C", cpe_vendor COLLATE "C", cpe_product COLLATE "C";

-- name: PublishProductNmapAliases :many
SELECT product_key, alias FROM product_nmap_aliases
ORDER BY product_key COLLATE "C", alias COLLATE "C";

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

-- The exact source versions materialized by the last successful merge.
-- name: PublishSourceVersions :many
SELECT source, version FROM catalogue_source_heads ORDER BY source COLLATE "C";

-- name: NewestPublishedVersion :one
SELECT version, content_sha256 FROM published_versions ORDER BY version DESC LIMIT 1;

-- The next version number, above the floor: when the sequence is not past it (a restored
-- database, whose sequence is behind the bucket's latest.json), it is moved to floor + 1.
-- name: NextPublishedVersion :one
WITH f AS (SELECT sqlc.arg(floor)::bigint AS floor),
n AS MATERIALIZED (SELECT nextval('published_version_seq') AS v)
SELECT (CASE WHEN n.v > f.floor THEN n.v ELSE setval('published_version_seq', f.floor + 1) END)::bigint AS version
FROM n, f;

-- name: InsertPublishedVersion :exec
INSERT INTO published_versions (version, content_sha256, file_sha256, bytes, created_at, report,
    icon_names_product, icon_names_vendor, icon_files)
VALUES (@version, @content_sha256, @file_sha256, @bytes, @created_at::timestamptz, @report,
    @icon_names_product::bigint, @icon_names_vendor::bigint, @icon_files::bigint);

-- Set in the same transaction as a merge and a change of replaced_by.
-- name: SetPublishPending :exec
UPDATE publish_state SET pending = true;

-- A publish takes the flag before it reads the tables: a merge that commits after it sets
-- the flag again, for the next publish.
-- name: TakePublishPending :exec
UPDATE publish_state SET pending = false;

-- name: PublishFailed :exec
UPDATE publish_state SET pending = true, last_error = @last_error;

-- name: PublishSucceeded :exec
UPDATE publish_state SET last_error = '';

-- name: PublishState :one
SELECT pending, last_error, version_floor FROM publish_state;

-- A target names a version above the database's (a restore): the next version is above it.
-- name: RaisePublishFloor :exec
UPDATE publish_state SET version_floor = GREATEST(version_floor, @floor::bigint), pending = true;

-- The file of the newest version; replaced only by a newer version's.
-- name: PutPublishedFile :execrows
INSERT INTO published_file (version, file, sha256, bytes) VALUES (@version, @file, @sha256, @bytes)
ON CONFLICT ("only") DO UPDATE SET version = EXCLUDED.version, file = EXCLUDED.file, sha256 = EXCLUDED.sha256, bytes = EXCLUDED.bytes
WHERE EXCLUDED.version > published_file.version;

-- name: PublishedFile :one
SELECT f.version, f.file, f.sha256, f.bytes, v.created_at FROM published_file f JOIN published_versions v ON v.version = f.version;

-- What the page shows of the newest version: the file's row without its bytes.
-- name: PublishedFileInfo :one
SELECT f.version, f.sha256, f.bytes, v.created_at, v.icon_names_product, v.icon_names_vendor, v.icon_files
FROM published_file f JOIN published_versions v ON v.version = f.version;

-- The published versions, newest first, with how many rules the Go check left out (from the
-- build's report).
-- name: ListPublishedVersions :many
SELECT version, bytes, created_at, COALESCE(jsonb_array_length(report -> 'left_out'), 0)::bigint AS left_out,
    icon_names_product, icon_names_vendor, icon_files
FROM published_versions ORDER BY version DESC LIMIT $1 OFFSET $2;

-- name: CountPublishedVersions :one
SELECT count(*) FROM published_versions;
