-- What agents propose, and what a person decided.

-- name: InsertProposal :one
INSERT INTO proposals (kind, product_key, name, normalized_name, definition, replaced_by, seen_definition, seen_mark,
    reason, source_url, proposed_by, created_at)
VALUES (@kind, @product_key, @name, @normalized_name, @definition, @replaced_by, @seen_definition, @seen_mark,
    @reason, @source_url, @proposed_by, @created_at)
RETURNING id;

-- A proposal a client's switch sends: it keeps its state and times. seen_definition is
-- written in jsonb's text form, the form a `local` record's document is compared in.
-- name: ImportProposal :execrows
INSERT INTO proposals (kind, product_key, name, normalized_name, definition, replaced_by, seen_definition, seen_mark,
    reason, source_url, proposed_by, created_at, state, decided_by, decided_at, reject_reason, imported_from, imported_id)
VALUES (@kind, @product_key, @name, @normalized_name, @definition, @replaced_by,
    CASE WHEN @seen_definition::text = '' THEN '' ELSE (@seen_definition::text)::jsonb::text END, @seen_mark,
    @reason, @source_url, @proposed_by, @created_at, @state, @decided_by, sqlc.narg('decided_at'), @reject_reason,
    @imported_from, @imported_id)
ON CONFLICT (imported_from, imported_id) DO NOTHING;

-- name: ProposalByID :one
SELECT * FROM proposals WHERE id = $1;

-- name: ProposalForUpdate :one
SELECT * FROM proposals WHERE id = $1 FOR UPDATE;

-- name: DecideProposal :execrows
UPDATE proposals SET state = @state, decided_by = @decided_by, decided_at = @decided_at::timestamptz, reject_reason = @reject_reason
WHERE id = @id AND state = 'open';

-- The list: the open ones first, then the decided ones, each the newest first. KEEP IN STEP:
-- the WHERE clause of ListProposals and of CountProposals must be edited together. An empty
-- text is off.

-- name: ListProposals :many
SELECT id, kind, product_key, name, replaced_by, reason, source_url, proposed_by, created_at, state, decided_by,
    decided_at, reject_reason, imported_from
FROM proposals
WHERE (@state::text = '' OR state = @state::text)
  AND (@search::text = '' OR strpos(lower(product_key), lower(@search::text)) > 0
       OR strpos(lower(name), lower(@search::text)) > 0 OR strpos(lower(replaced_by), lower(@search::text)) > 0
       OR strpos(lower(proposed_by), lower(@search::text)) > 0)
ORDER BY (state = 'open') DESC, created_at DESC, id DESC
LIMIT @page_limit OFFSET @page_offset;

-- name: CountProposals :one
SELECT count(*) FROM proposals
WHERE (@state::text = '' OR state = @state::text)
  AND (@search::text = '' OR strpos(lower(product_key), lower(@search::text)) > 0
       OR strpos(lower(name), lower(@search::text)) > 0 OR strpos(lower(replaced_by), lower(@search::text)) > 0
       OR strpos(lower(proposed_by), lower(@search::text)) > 0);

-- The `local` product record of an entry, its document in jsonb's text form and its edit mark
-- ('' when it has none). An entry the merge joined from two `local` records has the one keyed
-- as the entry first, then the lowest key.
-- name: ProductLocalRecord :one
SELECT psr.record_key, sr.document::text AS document, coalesce(m.edit_mark, '')::text AS edit_mark
FROM product_source_records psr
JOIN source_records sr ON sr.source = psr.source AND sr.kind = psr.record_kind AND sr.key = psr.record_key
LEFT JOIN local_marks m ON m.kind = 'product' AND m.key = psr.record_key
WHERE psr.product_key = $1 AND psr.source = 'local' AND psr.record_kind = 'product'
ORDER BY (psr.record_key = psr.product_key) DESC, psr.record_key COLLATE "C"
LIMIT 1;

-- name: LocalProductKeys :many
SELECT key FROM source_records WHERE source = 'local' AND kind = 'product';

-- Living product owning an approved CPE name (part, vendor, product), if any.
-- name: LivingProductCPEOwner :one
SELECT c.product_key
FROM product_cpes c
JOIN products p ON p.key = c.product_key
WHERE p.retired_at IS NULL AND c.cpe_part = @cpe_part::text AND c.cpe_vendor = @cpe_vendor::text AND c.cpe_product = @cpe_product::text;

-- Living product owning a normalized port-scanner alias, if any.
-- name: LivingProductNmapAliasOwner :one
SELECT a.product_key
FROM product_nmap_aliases a
JOIN products p ON p.key = a.product_key
WHERE p.retired_at IS NULL AND a.normalized = $1;

-- Every name and alias of the living entries, the key's order first (Go normalises and
-- compares them: names.Normalize is NFKC and case folding, which SQL does not have).
-- name: LivingProductNames :many
SELECT u.product_key::text AS product_key, u.name::text AS name FROM (
    SELECT key AS product_key, name FROM products WHERE retired_at IS NULL
    UNION ALL
    SELECT n.product_key, n.name FROM product_names n JOIN products p ON p.key = n.product_key WHERE p.retired_at IS NULL
    UNION ALL
    SELECT a.product_key, a.alias FROM product_aliases a JOIN products p ON p.key = a.product_key WHERE p.retired_at IS NULL
) u
ORDER BY u.product_key COLLATE "C";

-- Every name and alias of the entry @key, living or retired (Go normalises and compares them).
-- name: EntryAllNames :many
SELECT name::text AS name FROM products WHERE key = @key
UNION ALL
SELECT name FROM product_names WHERE product_key = @key
UNION ALL
SELECT alias FROM product_aliases WHERE product_key = @key;

-- name: ProposalImported :one
SELECT EXISTS (SELECT 1 FROM proposals WHERE imported_from = @imported_from AND imported_id = @imported_id);

-- The open proposal an open one of this product (or new product's name) would clash with.
-- name: OpenProposalOf :one
SELECT id, product_key, name FROM proposals
WHERE state = 'open' AND ((@product_key::text <> '' AND product_key = @product_key::text)
    OR (@product_key::text = '' AND product_key = '' AND normalized_name = @normalized_name::text))
LIMIT 1;
