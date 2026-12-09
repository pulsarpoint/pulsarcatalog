-- The providers' address ranges (provider_ranges, provider_range_sets; migration 0016): written
-- by the registry import (internal/store/ranges.go), read by the Providers pages.
--
-- A search names a block (@net): an address is its host block (/32 or /128), and a range
-- matches when the two overlap (&&). Two CIDR blocks overlap only when one holds the other, so
-- the answer is the ranges that contain the block or the address, and the ranges inside the
-- block; the GiST index provider_ranges_cidr answers it. @search ('' when off) is a piece of the
-- region or the feed tag, any case.
--
-- KEEP IN STEP: the WHERE clauses of each list and its count.

-- name: RangeSetHashes :many
SELECT provider, ranges_hash FROM provider_range_sets;

-- name: UpsertRangeSet :exec
INSERT INTO provider_range_sets (provider, ranges_hash, skipped, dates_unreadable, masked)
VALUES (@provider, @ranges_hash, @skipped, @dates_unreadable, @masked)
ON CONFLICT (provider) DO UPDATE SET ranges_hash = EXCLUDED.ranges_hash, skipped = EXCLUDED.skipped,
    dates_unreadable = EXCLUDED.dates_unreadable, masked = EXCLUDED.masked;

-- name: DeleteProviderRanges :exec
DELETE FROM provider_ranges WHERE provider = @provider;

-- One provider's ranges in one statement: the rows are one JSON array (@rows) read with
-- jsonb_to_recordset, as UpsertRecords writes the records (sqlc's database/sql code passes an
-- array parameter through lib/pq, which this module does not use). Every field is there; a date
-- the document leaves out, or that the import could not read, is ''. No batch size: measured
-- 2026-12-09 against the LAN test server (internal/store/ranges_measure_test.go, build tag
-- measure), the first import of 57,538 ranges of six providers took 3.5 s, replacing all of
-- them 3.8 s, and replacing Microsoft's 30,455 alone 2.1 s. This statement is 1.7 s of
-- Microsoft's, and about 1 s of that is the 10.7 MB array crossing the network (sending it
-- alone took that long); the same rows through unnest of one array per column took 0.9 s.
-- provider-recon advances last_seen every day, so each day rewrites the rows of every provider
-- with ranges (the "every provider replaced" case: 3.8 s); at this size autovacuum copes with
-- the dead rows that leaves.
-- name: InsertProviderRanges :exec
INSERT INTO provider_ranges (provider, ord, service_key, cidr, region, feed_tag, confidence, note, source, collector,
    source_url, source_version, status, first_seen, last_seen, missing_since, removed_at, removal_action, restored_at)
SELECT @provider::text, u.ord, u.service_key, u.cidr, u.region, u.feed_tag, u.confidence, u.note, u.source, u.collector,
    u.source_url, u.source_version, u.status, NULLIF(u.first_seen, '')::date, NULLIF(u.last_seen, '')::date,
    NULLIF(u.missing_since, '')::date, NULLIF(u.removed_at, '')::date, u.removal_action, NULLIF(u.restored_at, '')::date
FROM jsonb_to_recordset(@rows::jsonb) AS u (ord int, service_key text, cidr cidr, region text, feed_tag text,
    confidence float8, note text, source text, collector text, source_url text, source_version text, status text,
    first_seen text, last_seen text, missing_since text, removed_at text, removal_action text, restored_at text);

-- The registry's provider records that have no stored ranges: imported before the ranges were
-- kept. The registry poll imports the bucket again while there is one.
-- name: RecordsWithoutRanges :one
SELECT count(*) FROM source_records sr
WHERE sr.source = 'registry' AND sr.kind = 'provider'
  AND NOT EXISTS (SELECT 1 FROM provider_range_sets s WHERE s.provider = sr.key);

-- A provider's ranges and the search across providers are each two statements: one with a
-- block (@net, an address being its host block) and one without (text or no search). A block
-- is a condition of its own, never "(@net = '' OR cidr && @net)": a statement the driver keeps
-- prepared falls to a generic plan, and that form cannot use the GiST index in one (measured:
-- internal/store/ranges_test.go, TestABlockIsAnsweredThroughTheIndexInAGenericPlan).

-- name: ListProviderRanges :many
SELECT r.ord, r.service_key, r.cidr::text AS cidr, r.region, r.feed_tag, r.confidence, r.note, r.source, r.collector,
    r.source_url, r.source_version, r.status, COALESCE(to_char(r.first_seen, 'YYYY-MM-DD'), '')::text AS first_seen,
    COALESCE(to_char(r.last_seen, 'YYYY-MM-DD'), '')::text AS last_seen,
    COALESCE(to_char(r.missing_since, 'YYYY-MM-DD'), '')::text AS missing_since,
    COALESCE(to_char(r.removed_at, 'YYYY-MM-DD'), '')::text AS removed_at, r.removal_action,
    COALESCE(to_char(r.restored_at, 'YYYY-MM-DD'), '')::text AS restored_at
FROM provider_ranges r
WHERE r.provider = @provider::text
  AND (@service::text = '' OR r.service_key = @service::text)
  AND (@status::text = '' OR r.status = @status::text)
  AND (@source::text = '' OR r.source = @source::text)
  AND (@search::text = '' OR strpos(lower(r.region), lower(@search::text)) > 0 OR strpos(lower(r.feed_tag), lower(@search::text)) > 0)
ORDER BY
    CASE WHEN @sort::text = 'service' THEN r.service_key END COLLATE "C",
    CASE WHEN @sort::text = 'first_seen' THEN r.first_seen END DESC NULLS LAST,
    CASE WHEN @sort::text = 'last_seen' THEN r.last_seen END DESC NULLS LAST,
    CASE WHEN @sort::text = 'removed_at' THEN r.removed_at END DESC NULLS LAST,
    r.cidr, r.ord
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountProviderRanges :one
SELECT count(*) FROM provider_ranges r
WHERE r.provider = @provider::text
  AND (@service::text = '' OR r.service_key = @service::text)
  AND (@status::text = '' OR r.status = @status::text)
  AND (@source::text = '' OR r.source = @source::text)
  AND (@search::text = '' OR strpos(lower(r.region), lower(@search::text)) > 0 OR strpos(lower(r.feed_tag), lower(@search::text)) > 0);

-- name: ListProviderRangesInBlock :many
SELECT r.ord, r.service_key, r.cidr::text AS cidr, r.region, r.feed_tag, r.confidence, r.note, r.source, r.collector,
    r.source_url, r.source_version, r.status, COALESCE(to_char(r.first_seen, 'YYYY-MM-DD'), '')::text AS first_seen,
    COALESCE(to_char(r.last_seen, 'YYYY-MM-DD'), '')::text AS last_seen,
    COALESCE(to_char(r.missing_since, 'YYYY-MM-DD'), '')::text AS missing_since,
    COALESCE(to_char(r.removed_at, 'YYYY-MM-DD'), '')::text AS removed_at, r.removal_action,
    COALESCE(to_char(r.restored_at, 'YYYY-MM-DD'), '')::text AS restored_at
FROM provider_ranges r
WHERE r.cidr && @net::cidr AND r.provider = @provider::text
  AND (@service::text = '' OR r.service_key = @service::text)
  AND (@status::text = '' OR r.status = @status::text)
  AND (@source::text = '' OR r.source = @source::text)
ORDER BY
    CASE WHEN @sort::text = 'service' THEN r.service_key END COLLATE "C",
    CASE WHEN @sort::text = 'first_seen' THEN r.first_seen END DESC NULLS LAST,
    CASE WHEN @sort::text = 'last_seen' THEN r.last_seen END DESC NULLS LAST,
    CASE WHEN @sort::text = 'removed_at' THEN r.removed_at END DESC NULLS LAST,
    masklen(r.cidr) DESC, r.cidr, r.ord
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountProviderRangesInBlock :one
SELECT count(*) FROM provider_ranges r
WHERE r.cidr && @net::cidr AND r.provider = @provider::text
  AND (@service::text = '' OR r.service_key = @service::text)
  AND (@status::text = '' OR r.status = @status::text)
  AND (@source::text = '' OR r.source = @source::text);

-- A provider's ranges by status, whatever the filter, and what its import could not take as
-- written. No row when the provider has no stored ranges.
-- name: ProviderRangeTotals :one
SELECT s.skipped, s.dates_unreadable, s.masked,
    count(r.ord) FILTER (WHERE r.status = 'active')::int AS active,
    count(r.ord) FILTER (WHERE r.status = 'missing')::int AS missing,
    count(r.ord) FILTER (WHERE r.status = 'removed')::int AS removed,
    count(r.ord) FILTER (WHERE r.status NOT IN ('active', 'missing', 'removed'))::int AS other
FROM provider_range_sets s LEFT JOIN provider_ranges r ON r.provider = s.provider
WHERE s.provider = @provider::text
GROUP BY s.skipped, s.dates_unreadable, s.masked;

-- Each service key of a provider that has ranges, with its ranges by status and the collectors
-- of its active ones.
-- name: ProviderRangeServices :many
SELECT r.service_key,
    count(*) FILTER (WHERE r.status = 'active')::int AS active,
    count(*) FILTER (WHERE r.status = 'missing')::int AS missing,
    count(*) FILTER (WHERE r.status = 'removed')::int AS removed,
    count(*) FILTER (WHERE r.status NOT IN ('active', 'missing', 'removed'))::int AS other,
    COALESCE(jsonb_agg(DISTINCT r.collector COLLATE "C" ORDER BY r.collector COLLATE "C") FILTER (WHERE r.status = 'active' AND r.collector <> ''), '[]'::jsonb)::jsonb AS feeds
FROM provider_ranges r WHERE r.provider = @provider::text
GROUP BY r.service_key ORDER BY r.service_key COLLATE "C";

-- name: ProviderRangeSources :many
SELECT r.source FROM provider_ranges r WHERE r.provider = @provider::text GROUP BY r.source ORDER BY r.source COLLATE "C";

-- Every provider's ranges in one list.
-- name: SearchRanges :many
SELECT r.provider, COALESCE(sr.document #>> '{document,display_name}', '')::text AS provider_name,
    r.ord, r.service_key, r.cidr::text AS cidr, r.region, r.feed_tag, r.confidence, r.note, r.source, r.collector,
    r.source_url, r.source_version, r.status, COALESCE(to_char(r.first_seen, 'YYYY-MM-DD'), '')::text AS first_seen,
    COALESCE(to_char(r.last_seen, 'YYYY-MM-DD'), '')::text AS last_seen,
    COALESCE(to_char(r.missing_since, 'YYYY-MM-DD'), '')::text AS missing_since,
    COALESCE(to_char(r.removed_at, 'YYYY-MM-DD'), '')::text AS removed_at, r.removal_action,
    COALESCE(to_char(r.restored_at, 'YYYY-MM-DD'), '')::text AS restored_at
FROM provider_ranges r
JOIN source_records sr ON sr.source = 'registry' AND sr.kind = 'provider' AND sr.key = r.provider
WHERE (@provider::text = '' OR r.provider = @provider::text)
  AND (@service::text = '' OR r.service_key = @service::text)
  AND (@status::text = '' OR r.status = @status::text)
  AND (@source::text = '' OR r.source = @source::text)
  AND (@search::text = '' OR strpos(lower(r.region), lower(@search::text)) > 0 OR strpos(lower(r.feed_tag), lower(@search::text)) > 0)
ORDER BY
    CASE WHEN @sort::text = 'service' THEN r.service_key END COLLATE "C",
    CASE WHEN @sort::text = 'first_seen' THEN r.first_seen END DESC NULLS LAST,
    CASE WHEN @sort::text = 'last_seen' THEN r.last_seen END DESC NULLS LAST,
    CASE WHEN @sort::text = 'removed_at' THEN r.removed_at END DESC NULLS LAST,
    r.cidr, r.provider COLLATE "C", r.ord
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountSearchRanges :one
SELECT count(*) FROM provider_ranges r
WHERE (@provider::text = '' OR r.provider = @provider::text)
  AND (@service::text = '' OR r.service_key = @service::text)
  AND (@status::text = '' OR r.status = @status::text)
  AND (@source::text = '' OR r.source = @source::text)
  AND (@search::text = '' OR strpos(lower(r.region), lower(@search::text)) > 0 OR strpos(lower(r.feed_tag), lower(@search::text)) > 0);

-- Every provider's ranges that overlap a block, the most specific first.
-- name: SearchRangesInBlock :many
SELECT r.provider, COALESCE(sr.document #>> '{document,display_name}', '')::text AS provider_name,
    r.ord, r.service_key, r.cidr::text AS cidr, r.region, r.feed_tag, r.confidence, r.note, r.source, r.collector,
    r.source_url, r.source_version, r.status, COALESCE(to_char(r.first_seen, 'YYYY-MM-DD'), '')::text AS first_seen,
    COALESCE(to_char(r.last_seen, 'YYYY-MM-DD'), '')::text AS last_seen,
    COALESCE(to_char(r.missing_since, 'YYYY-MM-DD'), '')::text AS missing_since,
    COALESCE(to_char(r.removed_at, 'YYYY-MM-DD'), '')::text AS removed_at, r.removal_action,
    COALESCE(to_char(r.restored_at, 'YYYY-MM-DD'), '')::text AS restored_at
FROM provider_ranges r
JOIN source_records sr ON sr.source = 'registry' AND sr.kind = 'provider' AND sr.key = r.provider
WHERE r.cidr && @net::cidr
  AND (@provider::text = '' OR r.provider = @provider::text)
  AND (@service::text = '' OR r.service_key = @service::text)
  AND (@status::text = '' OR r.status = @status::text)
  AND (@source::text = '' OR r.source = @source::text)
ORDER BY
    CASE WHEN @sort::text = 'service' THEN r.service_key END COLLATE "C",
    CASE WHEN @sort::text = 'first_seen' THEN r.first_seen END DESC NULLS LAST,
    CASE WHEN @sort::text = 'last_seen' THEN r.last_seen END DESC NULLS LAST,
    CASE WHEN @sort::text = 'removed_at' THEN r.removed_at END DESC NULLS LAST,
    masklen(r.cidr) DESC, r.cidr, r.provider COLLATE "C", r.ord
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountSearchRangesInBlock :one
SELECT count(*) FROM provider_ranges r
WHERE r.cidr && @net::cidr
  AND (@provider::text = '' OR r.provider = @provider::text)
  AND (@service::text = '' OR r.service_key = @service::text)
  AND (@status::text = '' OR r.status = @status::text)
  AND (@source::text = '' OR r.source = @source::text);

-- Every provider's ranges by status.
-- name: RangeTotals :one
SELECT count(*) FILTER (WHERE r.status = 'active')::int AS active,
    count(*) FILTER (WHERE r.status = 'missing')::int AS missing,
    count(*) FILTER (WHERE r.status = 'removed')::int AS removed,
    count(*) FILTER (WHERE r.status NOT IN ('active', 'missing', 'removed'))::int AS other
FROM provider_ranges r;

-- The providers that have ranges, by name, for the search's provider filter.
-- name: RangeProviders :many
SELECT sr.key AS slug, COALESCE(sr.document #>> '{document,display_name}', '')::text AS display_name
FROM source_records sr
WHERE sr.source = 'registry' AND sr.kind = 'provider' AND EXISTS (SELECT 1 FROM provider_ranges r WHERE r.provider = sr.key)
ORDER BY lower(COALESCE(sr.document #>> '{document,display_name}', '')) COLLATE "C", sr.key COLLATE "C";

-- Every service key and source some range has, for the search's filters.
-- name: RangeServiceKeys :many
SELECT r.service_key FROM provider_ranges r GROUP BY r.service_key ORDER BY r.service_key COLLATE "C";

-- name: RangeSources :many
SELECT r.source FROM provider_ranges r GROUP BY r.source ORDER BY r.source COLLATE "C";

-- A provider's name; no row when the registry has no such provider.
-- name: ProviderDisplayName :one
SELECT COALESCE(sr.document #>> '{document,display_name}', '')::text AS display_name
FROM source_records sr WHERE sr.source = 'registry' AND sr.kind = 'provider' AND sr.key = @provider::text;
