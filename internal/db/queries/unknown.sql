-- The unknown names a client sent. A client's rows are replaced whole.

-- name: DeleteUnknownNames :exec
DELETE FROM unknown_names WHERE client = $1;

-- name: InsertUnknownName :exec
INSERT INTO unknown_names (client, normalized, name, places, domains, first_seen, last_seen, sample, received_at)
VALUES (@client, @normalized, @name, ARRAY(SELECT jsonb_array_elements_text(@places::jsonb)), @domains, @first_seen, @last_seen, @sample, @received_at);

-- The list: one row per normalized name across clients. The search and the place filter are
-- literal (strpos, ANY) and are tested on the whole group, so a name's sum of domains does
-- not change with the filter.
-- KEEP IN STEP: the HAVING clause of ListUnknownNames and of CountUnknownNames must be edited together.
-- name: ListUnknownNames :many
SELECT u.normalized, (array_agg(u.name ORDER BY u.last_seen DESC, u.client))[1]::text AS name,
    to_jsonb(array_agg(u.client ORDER BY u.client)) AS clients,
    COALESCE((SELECT jsonb_agg(p ORDER BY p) FROM (SELECT DISTINCT unnest(x.places) AS p FROM unknown_names x
        WHERE x.normalized = u.normalized) d), '[]'::jsonb)::jsonb AS places,
    sum(u.domains)::bigint AS domains, min(u.first_seen)::timestamptz AS first_seen, max(u.last_seen)::timestamptz AS last_seen
FROM unknown_names u
GROUP BY u.normalized
HAVING (@search::text = '' OR strpos(lower(u.normalized), lower(@search::text)) > 0
        OR bool_or(strpos(lower(u.name), lower(@search::text)) > 0))
   AND (@place::text = '' OR bool_or(@place::text = ANY (u.places)))
ORDER BY
    CASE WHEN @sort::text IN ('', 'domains') THEN sum(u.domains) END DESC,
    CASE WHEN @sort::text = 'last_seen' THEN max(u.last_seen) END DESC,
    CASE WHEN @sort::text = 'name' THEN lower((array_agg(u.name ORDER BY u.last_seen DESC, u.client))[1]) END,
    u.normalized
LIMIT @page_limit OFFSET @page_offset;

-- name: CountUnknownNames :one
SELECT count(*) FROM (
    SELECT 1 FROM unknown_names u
    GROUP BY u.normalized
    HAVING (@search::text = '' OR strpos(lower(u.normalized), lower(@search::text)) > 0
            OR bool_or(strpos(lower(u.name), lower(@search::text)) > 0))
       AND (@place::text = '' OR bool_or(@place::text = ANY (u.places)))
) g;

-- name: UnknownNameClients :many
SELECT client, name, to_jsonb(places) AS places, domains, first_seen, last_seen, sample, received_at
FROM unknown_names WHERE normalized = $1 ORDER BY client;
