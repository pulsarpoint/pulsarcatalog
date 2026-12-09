-- Curated network services (port protocols Nmap detects).

-- name: DeleteNetworkServicesNotIn :exec
DELETE FROM network_services
WHERE key NOT IN (SELECT jsonb_array_elements_text(@keys::jsonb));

-- name: UpsertNetworkServices :exec
INSERT INTO network_services (
    key, name, category, exposure, summary,
    implicit_tls_names, default_ports,
    products, security_notes, notices, updated_at
)
SELECT r.key, r.name, r.category, r.exposure, r.summary,
       r.implicit_tls_names, r.default_ports,
       r.products, r.security_notes, r.notices, @at::timestamptz
FROM jsonb_to_recordset(@rows::jsonb) AS r(
    key text, name text, category text, exposure text, summary text,
    implicit_tls_names text[], default_ports jsonb,
    products text[], security_notes text[], notices jsonb
)
ON CONFLICT (key) DO UPDATE SET
    name               = EXCLUDED.name,
    category           = EXCLUDED.category,
    exposure           = EXCLUDED.exposure,
    summary            = EXCLUDED.summary,
    implicit_tls_names = EXCLUDED.implicit_tls_names,
    default_ports      = EXCLUDED.default_ports,
    products           = EXCLUDED.products,
    security_notes     = EXCLUDED.security_notes,
    notices            = EXCLUDED.notices,
    updated_at         = EXCLUDED.updated_at;

-- name: DeleteAllNetworkServiceAliases :exec
DELETE FROM network_service_aliases;

-- name: DeleteNetworkServiceAliasesByService :exec
DELETE FROM network_service_aliases WHERE service_key = $1;

-- name: InsertNetworkServiceAliases :exec
INSERT INTO network_service_aliases (alias, service_key)
SELECT r.alias, r.service_key
FROM jsonb_to_recordset(@rows::jsonb) AS r(alias text, service_key text);

-- name: FindConflictingNetworkServiceAliases :many
SELECT alias, service_key
FROM network_service_aliases
WHERE service_key <> @service_key::text
  AND alias IN (SELECT jsonb_array_elements_text(@aliases::jsonb))
ORDER BY alias COLLATE "C";

-- name: ListNetworkServices :many
SELECT
    ns.key, ns.name, ns.category, ns.exposure, ns.summary,
    COALESCE(
        (SELECT jsonb_agg(a.alias ORDER BY a.alias COLLATE "C")
         FROM network_service_aliases a
         WHERE a.service_key = ns.key),
        '[]'::jsonb
    )::jsonb AS nmap_names,
    to_jsonb(ns.implicit_tls_names)::jsonb AS implicit_tls_names,
    ns.default_ports,
    to_jsonb(ns.products)::jsonb AS products,
    to_jsonb(ns.security_notes)::jsonb AS security_notes,
    ns.notices,
    ns.updated_at,
    COUNT(*) OVER ()::bigint AS total
FROM network_services ns
WHERE (@q::text = ''
    OR strpos(lower(ns.key), lower(@q::text)) > 0
    OR strpos(lower(ns.name), lower(@q::text)) > 0
    OR strpos(lower(ns.summary), lower(@q::text)) > 0
    OR EXISTS (SELECT 1 FROM network_service_aliases a WHERE a.service_key = ns.key AND strpos(lower(a.alias), lower(@q::text)) > 0)
    OR EXISTS (SELECT 1 FROM jsonb_array_elements(ns.default_ports) dp WHERE dp ->> 'port' = @q::text))
  AND (@category::text = '' OR ns.category = @category::text)
  AND (@exposure::text = '' OR ns.exposure = @exposure::text)
ORDER BY
    CASE WHEN @sort::text = 'exposure' THEN
        CASE ns.exposure WHEN 'avoid_public' THEN 1 WHEN 'restricted' THEN 2 ELSE 3 END
    ELSE 0 END,
    CASE WHEN @sort::text = 'category' THEN ns.category ELSE '' END,
    lower(ns.name), ns.key
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountNetworkServices :one
SELECT count(*)::bigint
FROM network_services ns
WHERE (@q::text = ''
    OR strpos(lower(ns.key), lower(@q::text)) > 0
    OR strpos(lower(ns.name), lower(@q::text)) > 0
    OR strpos(lower(ns.summary), lower(@q::text)) > 0
    OR EXISTS (SELECT 1 FROM network_service_aliases a WHERE a.service_key = ns.key AND strpos(lower(a.alias), lower(@q::text)) > 0)
    OR EXISTS (SELECT 1 FROM jsonb_array_elements(ns.default_ports) dp WHERE dp ->> 'port' = @q::text))
  AND (@category::text = '' OR ns.category = @category::text)
  AND (@exposure::text = '' OR ns.exposure = @exposure::text);

-- name: NetworkServiceByKey :one
SELECT
    ns.key, ns.name, ns.category, ns.exposure, ns.summary,
    COALESCE(
        (SELECT jsonb_agg(a.alias ORDER BY a.alias COLLATE "C")
         FROM network_service_aliases a
         WHERE a.service_key = ns.key),
        '[]'::jsonb
    )::jsonb AS nmap_names,
    to_jsonb(ns.implicit_tls_names)::jsonb AS implicit_tls_names,
    ns.default_ports,
    to_jsonb(ns.products)::jsonb AS products,
    to_jsonb(ns.security_notes)::jsonb AS security_notes,
    ns.notices,
    ns.updated_at
FROM network_services ns
WHERE ns.key = $1;

-- name: LinkedProductsByKeys :many
SELECT key, name, (retired_at IS NOT NULL)::boolean AS retired
FROM products
WHERE key IN (SELECT jsonb_array_elements_text(@keys::jsonb))
ORDER BY key;

-- name: PublishNetworkServices :many
SELECT
    ns.key, ns.name, ns.category, ns.exposure, ns.summary,
    COALESCE(
        (SELECT jsonb_agg(a.alias ORDER BY a.alias COLLATE "C")
         FROM network_service_aliases a
         WHERE a.service_key = ns.key),
        '[]'::jsonb
    )::jsonb AS nmap_names,
    to_jsonb(ns.implicit_tls_names)::jsonb AS implicit_tls_names,
    ns.default_ports,
    to_jsonb(ns.products)::jsonb AS products,
    to_jsonb(ns.security_notes)::jsonb AS security_notes,
    ns.notices
FROM network_services ns
ORDER BY ns.key COLLATE "C";
