-- Curated network services (port protocols Nmap detects).

-- name: DeleteNetworkServicesNotIn :exec
DELETE FROM network_services
WHERE key NOT IN (SELECT jsonb_array_elements_text(@keys::jsonb));

-- name: UpsertNetworkServices :exec
INSERT INTO network_services (
    key, name, category, exposure, summary,
    nmap_names, implicit_tls_names, default_ports,
    products, security_notes, notices, updated_at
)
SELECT r.key, r.name, r.category, r.exposure, r.summary,
       r.nmap_names, r.implicit_tls_names, r.default_ports,
       r.products, r.security_notes, r.notices, @at::timestamptz
FROM jsonb_to_recordset(@rows::jsonb) AS r(
    key text, name text, category text, exposure text, summary text,
    nmap_names text[], implicit_tls_names text[], default_ports jsonb,
    products text[], security_notes text[], notices jsonb
)
ON CONFLICT (key) DO UPDATE SET
    name               = EXCLUDED.name,
    category           = EXCLUDED.category,
    exposure           = EXCLUDED.exposure,
    summary            = EXCLUDED.summary,
    nmap_names         = EXCLUDED.nmap_names,
    implicit_tls_names = EXCLUDED.implicit_tls_names,
    default_ports      = EXCLUDED.default_ports,
    products           = EXCLUDED.products,
    security_notes     = EXCLUDED.security_notes,
    notices            = EXCLUDED.notices,
    updated_at         = EXCLUDED.updated_at;

-- name: ListNetworkServices :many
SELECT
    key, name, category, exposure, summary,
    to_jsonb(nmap_names)::jsonb AS nmap_names,
    to_jsonb(implicit_tls_names)::jsonb AS implicit_tls_names,
    default_ports,
    to_jsonb(products)::jsonb AS products,
    to_jsonb(security_notes)::jsonb AS security_notes,
    notices,
    updated_at,
    COUNT(*) OVER ()::bigint AS total
FROM network_services
WHERE (@q::text = ''
    OR strpos(lower(key), lower(@q::text)) > 0
    OR strpos(lower(name), lower(@q::text)) > 0
    OR strpos(lower(summary), lower(@q::text)) > 0
    OR EXISTS (SELECT 1 FROM unnest(nmap_names) n WHERE strpos(lower(n), lower(@q::text)) > 0)
    OR EXISTS (SELECT 1 FROM jsonb_array_elements(default_ports) dp WHERE dp ->> 'port' = @q::text))
  AND (@category::text = '' OR category = @category::text)
  AND (@exposure::text = '' OR exposure = @exposure::text)
ORDER BY
    CASE WHEN @sort::text = 'exposure' THEN
        CASE exposure WHEN 'avoid_public' THEN 1 WHEN 'restricted' THEN 2 ELSE 3 END
    ELSE 0 END,
    CASE WHEN @sort::text = 'category' THEN category ELSE '' END,
    lower(name), key
LIMIT @page_limit::int OFFSET @page_offset::int;

-- name: CountNetworkServices :one
SELECT count(*)::bigint
FROM network_services
WHERE (@q::text = ''
    OR strpos(lower(key), lower(@q::text)) > 0
    OR strpos(lower(name), lower(@q::text)) > 0
    OR strpos(lower(summary), lower(@q::text)) > 0
    OR EXISTS (SELECT 1 FROM unnest(nmap_names) n WHERE strpos(lower(n), lower(@q::text)) > 0)
    OR EXISTS (SELECT 1 FROM jsonb_array_elements(default_ports) dp WHERE dp ->> 'port' = @q::text))
  AND (@category::text = '' OR category = @category::text)
  AND (@exposure::text = '' OR exposure = @exposure::text);

-- name: NetworkServiceByKey :one
SELECT
    key, name, category, exposure, summary,
    to_jsonb(nmap_names)::jsonb AS nmap_names,
    to_jsonb(implicit_tls_names)::jsonb AS implicit_tls_names,
    default_ports,
    to_jsonb(products)::jsonb AS products,
    to_jsonb(security_notes)::jsonb AS security_notes,
    notices,
    updated_at
FROM network_services
WHERE key = $1;

-- name: NetworkServiceAliasesExcept :many
SELECT key, to_jsonb(nmap_names)::jsonb AS nmap_names
FROM network_services
WHERE key <> $1;

-- name: LinkedProductsByKeys :many
SELECT key, name, (retired_at IS NOT NULL)::boolean AS retired
FROM products
WHERE key IN (SELECT jsonb_array_elements_text(@keys::jsonb))
ORDER BY key;

-- name: PublishNetworkServices :many
SELECT
    key, name, category, exposure, summary,
    to_jsonb(nmap_names)::jsonb AS nmap_names,
    to_jsonb(implicit_tls_names)::jsonb AS implicit_tls_names,
    default_ports,
    to_jsonb(products)::jsonb AS products,
    to_jsonb(security_notes)::jsonb AS security_notes,
    notices
FROM network_services
ORDER BY key COLLATE "C";
