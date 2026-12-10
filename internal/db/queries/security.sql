-- name: SecFeed :one
SELECT * FROM sec_feeds WHERE name = $1;

-- name: SaveSecFeed :exec
INSERT INTO sec_feeds (name, version, imported_at, counts) VALUES (@name, @version, @imported_at, @counts)
ON CONFLICT (name) DO UPDATE SET version = EXCLUDED.version, imported_at = EXCLUDED.imported_at,
    counts = EXCLUDED.counts;
