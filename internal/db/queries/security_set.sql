-- The published security set (internal/store/security_set.go). The rows of the parts are read
-- by statements the store streams (sqlc's database/sql code reads a whole result into a slice);
-- these are the set's own small statements.

-- The seven lists the set carries, as sec_feeds has them (a list never imported has no row).
-- name: SecSetFeeds :many
SELECT name, version, imported_at FROM sec_feeds
WHERE name IN ('cvelist', 'nvd', 'kev', 'epss', 'exploitdb', 'metasploit', 'pocgithub');

-- The CVEs whose record (left_out_records) or NVD item (left_out_nvd) was not read since the last
-- upgrade: their rows are left out of the set (amendment 3).
-- name: SecSetLeftOut :one
SELECT (SELECT count(*) FROM sec_cves WHERE record_hash = '')::bigint AS left_out_records,
       (SELECT count(*) FROM sec_nvd WHERE item_hash = '')::bigint AS left_out_nvd;

-- A part kept once: the same bytes have the same name.
-- name: KeepSecSetPart :exec
INSERT INTO sec_set_parts (sha256, name, bytes, rows, data, made_at)
VALUES (@sha256, @name, @bytes, @rows, @data, @made_at)
ON CONFLICT (sha256) DO NOTHING;

-- How many of the parts named (a JSON array of sha256) are kept.
-- name: CountSecSetParts :one
SELECT count(*) FROM sec_set_parts WHERE sha256 IN (SELECT jsonb_array_elements_text(@shas::jsonb));

-- name: SaveSecSet :exec
INSERT INTO sec_set ("only", pointer, made_at, maker, left_out_records, left_out_nvd)
VALUES (true, @pointer, @made_at, @maker, @left_out_records, @left_out_nvd)
ON CONFLICT ("only") DO UPDATE SET pointer = EXCLUDED.pointer, made_at = EXCLUDED.made_at, maker = EXCLUDED.maker,
    left_out_records = EXCLUDED.left_out_records, left_out_nvd = EXCLUDED.left_out_nvd;

-- Every part the stored pointer does not name (a JSON array of sha256) goes.
-- name: DeleteSecSetPartsNotIn :exec
DELETE FROM sec_set_parts WHERE sha256 NOT IN (SELECT jsonb_array_elements_text(@shas::jsonb));

-- name: SecSet :one
SELECT pointer, made_at, maker, left_out_records, left_out_nvd FROM sec_set;

-- name: SecSetPartData :one
SELECT data FROM sec_set_parts WHERE sha256 = @sha256;

-- Every part the stored pointer does not name goes (every part when no set is stored); a stored
-- pointer that is not JSON keeps them all. The make runs it, under its lock, before it reads.
-- name: DropUnnamedSecSetParts :execrows
DELETE FROM sec_set_parts
WHERE NOT EXISTS (SELECT 1 FROM sec_set WHERE NOT pg_input_is_valid(pointer, 'jsonb'))
  AND sha256 NOT IN (SELECT jsonb_path_query(pointer::jsonb, 'lax $.parts[*].sha256') #>> '{}'
                     FROM sec_set WHERE pg_input_is_valid(pointer, 'jsonb'));
