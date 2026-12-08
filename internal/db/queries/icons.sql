-- The icon files (internal/store/icons.go). A list goes in as one JSON array, not one round
-- trip per row; a blob's bytes go in one statement each (bytea, never JSON).

-- Which of the given contents are stored already.
-- name: IconBlobsThere :many
SELECT sha256 FROM icon_blobs WHERE sha256 IN (SELECT jsonb_array_elements_text(@shas::jsonb));

-- name: InsertIconBlob :exec
INSERT INTO icon_blobs (sha256, bytes, content_type, data) VALUES (@sha256, @bytes, @content_type, @data)
ON CONFLICT (sha256) DO NOTHING;

-- name: DeleteIconRefs :exec
DELETE FROM icon_refs WHERE source = $1;

-- rows: [{"kind", "name", "sha256"}]
-- name: InsertIconRefs :exec
INSERT INTO icon_refs (source, kind, name, sha256)
SELECT @source, r.kind, r.name, r.sha256 FROM jsonb_to_recordset(@rows::jsonb) AS r(kind TEXT, name TEXT, sha256 TEXT);

-- A blob no ref names and the newest published version does not list.
-- name: PruneIconBlobs :execrows
DELETE FROM icon_blobs b
WHERE NOT EXISTS (SELECT 1 FROM icon_refs r WHERE r.sha256 = b.sha256)
  AND NOT EXISTS (SELECT 1 FROM published_icons p WHERE p.sha256 = b.sha256);

-- name: IconBlob :one
SELECT data, content_type FROM icon_blobs WHERE sha256 = $1;

-- Every ref with its blob's size and type, for the snapshot (which takes one per kind and name).
-- name: PublishIconRefs :many
SELECT r.source, r.kind, r.name, r.sha256, b.bytes, b.content_type
FROM icon_refs r JOIN icon_blobs b ON b.sha256 = r.sha256
ORDER BY r.kind, r.name, r.source;

-- name: DeletePublishedIcons :exec
DELETE FROM published_icons;

-- rows: [{"kind", "name", "sha256", "bytes", "content_type"}]
-- name: InsertPublishedIcons :exec
INSERT INTO published_icons (version, kind, name, sha256, bytes, content_type)
SELECT @version, r.kind, r.name, r.sha256, r.bytes, r.content_type
FROM jsonb_to_recordset(@rows::jsonb) AS r(kind TEXT, name TEXT, sha256 TEXT, bytes BIGINT, content_type TEXT);

-- The objects of version's list: one per content.
-- name: PublishedIconObjects :many
SELECT DISTINCT sha256, content_type FROM published_icons WHERE version = $1 ORDER BY sha256;

-- name: PublishedIconCount :one
SELECT count(DISTINCT sha256) FROM published_icons;

-- name: TargetIcons :many
SELECT sha256 FROM publish_target_icons WHERE target_id = $1;

-- The target holds the object of sha256: recorded only while the target is where the push
-- read it. FOR SHARE: an edit that moves the target waits for this insert's commit, and then
-- clears the rows; an insert that waits for an edit reads the target again after it.
-- name: TargetIconPushed :execrows
INSERT INTO publish_target_icons (target_id, sha256)
SELECT t.id, @sha256 FROM publish_targets t
WHERE t.id = @id AND t.endpoint_key = @endpoint_key AND t.bucket = @bucket AND t.prefix = @prefix
FOR SHARE
ON CONFLICT (target_id, sha256) DO UPDATE SET sha256 = EXCLUDED.sha256;

-- How many objects of the newest version's list each target holds.
-- name: TargetIconsPushed :many
SELECT target_id, count(*)::bigint AS pushed FROM publish_target_icons
WHERE sha256 IN (SELECT sha256 FROM published_icons)
GROUP BY target_id;

-- The place of a target, locked for an edit (a push's record of an icon waits for it).
-- name: LockPublishTargetPlace :one
SELECT endpoint_key, bucket, prefix FROM publish_targets WHERE id = $1 FOR UPDATE;

-- name: ClearTargetIcons :exec
DELETE FROM publish_target_icons WHERE target_id = $1;
