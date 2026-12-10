-- How many icons a version names, by kind (a product's icon, a vendor's logo), and in how many
-- distinct files: written with the version (store.RecordVersion), so the admin shows them for
-- every version without reading its file. A version made before this migration has NULL: its
-- icon list was not kept beside it, except the newest version's (published_icons), which is
-- counted here.
ALTER TABLE published_versions
    ADD COLUMN icon_names_product BIGINT,
    ADD COLUMN icon_names_vendor BIGINT,
    ADD COLUMN icon_files BIGINT;

UPDATE published_versions v SET
    icon_names_product = (SELECT count(*) FROM published_icons p WHERE p.version = v.version AND p.kind = 'product'),
    icon_names_vendor = (SELECT count(*) FROM published_icons p WHERE p.version = v.version AND p.kind = 'vendor'),
    icon_files = (SELECT count(DISTINCT sha256) FROM published_icons p WHERE p.version = v.version)
WHERE v.version = (SELECT version FROM published_file);
