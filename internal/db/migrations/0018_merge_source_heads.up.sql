-- Allow composite foreign keys proving each tracked source head references an import of
-- that exact source.
ALTER TABLE imports ADD CONSTRAINT imports_source_id_key UNIQUE (source, id);

-- The exact import whose records currently live in source_records for each source.
-- Updated under lockCatalogue whenever a source commits new records; generation increases
-- monotonically on each committed input write even when an earlier running import ID commits
-- after a higher import ID.
CREATE TABLE source_input_heads (
    source     TEXT PRIMARY KEY CHECK (source <> 'merge'),
    import_id  BIGINT NOT NULL,
    version    TEXT NOT NULL,
    generation BIGINT NOT NULL DEFAULT 1,
    FOREIGN KEY (source, import_id) REFERENCES imports (source, id) ON UPDATE CASCADE
);

-- The exact per-source input heads materialized by the last successful merge.
-- Replaced atomically inside mergeIn's transaction so PublishSourceVersions always reports
-- the exact source versions present in the merged tables and a failed merge leaves the
-- previous provenance intact.
CREATE TABLE catalogue_source_heads (
    source     TEXT PRIMARY KEY CHECK (source <> 'merge'),
    import_id  BIGINT NOT NULL,
    version    TEXT NOT NULL,
    generation BIGINT NOT NULL,
    merged_at  TIMESTAMPTZ(3) NOT NULL,
    FOREIGN KEY (source, import_id) REFERENCES imports (source, id) ON UPDATE CASCADE
);

-- Backfill existing databases from historical imports rows.
INSERT INTO source_input_heads (source, import_id, version, generation)
SELECT DISTINCT ON (source) source, id, version, 1
FROM imports
WHERE source <> 'merge' AND status NOT IN ('running', 'failed')
ORDER BY source, id DESC;

INSERT INTO catalogue_source_heads (source, import_id, version, generation, merged_at)
SELECT DISTINCT ON (source) source, id, version, 1, COALESCE(finished_at, started_at)
FROM imports
WHERE source <> 'merge' AND status = 'merged'
ORDER BY source, id DESC;

-- If a source has an unmerged newest import on upgrade, advance its input generation ahead
-- of catalogue_source_heads so UnmergedImports picks it up.
UPDATE source_input_heads s
SET generation = 2
WHERE NOT EXISTS (
    SELECT 1 FROM catalogue_source_heads c
    WHERE c.source = s.source AND c.import_id = s.import_id
);
