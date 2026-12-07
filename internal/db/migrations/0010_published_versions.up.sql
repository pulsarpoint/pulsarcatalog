-- The versions published to the bucket (v1/versions/<version>.json.gz), one row per version
-- whose snapshot and latest.json were written. Numbers come from published_version_seq and
-- only grow: a number taken by a publish that failed is never used again, so an uploaded file
-- is never overwritten. Gaps are allowed; a reader only compares versions.
CREATE SEQUENCE published_version_seq AS BIGINT START 1;
CREATE TABLE published_versions (
    version        BIGINT PRIMARY KEY,
    content_sha256 TEXT NOT NULL,
    file_sha256    TEXT NOT NULL,
    bytes          BIGINT NOT NULL,
    created_at     TIMESTAMPTZ(3) NOT NULL,
    report         JSONB NOT NULL
);
-- One row. pending is set in the same transaction as every merge and every change of a
-- replaced_by, and taken by a publish; a failed publish sets it again with last_error (never
-- a bucket name or an endpoint). It starts true, so the first start publishes.
CREATE TABLE publish_state (
    "only"     BOOLEAN PRIMARY KEY DEFAULT true CHECK ("only"), -- ONLY is a reserved word
    pending    BOOLEAN NOT NULL,
    last_error TEXT NOT NULL DEFAULT ''
);
INSERT INTO publish_state (pending) VALUES (true);
