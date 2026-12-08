-- The icon files PulsarCatalog collects and publishes with the catalogue (docs/superpowers/
-- specs/2026-12-08-icons-published-design.md). There is no size limit on an icon.

-- One row per content: the same bytes named twice are stored once. A blob is removed only when
-- no ref names it and the newest published version does not list it (internal/store,
-- PruneIconBlobs), so a push of that version always finds its bytes.
CREATE TABLE icon_blobs (
    sha256       TEXT PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'), -- lowercase hex SHA-256 of data
    bytes        BIGINT NOT NULL CHECK (bytes = octet_length(data)),
    content_type TEXT NOT NULL CHECK (content_type IN ('image/svg+xml', 'image/png')),
    data         BYTEA NOT NULL
);

-- Which content a name has, per source: kind product (a Wappalyzer technology's icon) or
-- vendor (a companycollect vendor's logo); name is the file name the definitions use (for
-- example Nginx.svg, adobe.svg). An import replaces its source's rows. When two sources name
-- the same kind and name, the snapshot takes the source that comes first in the order the
-- fields have (source.FieldOrder).
CREATE TABLE icon_refs (
    source TEXT NOT NULL,
    kind   TEXT NOT NULL CHECK (kind IN ('product', 'vendor')),
    name   TEXT NOT NULL CHECK (name <> ''),
    sha256 TEXT NOT NULL REFERENCES icon_blobs (sha256),
    PRIMARY KEY (source, kind, name)
);
CREATE INDEX icon_refs_sha256 ON icon_refs (sha256);

-- The icon list of the newest published version, kept beside its file (published_file) and
-- replaced with it, so the push and the pruning read it from a table and not out of the gzip.
-- The reference to icon_blobs makes a make whose blob was removed meanwhile fail (it is made
-- again while pending) instead of recording a version whose bytes are gone.
CREATE TABLE published_icons (
    version      BIGINT NOT NULL REFERENCES published_versions (version),
    kind         TEXT NOT NULL,
    name         TEXT NOT NULL,
    sha256       TEXT NOT NULL REFERENCES icon_blobs (sha256),
    bytes        BIGINT NOT NULL,
    content_type TEXT NOT NULL,
    PRIMARY KEY (kind, name)
);
CREATE INDEX published_icons_sha256 ON published_icons (sha256);

-- The icon objects (v1/icons/<sha256>.<ext>) a target holds, written as each is uploaded: a
-- push that stops resumes where it was, and the page shows its progress. Cleared when the
-- target's endpoint, bucket or prefix changes (a new place holds nothing), and with the target.
CREATE TABLE publish_target_icons (
    target_id INTEGER NOT NULL REFERENCES publish_targets (id) ON DELETE CASCADE,
    sha256    TEXT NOT NULL,
    PRIMARY KEY (target_id, sha256)
);
