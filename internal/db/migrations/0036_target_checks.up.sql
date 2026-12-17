-- 0036 up: what a check found on a location's bucket, one row per location and kind: the
-- pointer text read, and how many of the files it names this database could compare and how
-- many of those were missing or of another size. Not named sec_*: a backup keeps it.
CREATE TABLE target_checks (
    target_id  INTEGER NOT NULL REFERENCES publish_targets (id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CHECK (kind IN ('catalogue', 'templates', 'security')),
    checked_at TIMESTAMPTZ(3) NOT NULL,
    found      TEXT NOT NULL CHECK (found IN ('pointer', 'none', 'unreadable', 'error')),
    pointer    TEXT NOT NULL DEFAULT '',
    files      INTEGER NOT NULL DEFAULT 0,
    missing    INTEGER NOT NULL DEFAULT 0,
    error      TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (target_id, kind)
);
