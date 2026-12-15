-- The published security set (docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md,
-- "The published set (the contract)" and "Making and pushing the set"; plan
-- docs/superpowers/plans/2026-12-15-security-published-set.md). Every table here is sec_ data:
-- left out of backups (--exclude-table-data=sec_*), empty after a restore, filled again by the
-- imports and the next make.

-- ============================================================================================
-- The set and its parts
-- ============================================================================================

-- One row per part kept: its bytes (gzip-compressed JSON Lines), named by the SHA-256 of those
-- bytes. A part the stored pointer does not name is deleted when the pointer is replaced.
CREATE TABLE sec_set_parts (
    sha256  TEXT PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    name    TEXT NOT NULL,
    bytes   BIGINT NOT NULL,
    rows    BIGINT NOT NULL,
    data    BYTEA NOT NULL,
    made_at TIMESTAMPTZ(3) NOT NULL
);

-- The stored set: at most one row. pointer is latest.json exactly as a push writes it; maker is
-- the secset.Maker that made it; the two counts are the CVEs whose record (left_out_records) or
-- NVD item (left_out_nvd) was not read since the last upgrade, whose rows the set leaves out.
CREATE TABLE sec_set (
    "only"           BOOLEAN PRIMARY KEY DEFAULT true CHECK ("only"),
    pointer          TEXT NOT NULL,      -- latest.json exactly as a push writes it
    made_at          TIMESTAMPTZ(3) NOT NULL,
    maker            INT NOT NULL,
    left_out_records BIGINT NOT NULL DEFAULT 0,
    left_out_nvd     BIGINT NOT NULL DEFAULT 0
);

-- ============================================================================================
-- The mark of an import that is not whole (amendment 12)
-- ============================================================================================

-- A list whose import has written rows that its recorded version does not cover (amendment 12).
-- An import of the CVE list or the NVD writes the row, in a statement of its own, before its
-- first batch; the statement that records the list's version (SaveSecFeed) deletes it. No set
-- is made while a row exists, and the list's next run takes no shortcut.
CREATE TABLE sec_imports_open (
    feed      TEXT PRIMARY KEY CHECK (feed IN ('cvelist', 'nvd')),
    opened_at TIMESTAMPTZ(3) NOT NULL
);
-- Nothing says whether an earlier run of this database stopped half-way: both are open until
-- each list's next whole run (which skips the records already stored whole by their hash).
INSERT INTO sec_imports_open (feed, opened_at) VALUES ('cvelist', now()), ('nvd', now());

-- The records and NVD items not read since the last upgrade (hash ''), whose rows the set
-- leaves out and counts (left_out_records, left_out_nvd): few after the first whole runs, so the
-- counts of each make read only these.
CREATE INDEX sec_cves_pending ON sec_cves (id) WHERE record_hash = '';
CREATE INDEX sec_nvd_pending ON sec_nvd (cve_id) WHERE item_hash = '';

-- ============================================================================================
-- A target's security set
-- ============================================================================================

-- security: the target takes the set ("Security data", off by default). security_pointer is the
-- latest.json text it was last left holding, security_pushed_at when that text was written to
-- it; security_error the last push's failure; security_cleanup_failed the old parts the last
-- cleanup could not delete. All but the switch are cleared when the target moves to another place.
ALTER TABLE publish_targets
    ADD COLUMN security BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN security_pointer TEXT NOT NULL DEFAULT '',
    ADD COLUMN security_pushed_at TIMESTAMPTZ(3),
    ADD COLUMN security_error TEXT NOT NULL DEFAULT '',
    ADD COLUMN security_cleanup_failed INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN security_verified_at TIMESTAMPTZ(3);  -- when a listing last showed every part of security_pointer there
