-- The address ranges of the registry's providers, as their documents give them (each service's
-- evidence.ip_ranges), for the admin's Providers pages. The record document keeps the ranges out
-- (internal/sources/registry: a summary per service only), so the merge, the catalogue and the
-- published files never see them; these tables are written by the registry import, in the
-- transaction that writes the records.
--
-- provider_range_sets is one row per provider record whose ranges are stored: the hash of the
-- ranges the import was given (a provider whose ranges did not change is not written again);
-- how many entries were skipped because their CIDR did not parse; how many dates did not parse
-- and are stored empty (their range is kept); how many CIDRs had host bits set and are stored
-- as their block. It references the
-- record, so a provider that leaves the registry loses its ranges with its record; a record
-- without a row here was imported without its ranges (before this table existed), and the
-- registry poll imports the bucket again (internal/schedule/registry.go).
CREATE TABLE provider_range_sets (
    source      TEXT NOT NULL DEFAULT 'registry' CHECK (source = 'registry'),
    kind        TEXT NOT NULL DEFAULT 'provider' CHECK (kind = 'provider'),
    provider    TEXT NOT NULL PRIMARY KEY,
    ranges_hash TEXT NOT NULL,
    skipped          INTEGER NOT NULL CHECK (skipped >= 0),
    dates_unreadable INTEGER NOT NULL CHECK (dates_unreadable >= 0),
    masked           INTEGER NOT NULL CHECK (masked >= 0),
    FOREIGN KEY (source, kind, provider) REFERENCES source_records (source, kind, key) ON DELETE CASCADE
);

-- One row per range of a provider's service; ord is the range's place in the document (the
-- services in order, each service's ranges in order), which makes every sort stable. The
-- texts a document leaves out are ''; the dates it leaves out are NULL.
CREATE TABLE provider_ranges (
    provider       TEXT NOT NULL REFERENCES provider_range_sets (provider) ON DELETE CASCADE,
    ord            INTEGER NOT NULL,
    service_key    TEXT NOT NULL,
    cidr           CIDR NOT NULL,
    region         TEXT NOT NULL,
    feed_tag       TEXT NOT NULL,
    confidence     DOUBLE PRECISION NOT NULL,
    note           TEXT NOT NULL,
    source         TEXT NOT NULL,
    collector      TEXT NOT NULL,
    source_url     TEXT NOT NULL,
    source_version TEXT NOT NULL,
    status         TEXT NOT NULL,
    first_seen     DATE,
    last_seen      DATE,
    missing_since  DATE,
    removed_at     DATE,
    removal_action TEXT NOT NULL,
    restored_at    DATE,
    PRIMARY KEY (provider, ord)
);
-- "Which ranges contain this address" (>>=) and "which ranges overlap this block" (&&).
CREATE INDEX provider_ranges_cidr ON provider_ranges USING gist (cidr inet_ops);
