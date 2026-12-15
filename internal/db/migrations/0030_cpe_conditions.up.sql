-- The conditions of a CVE's CPE names (docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md,
-- plan docs/superpowers/plans/2026-12-15-cpe-conditions-in-the-importers.md): the importers keep
-- the whole applicability expression where it says more than its vulnerable names (a product
-- vulnerable only on a platform), and every "affected" entry of a CVE record that lists CPE
-- names. All of it is sec_ data: public, importable again, left out of backups. The CVE page
-- reads it (sec_cpe_configurations for what a match requires, the new columns of
-- sec_cna_affected for its "Affected, by the publisher" card); sec_cpe_matches keeps its meaning
-- (one row per vulnerable match the cpe package reads).

-- Where a match row came from. configuration_ord is the position of the stored configuration
-- (sec_cpe_configurations) the match belongs to, NULL when its configuration says no more than
-- its vulnerable matches and is not stored; affected_entry is the position of the affected
-- entry of the CVE record whose cpes gave the name, NULL when it came from no such entry.
ALTER TABLE sec_cpe_matches
    ADD COLUMN configuration_ord INT,
    ADD COLUMN affected_entry INT;

-- One stored applicability expression of a CVE, from the NVD, a CNA or an ADP, as the JSON of
-- security.ConfigExpr. configuration_ord counts every configuration of the CVE and source, stored
-- or not; container is the short name of the organisation whose container gave it ('' for the
-- NVD). No reference to sec_cves: the feeds are imported in any order (as sec_cpe_matches).
CREATE TABLE sec_cpe_configurations (
    cve_id            TEXT NOT NULL,
    source            TEXT NOT NULL CHECK (source IN ('nvd', 'cna', 'adp')),
    configuration_ord INT NOT NULL,
    container         TEXT NOT NULL DEFAULT '',
    configuration     JSONB NOT NULL,
    PRIMARY KEY (cve_id, source, configuration_ord)
);

-- The affected entries of a CVE record now come from the ADP containers too, and an entry is
-- stored when it lists CPE names even if it has no usable product name. source says whose
-- container gave the row; entry_ord is the entry's position among the CVE's entries of that
-- source (stored or not); container the organisation's short name; platforms and changes the
-- entry's lists, as JSON arrays. named is false for a row stored only for its CPE names: every
-- reader that existed before reads only the rows with named, which are what the table held
-- until now (the CNA's own rows). The rows that exist are all of that kind, so the defaults
-- describe them. ord becomes one counter per CVE and source, so the key takes the source.
ALTER TABLE sec_cna_affected
    ADD COLUMN source    TEXT NOT NULL DEFAULT 'cna' CHECK (source IN ('cna', 'adp')),
    ADD COLUMN entry_ord INT NOT NULL DEFAULT 0,
    ADD COLUMN container TEXT NOT NULL DEFAULT '',
    ADD COLUMN platforms JSONB NOT NULL DEFAULT '[]',
    ADD COLUMN changes   JSONB NOT NULL DEFAULT '[]',
    ADD COLUMN named     BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE sec_cna_affected DROP CONSTRAINT sec_cna_affected_pkey, ADD PRIMARY KEY (cve_id, source, ord);

-- Every stored record is read again once: all four "unchanged" marks. The rows stored before
-- the upgrade have none of the new columns filled, and four independent checks would each skip
-- a record whose source did not change: the CVE record's hash (sec_cves.record_hash), the NVD
-- item's hash (sec_nvd.item_hash), the NVD year file's hash (sec_nvd_files) and the release or
-- version a feed was last imported at (sec_feeds.version of 'cvelist' and 'nvd'). Clearing all
-- four makes the next run of each import read and write every record again, so the records
-- already stored get their conditions then.
UPDATE sec_cves SET record_hash = '';
UPDATE sec_nvd SET item_hash = '';
DELETE FROM sec_nvd_files;
UPDATE sec_feeds SET version = '' WHERE name IN ('cvelist', 'nvd');
