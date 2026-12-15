-- The CPE names the cpe package refuses (docs/superpowers/specs/2026-12-14-security-data-in-pulsarprotect-design.md,
-- "Keeping the conditions"): until now such a name was kept only inside a stored expression, and
-- in a plain list of vulnerable names or an affected entry's list it was only counted, so the CVE
-- page could not tell "a name of this CVE could not be read" from "the source named nothing".
-- sec_ data: public, importable again, left out of backups.

-- One row per CPE name of a CVE that the cpe package refused, wherever it stood: in a
-- configuration (kept or not) or in an affected entry's list. Nothing is matched against these
-- rows; they say that the source named something this database could not read. criteria is the
-- text as written, each U+0000 replaced by U+FFFD, '(no criteria)' when the source gave none, cut
-- to 512 bytes. No reference to sec_cves: the feeds are imported in any order (as sec_cpe_matches).
CREATE TABLE sec_cpe_refused (
    cve_id            TEXT NOT NULL,
    source            TEXT NOT NULL CHECK (source IN ('nvd', 'cna', 'adp')),
    ord               INT NOT NULL,              -- one counter per CVE and source, in the source's order
    container         TEXT NOT NULL DEFAULT '',  -- the organisation's short name ('' for the NVD)
    vulnerable        BOOLEAN NOT NULL,          -- false: a name that was only a requirement
    configuration_ord INT,                       -- the configuration it stood in (counted as sec_cpe_matches counts it), or NULL
    affected_entry    INT,                       -- the affected entry whose cpes listed it (entry_ord), or NULL
    criteria          TEXT NOT NULL,             -- as written; see above
    PRIMARY KEY (cve_id, source, ord),
    CHECK ((configuration_ord IS NULL) <> (affected_entry IS NULL))
);

-- Every stored record is read again once, so the records already stored fill this table: the
-- same four "unchanged" marks 0030 clears (the CVE record's hash, the NVD item's hash, the NVD
-- year files' hashes, the two feeds' versions). Only a mark that is set is cleared: applied
-- together with 0030 these change nothing (0030 has just cleared all four, and no row is
-- rewritten); applied to a database that already imported after 0030 they force the one read.
UPDATE sec_cves SET record_hash = '' WHERE record_hash <> '';
UPDATE sec_nvd SET item_hash = '' WHERE item_hash <> '';
DELETE FROM sec_nvd_files;
UPDATE sec_feeds SET version = '' WHERE name IN ('cvelist', 'nvd') AND version <> '';
