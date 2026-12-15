-- The rows the older binary never wrote go first: an ADP container's rows and the rows stored
-- only for their CPE names. What is left is one CNA row per ord of a CVE, so the old key holds.
-- The four "unchanged" marks the up migration cleared are not restored (they cannot be): a
-- record or NVD item the newer binary has not written since is read once more by the older one
-- and written back as it was. The match rows the newer binary wrote that the older one does not
-- (a negated node's vulnerable match) stay until their record or item changes. An ADP entry's CPE
-- names are match rows in both; what the older binary lacks is the sec_cna_affected rows of ADP
-- entries (deleted here) and the new columns.
DELETE FROM sec_cna_affected WHERE NOT named OR source <> 'cna';
ALTER TABLE sec_cna_affected DROP CONSTRAINT sec_cna_affected_pkey, ADD PRIMARY KEY (cve_id, ord);
ALTER TABLE sec_cna_affected
    DROP COLUMN named,
    DROP COLUMN changes,
    DROP COLUMN platforms,
    DROP COLUMN container,
    DROP COLUMN entry_ord,
    DROP COLUMN source;
DROP TABLE sec_cpe_configurations;
ALTER TABLE sec_cpe_matches
    DROP COLUMN affected_entry,
    DROP COLUMN configuration_ord;
