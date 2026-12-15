-- The refused names go; the older binary only counts them. The marks the up migration cleared
-- are not restored (they cannot be): a record or NVD item not written since is read once more by
-- the older binary and written back as it was.
DROP TABLE sec_cpe_refused;
