-- The records and NVD items not read since the last upgrade
DROP INDEX sec_nvd_pending;
DROP INDEX sec_cves_pending;

-- The mark of an import that is not whole
DROP TABLE sec_imports_open;

-- The set and its parts
DROP TABLE sec_set;
DROP TABLE sec_set_parts;
