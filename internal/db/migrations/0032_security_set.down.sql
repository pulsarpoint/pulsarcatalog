-- A target's security set
ALTER TABLE publish_targets
    DROP COLUMN security_verified_at,
    DROP COLUMN security_cleanup_failed,
    DROP COLUMN security_error,
    DROP COLUMN security_pushed_at,
    DROP COLUMN security_pointer,
    DROP COLUMN security;

-- The records and NVD items not read since the last upgrade
DROP INDEX sec_nvd_pending;
DROP INDEX sec_cves_pending;

-- The mark of an import that is not whole
DROP TABLE sec_imports_open;

-- The set and its parts
DROP TABLE sec_set;
DROP TABLE sec_set_parts;
