ALTER TABLE publish_targets
    DROP COLUMN nuclei_cleanup_failed,
    DROP COLUMN nuclei_ahead,
    DROP COLUMN nuclei_error,
    DROP COLUMN nuclei_pushed_at,
    DROP COLUMN nuclei_pointer,
    DROP COLUMN nuclei_revision,
    DROP COLUMN nuclei;
DROP TABLE sec_nuclei_archives;
DROP TABLE sec_nuclei_files;
DROP TABLE sec_nuclei_contents;
DROP TABLE sec_nuclei_templates;
DROP TABLE sec_nuclei_reads;
DROP TABLE nuclei_state;
DROP TABLE nuclei_decisions;
DROP TABLE nuclei_sources;
DELETE FROM schedule_runs WHERE name LIKE 'nuclei-source-%';
