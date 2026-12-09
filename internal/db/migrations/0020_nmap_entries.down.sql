DROP TABLE IF EXISTS nmap_entries;

DELETE FROM local_marks WHERE kind = 'nmap_ignore';

ALTER TABLE local_marks
    DROP CONSTRAINT local_marks_kind_check,
    ADD CONSTRAINT local_marks_kind_check
        CHECK (kind IN ('product', 'network_service'));

DELETE FROM source_input_heads WHERE source = 'nmap';
DELETE FROM catalogue_source_heads WHERE source = 'nmap';
DELETE FROM source_records WHERE source = 'nmap';
DELETE FROM imports WHERE source = 'nmap';

ALTER TABLE imports
    DROP CONSTRAINT imports_source_check,
    ADD CONSTRAINT imports_source_check
        CHECK (source IN ('wappalyzer', 'registry', 'companycollect', 'local', 'merge'));
