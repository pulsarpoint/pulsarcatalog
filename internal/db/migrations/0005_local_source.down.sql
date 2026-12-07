-- The source 'local' goes back to 'pulsarprotect' (and the CHECK with it). The folding of the
-- html_pattern record into the Apache Tomcat product record is NOT reversed: the patterns stay
-- in the product document as html_patterns, and detection fingerprints are not recomputed
-- (the next merge replaces them).

ALTER TABLE imports DROP CONSTRAINT imports_source_check;
UPDATE imports SET source = 'pulsarprotect' WHERE source = 'local';
UPDATE source_records SET source = 'pulsarprotect' WHERE source = 'local';
UPDATE product_names SET source = 'pulsarprotect' WHERE source = 'local';
UPDATE product_aliases SET source = 'pulsarprotect' WHERE source = 'local';
UPDATE product_source_records SET source = 'pulsarprotect' WHERE source = 'local';
UPDATE field_values SET source = 'pulsarprotect' WHERE source = 'local';
UPDATE categories SET source = 'pulsarprotect' WHERE source = 'local';
UPDATE detections SET source = 'pulsarprotect' WHERE source = 'local';
UPDATE products SET sources = array_replace(sources, 'local', 'pulsarprotect') WHERE 'local' = ANY (sources);
UPDATE vendors SET sources = array_replace(sources, 'local', 'pulsarprotect') WHERE 'local' = ANY (sources);
ALTER TABLE imports ADD CONSTRAINT imports_source_check
    CHECK (source IN ('wappalyzer', 'registry', 'companycollect', 'pulsarprotect', 'merge'));
