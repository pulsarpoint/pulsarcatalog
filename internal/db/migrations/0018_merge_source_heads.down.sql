DROP TABLE IF EXISTS catalogue_source_heads;
DROP TABLE IF EXISTS source_input_heads;
ALTER TABLE imports DROP CONSTRAINT IF EXISTS imports_source_id_key;
