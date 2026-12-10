-- The source companycollect is renamed custom (PulsarCatalog's own technologies and vendors, built into the
-- service: definitions/custom/). Every stored source name is rewritten; nothing keeps the old one.
-- Left as it is: the record of the versions already published (published_versions.report and
-- published_file.file), which says what was published, and those bytes are out.
--
-- The merged tables are rewritten here, not left to the next merge: a merge rewrites only the
-- living products' and vendors' rows, so a retired product's sources and names would keep the
-- old name. A rule's fingerprint holds its source (the zero-byte separated parts of the code's
-- Detection.Fingerprint, the constraints as canonical JSON: keys in byte order, no spaces), so
-- the rules of the source get it again with the new name.

CREATE FUNCTION pg_temp.canonical_json(j jsonb) RETURNS text LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
    RETURN CASE jsonb_typeof(j)
        WHEN 'object' THEN '{' || COALESCE((SELECT string_agg(to_json(k)::text || ':' || pg_temp.canonical_json(v), ','
            ORDER BY k COLLATE "C") FROM jsonb_each(j) AS e (k, v)), '') || '}'
        WHEN 'array' THEN '[' || COALESCE((SELECT string_agg(pg_temp.canonical_json(v), ',' ORDER BY n)
            FROM jsonb_array_elements(j) WITH ORDINALITY AS a (v, n)), '') || ']'
        ELSE j::text
    END;
END $$;

ALTER TABLE imports DROP CONSTRAINT imports_source_check;
-- source_input_heads and catalogue_source_heads follow (their key is ON UPDATE CASCADE)
UPDATE imports SET source = 'custom' WHERE source = 'companycollect';
-- the reports, errors and warnings name the source in their texts ("companycollect dns_signal ...")
UPDATE imports SET report = replace(report::text, 'companycollect', 'custom')::jsonb WHERE report::text LIKE '%companycollect%';
UPDATE imports SET error = replace(error, 'companycollect', 'custom') WHERE error LIKE '%companycollect%';
UPDATE imports SET warnings = replace(warnings::text, 'companycollect', 'custom')::jsonb WHERE warnings::text LIKE '%companycollect%';
ALTER TABLE imports ADD CONSTRAINT imports_source_check
    CHECK (source IN ('wappalyzer', 'registry', 'custom', 'local', 'nmap', 'merge'));

UPDATE source_records SET source = 'custom' WHERE source = 'companycollect';
UPDATE icon_refs SET source = 'custom' WHERE source = 'companycollect';
UPDATE product_names SET source = 'custom' WHERE source = 'companycollect';
UPDATE product_aliases SET source = 'custom' WHERE source = 'companycollect';
UPDATE product_cpes SET source = 'custom' WHERE source = 'companycollect';
UPDATE product_source_records SET source = 'custom' WHERE source = 'companycollect';
UPDATE field_values SET source = 'custom' WHERE source = 'companycollect';
UPDATE categories SET source = 'custom' WHERE source = 'companycollect';
UPDATE products SET sources = array_replace(sources, 'companycollect', 'custom') WHERE 'companycollect' = ANY (sources);
UPDATE vendors SET sources = array_replace(sources, 'companycollect', 'custom') WHERE 'companycollect' = ANY (sources);
UPDATE detections SET
    fingerprint = encode(sha256(
        convert_to(product_key, 'UTF8') || '\x00'::bytea || convert_to(service_key, 'UTF8') || '\x00'::bytea ||
        convert_to('custom', 'UTF8') || '\x00'::bytea || convert_to(method, 'UTF8') || '\x00'::bytea ||
        convert_to(subject, 'UTF8') || '\x00'::bytea || convert_to(matcher_type, 'UTF8') || '\x00'::bytea ||
        convert_to(pattern, 'UTF8') || '\x00'::bytea || convert_to(pg_temp.canonical_json(constraints), 'UTF8')), 'hex'),
    source = 'custom'
WHERE source = 'companycollect';

-- the daily pull of the old source is gone (its row is the last trace of it)
DELETE FROM schedule_runs WHERE name = 'companycollect';

DROP FUNCTION pg_temp.canonical_json(jsonb);
