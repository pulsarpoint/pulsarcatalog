-- The reverse of 0022_custom_source.up.sql: the source custom is named companycollect again.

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
UPDATE imports SET source = 'companycollect' WHERE source = 'custom';
-- the reports, errors and warnings name the source in their texts ("custom dns_signal ...")
-- "custom" is also an ordinary word: only the source's own spellings are turned back
UPDATE imports SET report = replace(replace(report::text, '"custom"', '"companycollect"'), '"custom ', '"companycollect ')::jsonb
WHERE report::text LIKE '%"custom"%' OR report::text LIKE '%"custom %';
UPDATE imports SET error = regexp_replace(error, '^custom', 'companycollect') WHERE error LIKE 'custom%';
ALTER TABLE imports ADD CONSTRAINT imports_source_check
    CHECK (source IN ('wappalyzer', 'registry', 'companycollect', 'local', 'nmap', 'merge'));

UPDATE source_records SET source = 'companycollect' WHERE source = 'custom';
UPDATE icon_refs SET source = 'companycollect' WHERE source = 'custom';
UPDATE product_names SET source = 'companycollect' WHERE source = 'custom';
UPDATE product_aliases SET source = 'companycollect' WHERE source = 'custom';
UPDATE product_cpes SET source = 'companycollect' WHERE source = 'custom';
UPDATE product_source_records SET source = 'companycollect' WHERE source = 'custom';
UPDATE field_values SET source = 'companycollect' WHERE source = 'custom';
UPDATE categories SET source = 'companycollect' WHERE source = 'custom';
UPDATE products SET sources = array_replace(sources, 'custom', 'companycollect') WHERE 'custom' = ANY (sources);
UPDATE vendors SET sources = array_replace(sources, 'custom', 'companycollect') WHERE 'custom' = ANY (sources);
UPDATE detections SET
    fingerprint = encode(sha256(
        convert_to(product_key, 'UTF8') || '\x00'::bytea || convert_to(service_key, 'UTF8') || '\x00'::bytea ||
        convert_to('companycollect', 'UTF8') || '\x00'::bytea || convert_to(method, 'UTF8') || '\x00'::bytea ||
        convert_to(subject, 'UTF8') || '\x00'::bytea || convert_to(matcher_type, 'UTF8') || '\x00'::bytea ||
        convert_to(pattern, 'UTF8') || '\x00'::bytea || convert_to(pg_temp.canonical_json(constraints), 'UTF8')), 'hex'),
    source = 'companycollect'
WHERE source = 'custom';

DROP FUNCTION pg_temp.canonical_json(jsonb);
