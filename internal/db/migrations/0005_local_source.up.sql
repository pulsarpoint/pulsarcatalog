-- The source 'pulsarprotect' becomes 'local': PulsarCatalog's own definitions. The name is
-- changed in every table that carries it, so nothing between this migration and the first
-- merge, and no retired row a merge never rewrites, keeps the old name.

ALTER TABLE imports DROP CONSTRAINT imports_source_check;

-- The html_pattern records end: the patterns of the one technology that had them move into
-- the product record of Apache Tomcat (its key is apache-tomcat), made here when there is none.
INSERT INTO source_records (source, kind, key, document, content_hash, import_id)
SELECT 'pulsarprotect', 'product', 'apache-tomcat',
       jsonb_build_object('name', 'Apache Tomcat', 'upstream_fallback', true, 'html_patterns', h.document -> 'patterns'),
       '', h.import_id
FROM source_records h
WHERE h.source = 'pulsarprotect' AND h.kind = 'html_pattern' AND h.key = 'Apache Tomcat'
ON CONFLICT (source, kind, key) DO NOTHING;

UPDATE source_records p
SET document = p.document || jsonb_build_object('html_patterns', h.document -> 'patterns')
FROM source_records h
WHERE h.source = 'pulsarprotect' AND h.kind = 'html_pattern' AND h.key = 'Apache Tomcat'
  AND p.source = 'pulsarprotect' AND p.kind = 'product' AND p.key = 'apache-tomcat'
  AND NOT p.document ? 'html_patterns';

UPDATE source_records SET content_hash = encode(sha256(convert_to(document::text, 'UTF8')), 'hex')
WHERE source = 'pulsarprotect' AND kind = 'product' AND key = 'apache-tomcat';

INSERT INTO product_source_records (product_key, source, record_kind, record_key)
SELECT product_key, source, 'product', 'apache-tomcat' FROM product_source_records
WHERE source = 'pulsarprotect' AND record_kind = 'html_pattern' AND record_key = 'Apache Tomcat'
ON CONFLICT DO NOTHING;
DELETE FROM product_source_records WHERE source = 'pulsarprotect' AND record_kind = 'html_pattern';

UPDATE detections SET record_kind = 'product', record_key = 'apache-tomcat'
WHERE source = 'pulsarprotect' AND record_kind = 'html_pattern' AND record_key = 'Apache Tomcat';

DELETE FROM source_records WHERE source = 'pulsarprotect' AND kind = 'html_pattern';

-- the name
UPDATE imports SET source = 'local' WHERE source = 'pulsarprotect';
UPDATE source_records SET source = 'local' WHERE source = 'pulsarprotect';
UPDATE product_names SET source = 'local' WHERE source = 'pulsarprotect';
UPDATE product_aliases SET source = 'local' WHERE source = 'pulsarprotect';
UPDATE product_source_records SET source = 'local' WHERE source = 'pulsarprotect';
UPDATE field_values SET source = 'local' WHERE source = 'pulsarprotect';
UPDATE categories SET source = 'local' WHERE source = 'pulsarprotect';
UPDATE products SET sources = array_replace(sources, 'pulsarprotect', 'local') WHERE 'pulsarprotect' = ANY (sources);
UPDATE vendors SET sources = array_replace(sources, 'pulsarprotect', 'local') WHERE 'pulsarprotect' = ANY (sources);

-- A rule's fingerprint holds its source, hashed as the literal 'local' (an UPDATE's
-- expressions read the old row) (zero-byte separated parts, the code's
-- Detection.Fingerprint); the rules of this source have no constraints, so "{}".
UPDATE detections SET
    fingerprint = encode(sha256(
        convert_to(product_key, 'UTF8') || '\x00'::bytea || convert_to(service_key, 'UTF8') || '\x00'::bytea ||
        convert_to('local', 'UTF8') || '\x00'::bytea || convert_to(method, 'UTF8') || '\x00'::bytea ||
        convert_to(subject, 'UTF8') || '\x00'::bytea || convert_to(matcher_type, 'UTF8') || '\x00'::bytea ||
        convert_to(pattern, 'UTF8') || '\x00'::bytea || convert_to('{}', 'UTF8')), 'hex'),
    source = 'local'
WHERE source = 'pulsarprotect';

ALTER TABLE imports ADD CONSTRAINT imports_source_check
    CHECK (source IN ('wappalyzer', 'registry', 'companycollect', 'local', 'merge'));
