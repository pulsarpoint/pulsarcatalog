DROP VIEW sec_product_cves;
DROP VIEW sec_product_eol;

DELETE FROM product_cpes WHERE cpe_part <> 'a';
UPDATE products SET cpe_vendor = '', cpe_product = '' WHERE cpe_part <> 'a';

DROP INDEX product_cpes_product_idx;
ALTER TABLE product_cpes DROP CONSTRAINT product_cpes_pkey;
ALTER TABLE product_cpes DROP COLUMN cpe_part;
ALTER TABLE product_cpes ADD PRIMARY KEY (cpe_vendor, cpe_product);
CREATE INDEX product_cpes_product_idx ON product_cpes (product_key, cpe_vendor, cpe_product);
ALTER TABLE products DROP COLUMN cpe_part;

CREATE VIEW sec_product_cves AS
SELECT DISTINCT pc.product_key, m.cve_id
FROM product_cpes pc
JOIN sec_cpe_matches m ON m.part = 'a' AND m.vendor = pc.cpe_vendor AND m.product = pc.cpe_product
JOIN sec_cves c ON c.id = m.cve_id AND c.state = 'published';

CREATE VIEW sec_product_eol AS
SELECT DISTINCT pc.product_key, e.name
FROM product_cpes pc JOIN sec_eol_cpes e ON e.part = 'a' AND e.vendor = pc.cpe_vendor AND e.product = pc.cpe_product;
