-- A product may own operating-system (o) and hardware (h) CPE names besides application (a) ones.
ALTER TABLE product_cpes ADD COLUMN cpe_part TEXT NOT NULL DEFAULT 'a' CHECK (cpe_part IN ('a', 'o', 'h'));
ALTER TABLE product_cpes DROP CONSTRAINT product_cpes_pkey;
-- Vendor and product come first, as in sec_cpe_matches_product (vendor, product, part): the CVE
-- lists join the two in that order and must not sort this table to do it.
ALTER TABLE product_cpes ADD PRIMARY KEY (cpe_vendor, cpe_product, cpe_part);
DROP INDEX product_cpes_product_idx;
CREATE INDEX product_cpes_product_idx ON product_cpes (product_key, cpe_vendor, cpe_product, cpe_part);

-- The part of products.cpe_vendor/cpe_product; it means something only when cpe_vendor <> ''.
ALTER TABLE products ADD COLUMN cpe_part TEXT NOT NULL DEFAULT 'a' CHECK (cpe_part IN ('a', 'o', 'h'));

DROP VIEW sec_product_cves;
DROP VIEW sec_product_eol;

-- The published CVEs that name a CPE of a catalogue product (same part, vendor and product).
CREATE VIEW sec_product_cves AS
SELECT DISTINCT pc.product_key, m.cve_id
FROM product_cpes pc
JOIN sec_cpe_matches m ON m.part = pc.cpe_part AND m.vendor = pc.cpe_vendor AND m.product = pc.cpe_product
JOIN sec_cves c ON c.id = m.cve_id AND c.state = 'published';

-- The endoflife.date products that name a CPE of a catalogue product.
CREATE VIEW sec_product_eol AS
SELECT DISTINCT pc.product_key, e.name
FROM product_cpes pc JOIN sec_eol_cpes e ON e.part = pc.cpe_part AND e.vendor = pc.cpe_vendor AND e.product = pc.cpe_product;
