-- Approved, non-contested application CPE mappings (part='a', decoded lowercase literals).
-- PRIMARY KEY (cpe_vendor, cpe_product) guarantees at most one product owns each application CPE.
CREATE TABLE product_cpes (
    cpe_vendor  TEXT NOT NULL CHECK (cpe_vendor <> ''),
    cpe_product TEXT NOT NULL CHECK (cpe_product <> ''),
    product_key TEXT NOT NULL REFERENCES products (key) ON DELETE CASCADE,
    source      TEXT NOT NULL,
    PRIMARY KEY (cpe_vendor, cpe_product)
);

CREATE INDEX product_cpes_product_idx ON product_cpes (product_key, cpe_vendor, cpe_product);

-- Port-scanner-specific product aliases (e.g. Nmap p/.../ strings such as "Apache httpd",
-- "Postfix smtpd", "PostgreSQL DB"). Stored separately from product_aliases so port-scanner
-- aliases never alter or collide with web/mail Catalog.Lookup.
CREATE TABLE product_nmap_aliases (
    normalized  TEXT PRIMARY KEY CHECK (normalized <> ''),
    alias       TEXT NOT NULL CHECK (alias <> ''),
    product_key TEXT NOT NULL REFERENCES products (key) ON DELETE CASCADE
);

CREATE INDEX product_nmap_aliases_product_idx ON product_nmap_aliases (product_key, alias);
