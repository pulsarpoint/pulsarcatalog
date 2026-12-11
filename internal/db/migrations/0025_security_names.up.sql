CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS fuzzystrmatch;

-- The spellings the lists use and the key of each (internal/security/namekey); filled by the build.
CREATE TABLE sec_vendor_spellings (
    vendor       TEXT PRIMARY KEY,
    vendor_key   TEXT NOT NULL,
    vendor_words TEXT NOT NULL
);
CREATE TABLE sec_product_spellings (
    product     TEXT PRIMARY KEY,
    product_key TEXT NOT NULL
);
CREATE TABLE sec_cve_names (
    vendor_key  TEXT NOT NULL,
    product_key TEXT NOT NULL,
    cve_id      TEXT NOT NULL,
    PRIMARY KEY (vendor_key, product_key, cve_id)
);
CREATE TABLE sec_names (
    vendor_key    TEXT NOT NULL,
    product_key   TEXT NOT NULL,
    vendor        TEXT NOT NULL,
    product       TEXT NOT NULL,
    search        TEXT NOT NULL,
    cves          INT NOT NULL,
    has_cpe       BOOLEAN NOT NULL,
    has_publisher BOOLEAN NOT NULL,
    PRIMARY KEY (vendor_key, product_key)
);
CREATE INDEX sec_names_search_trgm ON sec_names USING gin (search gin_trgm_ops);
CREATE TABLE sec_vendors (
    vendor_key TEXT PRIMARY KEY,
    vendor     TEXT NOT NULL,
    cves       INT NOT NULL
);
CREATE INDEX sec_vendors_key_trgm ON sec_vendors USING gin (vendor_key gin_trgm_ops);
CREATE TABLE sec_names_build (
    one             BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (one),
    cvelist_version TEXT NOT NULL,
    nvd_version     TEXT NOT NULL,
    built_at        TIMESTAMPTZ(3) NOT NULL,
    rule            INT NOT NULL, -- namekey.Version of the build
    counts          JSONB NOT NULL DEFAULT '{}'
);
