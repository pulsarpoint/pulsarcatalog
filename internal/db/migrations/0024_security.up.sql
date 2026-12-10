-- The public security lists (CVE list, NVD, CISA KEV, EPSS, endoflife.date), imported as they
-- are. The sec_ prefix is reserved for feed data that can be imported again: the backup leaves
-- the rows of every sec_ table out (pg_dump --exclude-table-data=sec_*). Nothing here is
-- limited to catalogue products: every CVE and every CPE match is stored.

-- One row per feed: the version it was last imported at, when, and what the import counted.
CREATE TABLE sec_feeds (
    name        TEXT PRIMARY KEY CHECK (name IN ('cvelist', 'nvd', 'kev', 'epss', 'eol')),
    version     TEXT NOT NULL DEFAULT '',
    imported_at TIMESTAMPTZ(3) NOT NULL,
    counts      JSONB NOT NULL DEFAULT '{}'
);

-- The NVD year files imported, by the hash of the file, so an unchanged year is skipped.
CREATE TABLE sec_nvd_files (
    year        INT PRIMARY KEY,
    sha256      TEXT NOT NULL DEFAULT '',
    imported_at TIMESTAMPTZ(3) NOT NULL
);

-- One row per CVE record of the CVE list. cvss_source says whose score it is ('' none, cna or
-- adp); record_hash is the hash of the record's file, so an unchanged record is skipped.
CREATE TABLE sec_cves (
    id            TEXT PRIMARY KEY CHECK (id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    state         TEXT NOT NULL CHECK (state IN ('published', 'rejected')),
    published_at  TIMESTAMPTZ(3),
    updated_at    TIMESTAMPTZ(3),
    assigner      TEXT NOT NULL DEFAULT '',
    title         TEXT NOT NULL DEFAULT '',
    summary       TEXT NOT NULL DEFAULT '',
    cwes          TEXT[] NOT NULL DEFAULT '{}',
    cvss_version  TEXT NOT NULL DEFAULT '',
    cvss_score    NUMERIC(3,1),
    cvss_severity TEXT NOT NULL DEFAULT '',
    cvss_vector   TEXT NOT NULL DEFAULT '',
    cvss_source   TEXT NOT NULL DEFAULT '' CHECK (cvss_source IN ('', 'cna', 'adp')),
    record_hash   TEXT NOT NULL DEFAULT ''
);
CREATE INDEX sec_cves_published ON sec_cves (published_at DESC, id DESC) WHERE state = 'published';
CREATE INDEX sec_cves_id_prefix ON sec_cves (id text_pattern_ops);

-- The "affected" statements of a CNA record by name (vendor, product, versions), as written.
CREATE TABLE sec_cna_affected (
    cve_id               TEXT NOT NULL REFERENCES sec_cves (id) ON DELETE CASCADE,
    ord                  INT NOT NULL,
    vendor               TEXT NOT NULL DEFAULT '',
    product              TEXT NOT NULL DEFAULT '',
    default_status       TEXT NOT NULL DEFAULT '',
    version              TEXT NOT NULL DEFAULT '',
    less_than            TEXT NOT NULL DEFAULT '',
    less_than_or_equal   TEXT NOT NULL DEFAULT '',
    version_type         TEXT NOT NULL DEFAULT '',
    status               TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (cve_id, ord)
);

-- The NVD's own item of a CVE. No reference to sec_cves: the feeds are imported in any order.
CREATE TABLE sec_nvd (
    cve_id        TEXT PRIMARY KEY,
    status        TEXT NOT NULL DEFAULT '',
    modified_at   TIMESTAMPTZ(3),
    cvss_version  TEXT NOT NULL DEFAULT '',
    cvss_score    NUMERIC(3,1),
    cvss_severity TEXT NOT NULL DEFAULT '',
    cvss_vector   TEXT NOT NULL DEFAULT '',
    item_hash     TEXT NOT NULL DEFAULT ''
);

-- One CPE "affected" statement of a CVE, from the NVD, a CNA or an ADP. vendor and product are
-- decoded lowercase literals (the form product_cpes uses). version and update are '' for
-- logical ANY, '-' for logical NA, else the canonical CPE 2.3 formatted string; rest is the six
-- other attributes as formatted, '' when all are ANY. The start/end columns are the version
-- bounds as written. "update" is quoted because UPDATE is a reserved word.
CREATE TABLE sec_cpe_matches (
    cve_id          TEXT NOT NULL,
    source          TEXT NOT NULL CHECK (source IN ('nvd', 'cna', 'adp')),
    ord             INT NOT NULL,
    part            TEXT NOT NULL CHECK (part IN ('a', 'o', 'h')),
    vendor          TEXT NOT NULL DEFAULT '',
    product         TEXT NOT NULL DEFAULT '',
    version         TEXT NOT NULL DEFAULT '',
    "update"        TEXT NOT NULL DEFAULT '',
    start_including TEXT NOT NULL DEFAULT '',
    start_excluding TEXT NOT NULL DEFAULT '',
    end_including   TEXT NOT NULL DEFAULT '',
    end_excluding   TEXT NOT NULL DEFAULT '',
    rest            TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (cve_id, source, ord)
);
CREATE INDEX sec_cpe_matches_product ON sec_cpe_matches (vendor, product, part, cve_id);

-- The CISA Known Exploited Vulnerabilities list.
CREATE TABLE sec_kev (
    cve_id            TEXT PRIMARY KEY,
    vendor_project    TEXT NOT NULL DEFAULT '',
    product           TEXT NOT NULL DEFAULT '',
    name              TEXT NOT NULL DEFAULT '',
    date_added        DATE NOT NULL,
    due_date          DATE,
    ransomware        BOOLEAN NOT NULL,
    short_description TEXT NOT NULL DEFAULT '',
    required_action   TEXT NOT NULL DEFAULT '',
    notes             TEXT NOT NULL DEFAULT ''
);

-- The EPSS scores, as the file's own decimals.
CREATE TABLE sec_epss (
    cve_id     TEXT PRIMARY KEY,
    score      NUMERIC(6,5) NOT NULL,
    percentile NUMERIC(6,5) NOT NULL
);
CREATE INDEX sec_epss_score ON sec_epss (score DESC, cve_id);

-- endoflife.date: a product, the CPEs it names, and its release cycles in the file's order.
CREATE TABLE sec_eol_products (
    name     TEXT PRIMARY KEY,
    label    TEXT NOT NULL DEFAULT '',
    category TEXT NOT NULL DEFAULT '',
    link     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE sec_eol_cpes (
    name    TEXT NOT NULL REFERENCES sec_eol_products (name) ON DELETE CASCADE,
    part    TEXT NOT NULL,
    vendor  TEXT NOT NULL,
    product TEXT NOT NULL,
    PRIMARY KEY (name, part, vendor, product)
);
CREATE INDEX sec_eol_cpes_product ON sec_eol_cpes (vendor, product);

CREATE TABLE sec_eol_releases (
    name          TEXT NOT NULL REFERENCES sec_eol_products (name) ON DELETE CASCADE,
    ord           INT NOT NULL,
    cycle         TEXT NOT NULL DEFAULT '',
    label         TEXT NOT NULL DEFAULT '',
    release_date  DATE,
    eol_from      DATE,
    eoas_from     DATE,
    is_eol        BOOLEAN NOT NULL,
    is_maintained BOOLEAN NOT NULL,
    is_lts        BOOLEAN NOT NULL,
    latest        TEXT NOT NULL DEFAULT '',
    latest_date   DATE,
    PRIMARY KEY (name, ord)
);

-- The published CVEs that name an application CPE of a catalogue product.
CREATE VIEW sec_product_cves AS
SELECT DISTINCT pc.product_key, m.cve_id
FROM product_cpes pc
JOIN sec_cpe_matches m ON m.part = 'a' AND m.vendor = pc.cpe_vendor AND m.product = pc.cpe_product
JOIN sec_cves c ON c.id = m.cve_id AND c.state = 'published';

-- The endoflife.date products that name an application CPE of a catalogue product.
CREATE VIEW sec_product_eol AS
SELECT DISTINCT pc.product_key, e.name
FROM product_cpes pc JOIN sec_eol_cpes e ON e.part = 'a' AND e.vendor = pc.cpe_vendor AND e.product = pc.cpe_product;
