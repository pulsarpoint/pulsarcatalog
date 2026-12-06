CREATE TABLE vendors (
    key TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', website TEXT NOT NULL DEFAULT '',
    country TEXT NOT NULL DEFAULT '', icon TEXT NOT NULL DEFAULT '', cpe_vendors TEXT[] NOT NULL DEFAULT '{}',
    provider_keys TEXT[] NOT NULL DEFAULT '{}', aliases TEXT[] NOT NULL DEFAULT '{}', sources TEXT[] NOT NULL DEFAULT '{}',
    retired_at TIMESTAMPTZ(3)
);
CREATE TABLE products (
    key TEXT PRIMARY KEY, identity_key TEXT NOT NULL, vendor_key TEXT REFERENCES vendors (key),
    name TEXT NOT NULL, name_from TEXT NOT NULL CHECK (name_from IN ('product', 'service')),
    description TEXT NOT NULL DEFAULT '', website TEXT NOT NULL DEFAULT '', icon TEXT NOT NULL DEFAULT '',
    saas BOOLEAN, oss BOOLEAN, protocol BOOLEAN NOT NULL DEFAULT false, pricing TEXT[] NOT NULL DEFAULT '{}',
    cpe_vendor TEXT NOT NULL DEFAULT '', cpe_product TEXT NOT NULL DEFAULT '',
    sources TEXT[] NOT NULL DEFAULT '{}', methods JSONB NOT NULL DEFAULT '{}', detection_count INT NOT NULL DEFAULT 0,
    service_count INT NOT NULL DEFAULT 0, disagreement_count INT NOT NULL DEFAULT 0,
    first_seen TIMESTAMPTZ(3) NOT NULL, retired_at TIMESTAMPTZ(3)
);
CREATE UNIQUE INDEX products_living_identity_key ON products (identity_key) WHERE retired_at IS NULL;
CREATE TABLE product_names    (product_key TEXT NOT NULL REFERENCES products (key), name TEXT NOT NULL, source TEXT NOT NULL, PRIMARY KEY (product_key, name, source));
CREATE TABLE product_aliases  (product_key TEXT NOT NULL REFERENCES products (key), alias TEXT NOT NULL, source TEXT NOT NULL, PRIMARY KEY (product_key, alias, source));
CREATE TABLE product_source_records (
    product_key TEXT NOT NULL REFERENCES products (key), source TEXT NOT NULL, record_kind TEXT NOT NULL, record_key TEXT NOT NULL,
    PRIMARY KEY (product_key, source, record_kind, record_key)
);
CREATE TABLE product_services (
    key TEXT PRIMARY KEY, product_key TEXT NOT NULL REFERENCES products (key), display_name TEXT NOT NULL,
    service_types TEXT[] NOT NULL, traits TEXT[] NOT NULL, legacy_keys TEXT[] NOT NULL, guidance JSONB NOT NULL,
    range_count INT NOT NULL, range_feeds TEXT[] NOT NULL
);
CREATE TABLE categories (id INT PRIMARY KEY, name TEXT NOT NULL, group_names TEXT[] NOT NULL, priority INT NOT NULL, source TEXT NOT NULL);
CREATE TABLE product_categories (product_key TEXT NOT NULL REFERENCES products (key), category_id INT NOT NULL, PRIMARY KEY (product_key, category_id));
CREATE TABLE product_relations (product_key TEXT NOT NULL REFERENCES products (key), kind TEXT NOT NULL, target TEXT NOT NULL,
    confidence INT, version TEXT NOT NULL DEFAULT '', PRIMARY KEY (product_key, kind, target));
CREATE TABLE field_values (owner_kind TEXT NOT NULL CHECK (owner_kind IN ('product', 'vendor')), owner_key TEXT NOT NULL,
    field TEXT NOT NULL, source TEXT NOT NULL, value TEXT NOT NULL, wins BOOLEAN NOT NULL, PRIMARY KEY (owner_kind, owner_key, field, source));
CREATE TABLE detections (
    fingerprint TEXT PRIMARY KEY, product_key TEXT NOT NULL REFERENCES products (key), service_key TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL, method TEXT NOT NULL, subject TEXT NOT NULL DEFAULT '', matcher_type TEXT NOT NULL DEFAULT '',
    pattern TEXT NOT NULL, constraints JSONB NOT NULL DEFAULT '{}', attributes JSONB NOT NULL DEFAULT '{}',
    confidence DOUBLE PRECISION, version_capture TEXT NOT NULL DEFAULT '', raw TEXT NOT NULL DEFAULT '',
    evaluated BOOLEAN NOT NULL, record_kind TEXT NOT NULL, record_key TEXT NOT NULL
);

-- for the lists: search by name and alias, filter by vendor and method, a product's rules and services
CREATE INDEX products_lower_name ON products (lower(name));
CREATE INDEX products_vendor_key ON products (vendor_key);
CREATE INDEX detections_product_key ON detections (product_key);
CREATE INDEX detections_method ON detections (method);
CREATE INDEX product_services_product_key ON product_services (product_key);
CREATE INDEX product_aliases_lower_alias ON product_aliases (lower(alias));
