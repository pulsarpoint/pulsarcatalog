-- Scope local edit marks by definition kind ('product' or 'network_service') so a product
-- and a network service can share the same key (for example 'redis').
ALTER TABLE local_marks
    ADD COLUMN kind TEXT NOT NULL DEFAULT 'product' CHECK (kind IN ('product', 'network_service'));
ALTER TABLE local_marks DROP CONSTRAINT local_marks_pkey;
ALTER TABLE local_marks ADD PRIMARY KEY (kind, key);

-- Curated network services (port protocols Nmap detects), materialized from local definitions
-- during Merge and edited through the admin UI.
CREATE TABLE network_services (
    key                TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    category           TEXT NOT NULL CHECK (category IN (
        'web', 'mail', 'dns', 'remote_access', 'database', 'cache_queue',
        'file_sharing', 'directory', 'messaging', 'monitoring', 'infrastructure', 'other'
    )),
    exposure           TEXT NOT NULL CHECK (exposure IN ('expected_public', 'restricted', 'avoid_public')),
    summary            TEXT NOT NULL DEFAULT '',
    nmap_names         TEXT[] NOT NULL DEFAULT '{}',
    implicit_tls_names TEXT[] NOT NULL DEFAULT '{}',
    default_ports      JSONB NOT NULL DEFAULT '[]'::jsonb,
    products           TEXT[] NOT NULL DEFAULT '{}',
    security_notes     TEXT[] NOT NULL DEFAULT '{}',
    notices            JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at         TIMESTAMPTZ(3) NOT NULL DEFAULT now()
);

CREATE INDEX network_services_category ON network_services (category, key);
CREATE INDEX network_services_exposure ON network_services (exposure, key);
CREATE INDEX network_services_nmap_names ON network_services USING GIN (nmap_names);
