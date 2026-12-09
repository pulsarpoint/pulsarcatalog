-- Allow source = 'nmap' imports and extend local_marks to track single-record nmap_ignores.
ALTER TABLE imports
    DROP CONSTRAINT imports_source_check,
    ADD CONSTRAINT imports_source_check
        CHECK (source IN ('wappalyzer', 'registry', 'companycollect', 'local', 'nmap', 'merge'));

ALTER TABLE local_marks
    DROP CONSTRAINT local_marks_kind_check,
    ADD CONSTRAINT local_marks_kind_check
        CHECK (kind IN ('product', 'network_service', 'nmap_ignore'));

-- Materialized raw Nmap service-probe entries evaluated during Merge, separating
-- approved ownership, inferred/diagnostic resolution, and orthogonal ignore state.
CREATE TABLE nmap_entries (
    kind                    TEXT        NOT NULL CHECK (kind IN ('cpe', 'product_name')),
    key                     TEXT        NOT NULL,
    display_name            TEXT        NOT NULL,
    cpe_vendor              TEXT        NOT NULL DEFAULT '',
    cpe_product             TEXT        NOT NULL DEFAULT '',
    match_count             INTEGER     NOT NULL,
    softmatch_count         INTEGER     NOT NULL,
    services                JSONB       NOT NULL DEFAULT '[]'::jsonb,
    evidence_lines          JSONB       NOT NULL DEFAULT '[]'::jsonb,
    single_cpe_names        JSONB       NOT NULL DEFAULT '[]'::jsonb,
    co_occurring_cpes       JSONB       NOT NULL DEFAULT '[]'::jsonb,
    lines_with_no_app_cpe   INTEGER     NOT NULL DEFAULT 0,
    lines_with_dynamic_cpe  INTEGER     NOT NULL DEFAULT 0,
    lines_with_multi_cpe    INTEGER     NOT NULL DEFAULT 0,

    -- 1. Approved ownership (strictly reflects non-contested product_cpes / product_nmap_aliases)
    approved_product_key    TEXT        REFERENCES products(key) ON DELETE SET NULL,
    approved_via            TEXT        NOT NULL DEFAULT '' CHECK (approved_via IN ('', 'cpe', 'nmap_alias')),

    -- 2. Inferred / diagnostic resolution
    resolution              TEXT        NOT NULL CHECK (resolution IN (
        'approved', 'inferred_cpe', 'inferred_name', 'contested',
        'ambiguous_evidence', 'disagreement', 'unmatched'
    )),
    inferred_product_key    TEXT        REFERENCES products(key) ON DELETE SET NULL,
    resolution_detail       TEXT        NOT NULL DEFAULT '',

    -- 3. Orthogonal ignore state
    ignored                 BOOLEAN     NOT NULL DEFAULT false,
    ignore_reason           TEXT        NOT NULL DEFAULT '',
    ignore_note             TEXT        NOT NULL DEFAULT '',

    PRIMARY KEY (kind, key)
);

CREATE INDEX nmap_entries_queue_idx
    ON nmap_entries (ignored, resolution, kind, match_count DESC, key);
CREATE INDEX nmap_entries_approved_idx
    ON nmap_entries (approved_product_key) WHERE approved_product_key IS NOT NULL;
