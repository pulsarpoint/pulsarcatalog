-- Nuclei templates (the sources a person sets up, what is decided about a template, and what a
-- read of a repository archive brings). Tables a person's work lives in are nuclei_*: they are
-- in the backup. Tables an import brings back are sec_nuclei_*: left out of dumps by name.

-- One row per repository of templates. github_token is sealed with the machine's key (never in
-- JSON). imported_commit is the commit last applied; stopped_commit and stopped_report are an
-- import that waits for a person (it would lose templates).
CREATE TABLE nuclei_sources (
    id              INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    slug            TEXT NOT NULL CONSTRAINT nuclei_sources_slug_key UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,39}$'),
    name            TEXT NOT NULL CONSTRAINT nuclei_sources_name_key UNIQUE CHECK (name <> ''),
    repository      TEXT NOT NULL DEFAULT '',
    branch          TEXT NOT NULL DEFAULT '',
    folder          TEXT NOT NULL DEFAULT '',
    github_token    BYTEA,
    auto_import     BOOLEAN NOT NULL DEFAULT false,
    publishing      BOOLEAN NOT NULL DEFAULT false,
    default_publish BOOLEAN NOT NULL DEFAULT false,
    runs_mode       TEXT NOT NULL DEFAULT 'hold_listed' CHECK (runs_mode IN ('hold_listed', 'hold_unlisted')),
    runs            TEXT[] NOT NULL DEFAULT '{}',
    hold_tags       TEXT[] NOT NULL DEFAULT '{}',
    hold_folders    TEXT[] NOT NULL DEFAULT '{}',
    helper_folders  TEXT[] NOT NULL DEFAULT '{helpers/}',
    licence_note    TEXT NOT NULL DEFAULT '',
    imported_commit TEXT NOT NULL DEFAULT '',
    imported_at     TIMESTAMPTZ(3),
    stopped_commit  TEXT NOT NULL DEFAULT '',
    stopped_report  JSONB,
    updated_by      TEXT NOT NULL DEFAULT '',
    updated_at      TIMESTAMPTZ(3) NOT NULL DEFAULT now()
);

INSERT INTO nuclei_sources (slug, name, repository, branch, folder, runs_mode, runs, hold_tags, hold_folders)
VALUES ('official', 'Official', 'projectdiscovery/nuclei-templates', 'main', '', 'hold_listed',
        '{code,headless,javascript,file}', '{intrusive}', '{dast/}'),
       ('wordpress', 'WordPress (Wordfence)', 'topscoder/nuclei-wordfence-cve', 'main', 'nuclei-templates/', 'hold_unlisted',
        '{http}', '{}', '{}');

-- A person's decision about one template of a source, with the check it was made about.
CREATE TABLE nuclei_decisions (
    source_id   INTEGER NOT NULL REFERENCES nuclei_sources (id) ON DELETE CASCADE,
    template_id TEXT NOT NULL,
    decision    TEXT NOT NULL CHECK (decision IN ('allow', 'disallow')),
    fingerprint TEXT NOT NULL DEFAULT '',
    reasons     TEXT[] NOT NULL DEFAULT '{}',
    decided_by  TEXT NOT NULL DEFAULT '',
    decided_at  TIMESTAMPTZ(3) NOT NULL DEFAULT now(),
    PRIMARY KEY (source_id, template_id)
);

-- One row: the revision of the decisions (raised by a person's decision or change of a source,
-- never by an import: it is published and compared after a restore), the count of applied
-- imports (binds a list's action to what it showed; means nothing across a restore), and
-- whether a change waits to be rebuilt or made.
CREATE TABLE nuclei_state (
    "only"   BOOLEAN PRIMARY KEY DEFAULT true CHECK ("only"),
    revision BIGINT NOT NULL DEFAULT 0,
    imports  BIGINT NOT NULL DEFAULT 0,
    pending  BOOLEAN NOT NULL DEFAULT false
);
INSERT INTO nuclei_state DEFAULT VALUES;

-- The last read of a source: a row here means "this source's templates are in the database".
CREATE TABLE sec_nuclei_reads (
    source_id      INTEGER PRIMARY KEY REFERENCES nuclei_sources (id) ON DELETE CASCADE,
    commit         TEXT NOT NULL DEFAULT '',
    folder         TEXT NOT NULL DEFAULT '',
    helper_folders TEXT[] NOT NULL DEFAULT '{}',
    ignore_tags    TEXT[] NOT NULL DEFAULT '{}',
    ignore_files   TEXT[] NOT NULL DEFAULT '{}',
    read_at        TIMESTAMPTZ(3) NOT NULL,
    counts         JSONB NOT NULL DEFAULT '{}'
);

-- One row per template file: the facts, never the content (sec_nuclei_contents) so a list does
-- not read it. body is the fingerprint of the check without info or helpers (nuclei.Parse);
-- fingerprint adds the helpers' hashes; state and reasons are set by the rebuild of the states.
-- Only an import of the source writes the other columns, and the rows of this table and of the
-- two below: an import reads its source's rows before it takes lockNuclei (the counts, the gone
-- paths, the prune of what did not change; store.WriteNucleiRead), which holds only while no
-- other statement writes them. The rebuild of the states (SetNucleiStates) writes state and
-- reasons only; a source's removal deletes the rows by cascade under lockNuclei, which the import
-- then sees. TestOnlyAnImportWritesTheRowsItReadsBeforeTheLock fails on any other writer.
CREATE TABLE sec_nuclei_templates (
    source_id        INTEGER NOT NULL REFERENCES nuclei_sources (id) ON DELETE CASCADE,
    path             TEXT NOT NULL,
    template_id      TEXT NOT NULL DEFAULT '',
    name             TEXT NOT NULL DEFAULT '',
    severity         TEXT NOT NULL DEFAULT '',
    authors          TEXT[] NOT NULL DEFAULT '{}',
    tags             TEXT[] NOT NULL DEFAULT '{}',
    tag_keys         TEXT[] NOT NULL DEFAULT '{}', -- tags in lower case: the list's tag filter
    cve_ids          TEXT[] NOT NULL DEFAULT '{}',
    verified         BOOLEAN NOT NULL DEFAULT false,
    runs             TEXT[] NOT NULL DEFAULT '{}',
    unknown_keys     TEXT[] NOT NULL DEFAULT '{}',
    workflow         BOOLEAN NOT NULL DEFAULT false,
    signature_line   BOOLEAN NOT NULL DEFAULT false,
    sha256           TEXT NOT NULL DEFAULT '',
    body             TEXT NOT NULL DEFAULT '',
    helpers          TEXT[] NOT NULL DEFAULT '{}',
    missing_helpers  TEXT[] NOT NULL DEFAULT '{}',
    fingerprint      TEXT NOT NULL DEFAULT '',
    bytes            INTEGER NOT NULL DEFAULT 0,
    check_changed_at TIMESTAMPTZ(3) NOT NULL,
    changed_in_read  BOOLEAN NOT NULL DEFAULT false,
    state            TEXT NOT NULL DEFAULT 'held' CHECK (state IN ('published', 'held', 'disallowed', 'workflow')),
    reasons          TEXT[] NOT NULL DEFAULT '{}',
    PRIMARY KEY (source_id, path)
);
CREATE INDEX sec_nuclei_templates_id ON sec_nuclei_templates (source_id, template_id);
-- a decision reads the files of an id in every source, and the earliest source that has it
-- (NucleiFactsOfIDs); a template's page the other files with its id (ListNucleiAlso)
CREATE INDEX sec_nuclei_templates_template ON sec_nuclei_templates (template_id, source_id);
-- a CVE's page and the list's CVE filter read templates by "cve_ids @> ARRAY[cve]"
CREATE INDEX sec_nuclei_templates_cves ON sec_nuclei_templates USING gin (cve_ids);
-- the list's tag filter reads "tag_keys @> ARRAY[lower(tag)]" (queries/nuclei.sql)
CREATE INDEX sec_nuclei_templates_tags ON sec_nuclei_templates USING gin (tag_keys);

-- The file's bytes and its info block, apart from the facts. Written by an import of the source
-- only (see sec_nuclei_templates).
CREATE TABLE sec_nuclei_contents (
    source_id INTEGER NOT NULL REFERENCES nuclei_sources (id) ON DELETE CASCADE,
    path      TEXT NOT NULL,
    content   BYTEA NOT NULL,
    info      JSONB NOT NULL DEFAULT '{}',
    PRIMARY KEY (source_id, path)
);

-- Helper and licence files, as the source has them. Written by an import of the source only
-- (see sec_nuclei_templates).
CREATE TABLE sec_nuclei_files (
    source_id INTEGER NOT NULL REFERENCES nuclei_sources (id) ON DELETE CASCADE,
    path      TEXT NOT NULL,
    kind      TEXT NOT NULL CHECK (kind IN ('helper', 'licence')),
    sha256    TEXT NOT NULL DEFAULT '',
    bytes     INTEGER NOT NULL DEFAULT 0,
    content   BYTEA NOT NULL,
    PRIMARY KEY (source_id, path)
);

-- What an import reads, staged before it is compared with the rows above (store.WriteNucleiRead):
-- written, used and deleted inside the import's one transaction, so no other transaction ever
-- sees a row, and a failed or stopped import leaves none. UNLOGGED (nothing here survives a
-- crash, nor needs to), the key only, and no reference to nuclei_sources: a staged row takes no
-- lock on its source's row, so removing a source never waits for an archive that streams.
-- The columns are those of the live tables that a read fills.
CREATE UNLOGGED TABLE sec_nuclei_staged_templates (
    source_id       INTEGER NOT NULL,
    path            TEXT NOT NULL,
    template_id     TEXT NOT NULL DEFAULT '',
    name            TEXT NOT NULL DEFAULT '',
    severity        TEXT NOT NULL DEFAULT '',
    authors         TEXT[] NOT NULL DEFAULT '{}',
    tags            TEXT[] NOT NULL DEFAULT '{}',
    tag_keys        TEXT[] NOT NULL DEFAULT '{}',
    cve_ids         TEXT[] NOT NULL DEFAULT '{}',
    verified        BOOLEAN NOT NULL DEFAULT false,
    runs            TEXT[] NOT NULL DEFAULT '{}',
    unknown_keys    TEXT[] NOT NULL DEFAULT '{}',
    workflow        BOOLEAN NOT NULL DEFAULT false,
    signature_line  BOOLEAN NOT NULL DEFAULT false,
    sha256          TEXT NOT NULL DEFAULT '',
    body            TEXT NOT NULL DEFAULT '',
    helpers         TEXT[] NOT NULL DEFAULT '{}',
    missing_helpers TEXT[] NOT NULL DEFAULT '{}',
    fingerprint     TEXT NOT NULL DEFAULT '',
    bytes           INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (source_id, path)
);

CREATE UNLOGGED TABLE sec_nuclei_staged_contents (
    source_id INTEGER NOT NULL,
    path      TEXT NOT NULL,
    content   BYTEA NOT NULL,
    info      JSONB NOT NULL DEFAULT '{}',
    PRIMARY KEY (source_id, path)
);

CREATE UNLOGGED TABLE sec_nuclei_staged_files (
    source_id INTEGER NOT NULL,
    path      TEXT NOT NULL,
    kind      TEXT NOT NULL CHECK (kind IN ('helper', 'licence')),
    sha256    TEXT NOT NULL DEFAULT '',
    bytes     INTEGER NOT NULL DEFAULT 0,
    content   BYTEA NOT NULL,
    PRIMARY KEY (source_id, path)
);

-- The archive made of a source's published templates (one row, replaced when made again).
CREATE TABLE sec_nuclei_archives (
    source_id   INTEGER PRIMARY KEY REFERENCES nuclei_sources (id) ON DELETE CASCADE,
    sha256      TEXT NOT NULL DEFAULT '',
    bytes       BIGINT NOT NULL DEFAULT 0,
    list_sha256 TEXT NOT NULL DEFAULT '',
    templates   INTEGER NOT NULL DEFAULT 0,
    data        BYTEA NOT NULL,
    made_at     TIMESTAMPTZ(3) NOT NULL
);

ALTER TABLE publish_targets
    ADD COLUMN nuclei BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN nuclei_revision BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN nuclei_pointer TEXT NOT NULL DEFAULT '',
    ADD COLUMN nuclei_pushed_at TIMESTAMPTZ(3),
    ADD COLUMN nuclei_error TEXT NOT NULL DEFAULT '',
    ADD COLUMN nuclei_ahead BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN nuclei_cleanup_failed INTEGER NOT NULL DEFAULT 0,
    -- set by a restore to the restored decisions' revision, on every target: a pointer above it
    -- may hold decisions this database no longer has, so it is handled as ahead until a push
    -- writes the target's pointer or "Publish anyway" clears it. NULL: no floor.
    ADD COLUMN nuclei_floor BIGINT;
