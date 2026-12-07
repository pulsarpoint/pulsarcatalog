-- One row per scheduled job (registry, companycollect, backup): when it last started and
-- finished, what it did and what it failed with. Written in short transactions of their own;
-- no transaction is held while a job runs (a git pull, a download, pg_dump).
CREATE TABLE schedule_runs (
    name          TEXT PRIMARY KEY,
    last_started  TIMESTAMPTZ(3),
    last_finished TIMESTAMPTZ(3),
    last_result   TEXT NOT NULL DEFAULT '',
    last_error    TEXT NOT NULL DEFAULT ''
);
-- An import started by the Wappalyzer button is a 'running' row until its download is read
-- and imported (the import then uses that row) or has failed ('failed', the reason in error).
ALTER TABLE imports DROP CONSTRAINT imports_status_check;
ALTER TABLE imports ADD CONSTRAINT imports_status_check
    CHECK (status IN ('running', 'imported', 'merged', 'merge_failed', 'failed'));
-- At most one running import per source: the button's second press is refused by this index.
CREATE UNIQUE INDEX imports_one_running ON imports (source) WHERE status = 'running';
