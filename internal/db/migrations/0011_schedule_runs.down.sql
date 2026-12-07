DROP INDEX imports_one_running;
DELETE FROM imports WHERE status IN ('running', 'failed');
ALTER TABLE imports DROP CONSTRAINT imports_status_check;
ALTER TABLE imports ADD CONSTRAINT imports_status_check CHECK (status IN ('imported', 'merged', 'merge_failed'));
DROP TABLE schedule_runs;
