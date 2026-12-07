-- An edit made in this database to a product of the source 'local' (an accept) leaves a mark,
-- keyed by the product record's key. The folder's pulled.json lists the marks git has; a
-- start applies a folder file only when its product has no mark that pulled.json lacks.
-- Only product records carry marks: the protocol marks are edited in the folder alone.
CREATE TABLE local_marks (
    key       TEXT PRIMARY KEY,
    edit_mark TEXT NOT NULL,
    edited_by TEXT NOT NULL,
    edited_at TIMESTAMPTZ(3) NOT NULL
);

-- The folders already applied (their fingerprints): the same folder is applied once.
CREATE TABLE local_applies (
    fingerprint TEXT PRIMARY KEY,
    applied_at  TIMESTAMPTZ(3) NOT NULL
);
