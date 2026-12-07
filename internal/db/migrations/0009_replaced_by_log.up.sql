-- Every set or clear of a product's replaced_by, for the entry page's history. target is NULL
-- for a clear. "by" is the signed-in user, or "merge" when a merge cleared the link of a
-- product that came back to life.
CREATE TABLE replaced_by_log (
    id     BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key    TEXT NOT NULL REFERENCES products (key),
    target TEXT REFERENCES products (key),
    "by"   TEXT NOT NULL,
    at     TIMESTAMPTZ(3) NOT NULL
);
CREATE INDEX replaced_by_log_key ON replaced_by_log (key, id);
