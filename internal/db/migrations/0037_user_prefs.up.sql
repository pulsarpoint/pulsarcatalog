-- 0037 up: a signed-in user's preferences, one row per user and key; the value is JSON the
-- application reads by the key (vuln_sort: the order the Vulnerabilities list opens in). A row
-- goes with its user. Not named sec_*: a backup keeps it.
CREATE TABLE user_prefs (
    user_id    BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    key        TEXT NOT NULL CHECK (key <> ''),
    value      JSONB NOT NULL,
    updated_at TIMESTAMPTZ(3) NOT NULL,
    PRIMARY KEY (user_id, key)
);
