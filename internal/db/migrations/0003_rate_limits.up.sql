-- Token buckets of the failed sign-in limit (key "login:<address>"). The state is in
-- Postgres, not in memory, as every state of this service.
CREATE TABLE rate_limits (
    key        TEXT PRIMARY KEY,
    tokens     DOUBLE PRECISION NOT NULL,
    updated_at TIMESTAMPTZ(3) NOT NULL -- the last refill
);
