-- Keys of the clients (PulsarProtect installations, which read the catalogue) and of the
-- agents (which propose changes). Only the SHA-256 of a key is stored; the key itself is
-- shown once by key-add.
CREATE TABLE api_keys (
    name       TEXT PRIMARY KEY,
    role       TEXT NOT NULL CHECK (role IN ('client', 'agent')),
    key_hash   TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ(3) NOT NULL
);
