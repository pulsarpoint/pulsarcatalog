-- The names a client (a PulsarProtect installation, by its key's name) saw and could not
-- match to a catalogue entry. A client's list is replaced whole each time it sends one.
CREATE TABLE unknown_names (
    client      TEXT NOT NULL,
    normalized  TEXT NOT NULL,
    name        TEXT NOT NULL,
    places      TEXT[] NOT NULL,
    domains     INT NOT NULL CHECK (domains >= 0),
    first_seen  TIMESTAMPTZ(3) NOT NULL,
    last_seen   TIMESTAMPTZ(3) NOT NULL,
    sample      TEXT NOT NULL CHECK (char_length(sample) <= 500),
    received_at TIMESTAMPTZ(3) NOT NULL,
    PRIMARY KEY (client, normalized)
);
CREATE INDEX unknown_names_normalized ON unknown_names (normalized);
