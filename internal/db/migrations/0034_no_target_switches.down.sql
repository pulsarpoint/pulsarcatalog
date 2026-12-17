-- 0034 down: the three switches are back, all on: every location takes all three, as it did
-- when they went.
ALTER TABLE publish_targets
    ADD COLUMN enabled  BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN nuclei   BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN security BOOLEAN NOT NULL DEFAULT true;
