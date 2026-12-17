-- 0034 up: a location always takes all three (the catalogue, the Nuclei templates, the security
-- data), so the three switches go. Nothing names them: no index, no constraint, no view.
ALTER TABLE publish_targets DROP COLUMN enabled, DROP COLUMN nuclei, DROP COLUMN security;
