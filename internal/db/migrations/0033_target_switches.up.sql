-- 0033 up: a target's three kinds are switched each by itself from here on. A target that is off
-- pushed nothing, whatever its other two boxes said: they go off with it, so nothing starts being
-- pushed because of this upgrade.
UPDATE publish_targets SET nuclei = false, security = false WHERE NOT enabled;
