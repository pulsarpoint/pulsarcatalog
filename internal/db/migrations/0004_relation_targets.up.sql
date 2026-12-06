-- A relation's target resolved by the merge: the key of the product that declares the
-- target's exact name (NULL when none, and for a category), and the name the admin shows
-- (that product's name, the category's name, or the target as written).
ALTER TABLE product_relations
    ADD COLUMN target_key TEXT REFERENCES products (key),
    ADD COLUMN target_name TEXT NOT NULL DEFAULT '';

-- The warnings the source's reader gave on an import (an array of texts); a merge leaves them.
ALTER TABLE imports ADD COLUMN warnings JSONB NOT NULL DEFAULT '[]';
