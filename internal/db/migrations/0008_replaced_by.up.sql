-- A retired product may name the living product that replaced it (a rename the person knows
-- of). The rules around it (only on a retired product, the target living, no chains) are the
-- store's; the table only refuses a product replaced by itself.
ALTER TABLE products
    ADD COLUMN replaced_by TEXT REFERENCES products (key),
    ADD CONSTRAINT products_replaced_by_not_itself CHECK (replaced_by IS NULL OR replaced_by <> key);
