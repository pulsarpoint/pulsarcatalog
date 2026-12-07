-- Dropping the column drops its CHECK and its foreign key with it.
ALTER TABLE products DROP COLUMN replaced_by;
