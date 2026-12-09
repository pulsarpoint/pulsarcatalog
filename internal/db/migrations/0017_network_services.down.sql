DROP TABLE IF EXISTS network_service_aliases;
DROP TABLE IF EXISTS network_services;
DELETE FROM local_marks WHERE kind <> 'product';
ALTER TABLE local_marks DROP CONSTRAINT local_marks_pkey;
ALTER TABLE local_marks ADD PRIMARY KEY (key);
ALTER TABLE local_marks DROP COLUMN kind;
