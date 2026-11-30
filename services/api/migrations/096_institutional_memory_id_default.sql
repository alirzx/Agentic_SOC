-- Repair tables originally created through the ORM. Existing IDs are retained.
ALTER TABLE aisoc_institutional_memory ALTER COLUMN id SET DEFAULT gen_random_uuid();
