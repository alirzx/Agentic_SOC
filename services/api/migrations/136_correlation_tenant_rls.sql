BEGIN;

-- Correlation and Case tenant-owned tables must enforce the same GUC used by
-- the API and correlation worker. Explicit tenant_id predicates remain in
-- application queries as defence in depth.

ALTER TABLE aisoc_cases ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_cases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON aisoc_cases;
CREATE POLICY tenant_isolation ON aisoc_cases
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE aisoc_case_comments ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_case_comments FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON aisoc_case_comments;
CREATE POLICY tenant_isolation ON aisoc_case_comments
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE aisoc_case_tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE aisoc_case_tasks FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON aisoc_case_tasks;
CREATE POLICY tenant_isolation ON aisoc_case_tasks
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE correlation_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_observations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_observations;
CREATE POLICY tenant_isolation ON correlation_observations
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE correlation_decisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_decisions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_decisions;
CREATE POLICY tenant_isolation ON correlation_decisions
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

ALTER TABLE correlation_reassessment_queue ENABLE ROW LEVEL SECURITY;
ALTER TABLE correlation_reassessment_queue FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON correlation_reassessment_queue;
CREATE POLICY tenant_isolation ON correlation_reassessment_queue
    USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid)
    WITH CHECK (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::uuid);

COMMIT;
