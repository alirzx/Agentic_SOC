-- 115_correlation_rule_catalog.sql
--
-- Consolidated foundation for the per-rule correlation catalog.
--
-- This migration is intentionally complete for fresh databases:
--   096 creates the table and constraints;
--   097 seeds the 2181-rule canonical catalog.
--
-- Runtime tenant/operator rows are supported, while public security_content rows
-- remain global. The old 098-102 migration series is superseded by this chain.

BEGIN;

CREATE TABLE IF NOT EXISTS correlation_rule_catalog (
    id                      UUID        PRIMARY KEY,
    rule_name               VARCHAR(500) NOT NULL,
    content_name            VARCHAR(500),
    rule_id                 VARCHAR(64),
    category                VARCHAR(64),
    asset_type              VARCHAR(128),
    security_domain         VARCHAR(64),
    rule_type               VARCHAR(64),
    status                  VARCHAR(32),
    data_models             JSONB       NOT NULL DEFAULT '[]'::jsonb,
    output_fields           JSONB       NOT NULL DEFAULT '[]'::jsonb,
    output_fields_known     BOOLEAN     NOT NULL DEFAULT FALSE,
    field_kinds             JSONB       NOT NULL DEFAULT '{}'::jsonb,
    observation_shape       VARCHAR(48),
    observation_key_columns JSONB       NOT NULL DEFAULT '[]'::jsonb,
    key_columns_by_kind     JSONB       NOT NULL DEFAULT '{}'::jsonb,
    entity_field            VARCHAR(255),
    entity_type             VARCHAR(64),
    threat_object_fields    JSONB       NOT NULL DEFAULT '[]'::jsonb,
    threat_object_types     JSONB       NOT NULL DEFAULT '{}'::jsonb,
    detection_file          TEXT,
    search_hash             CHAR(64),
    catalog_version         VARCHAR(32),
    tenant_id               UUID,
    scope                   VARCHAR(16) NOT NULL DEFAULT 'global',
    role_family             VARCHAR(64),
    role_detail             VARCHAR(128),
    c2_family               VARCHAR(128),
    schema_hash             CHAR(64) NOT NULL DEFAULT repeat('0', 64),
    source_version          VARCHAR(32) NOT NULL DEFAULT 'legacy',
    replacement_allowed     BOOLEAN NOT NULL DEFAULT TRUE,
    donor_rule_ids          JSONB NOT NULL DEFAULT '[]'::jsonb,
    source                  VARCHAR(32) NOT NULL DEFAULT 'security_content',
    derived_from            VARCHAR(32) NOT NULL DEFAULT 'content',
    sample_alert_id         UUID,
    learned_at              TIMESTAMPTZ,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE correlation_rule_catalog
    ADD COLUMN IF NOT EXISTS tenant_id UUID,
    ADD COLUMN IF NOT EXISTS scope VARCHAR(16) NOT NULL DEFAULT 'global',
    ADD COLUMN IF NOT EXISTS role_family VARCHAR(64),
    ADD COLUMN IF NOT EXISTS role_detail VARCHAR(128),
    ADD COLUMN IF NOT EXISTS c2_family VARCHAR(128),
    ADD COLUMN IF NOT EXISTS threat_object_types JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS schema_hash CHAR(64) NOT NULL DEFAULT repeat('0', 64),
    ADD COLUMN IF NOT EXISTS source_version VARCHAR(32) NOT NULL DEFAULT 'legacy',
    ADD COLUMN IF NOT EXISTS replacement_allowed BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS donor_rule_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS source VARCHAR(32) NOT NULL DEFAULT 'security_content',
    ADD COLUMN IF NOT EXISTS derived_from VARCHAR(32) NOT NULL DEFAULT 'content',
    ADD COLUMN IF NOT EXISTS sample_alert_id UUID,
    ADD COLUMN IF NOT EXISTS learned_at TIMESTAMPTZ;

UPDATE correlation_rule_catalog c
   SET tenant_id = a.tenant_id,
       scope = 'tenant',
       replacement_allowed = FALSE,
       source_version = CASE WHEN c.catalog_version IS NOT NULL THEN c.catalog_version ELSE 'legacy' END
  FROM alerts a
 WHERE c.source = 'runtime'
   AND c.tenant_id IS NULL
   AND c.sample_alert_id = a.id;

DELETE FROM correlation_rule_catalog
 WHERE source = 'runtime'
   AND tenant_id IS NULL;

UPDATE correlation_rule_catalog
   SET tenant_id = NULL,
       scope = CASE WHEN source = 'operator' THEN 'operator' ELSE 'global' END,
       source = CASE WHEN source IS NULL THEN 'security_content' ELSE source END,
       derived_from = CASE WHEN derived_from IS NULL THEN 'content' ELSE derived_from END,
       source_version = CASE WHEN catalog_version IS NOT NULL THEN catalog_version ELSE 'legacy' END,
       replacement_allowed = CASE WHEN source = 'operator' THEN FALSE ELSE TRUE END
 WHERE tenant_id IS NULL
   AND source <> 'runtime';

ALTER TABLE correlation_rule_catalog
    DROP CONSTRAINT IF EXISTS correlation_rule_catalog_rule_name_key,
    DROP CONSTRAINT IF EXISTS correlation_rule_catalog_scope_check,
    DROP CONSTRAINT IF EXISTS correlation_rule_catalog_tenant_scope_check,
    DROP CONSTRAINT IF EXISTS correlation_rule_catalog_runtime_scope_check,
    DROP CONSTRAINT IF EXISTS correlation_rule_catalog_schema_hash_check,
    DROP CONSTRAINT IF EXISTS correlation_rule_catalog_source_check,
    DROP CONSTRAINT IF EXISTS correlation_rule_catalog_derived_from_check;

ALTER TABLE correlation_rule_catalog
    ADD CONSTRAINT correlation_rule_catalog_scope_check
        CHECK (scope IN ('global', 'tenant', 'operator')),
    ADD CONSTRAINT correlation_rule_catalog_tenant_scope_check
        CHECK (
            (scope = 'tenant' AND tenant_id IS NOT NULL)
            OR (scope = 'global' AND tenant_id IS NULL)
            OR (scope = 'operator')
        ),
    ADD CONSTRAINT correlation_rule_catalog_runtime_scope_check
        CHECK (
            (source = 'security_content' AND tenant_id IS NULL AND scope = 'global')
            OR (source = 'runtime' AND tenant_id IS NOT NULL AND scope = 'tenant')
            OR (source = 'operator' AND scope = 'operator')
        ),
    ADD CONSTRAINT correlation_rule_catalog_schema_hash_check
        CHECK (schema_hash ~ '^[0-9a-f]{64}$'),
    ADD CONSTRAINT correlation_rule_catalog_source_check
        CHECK (source IN ('security_content', 'runtime', 'operator')),
    ADD CONSTRAINT correlation_rule_catalog_derived_from_check
        CHECK (derived_from IN ('content', 'spl', 'alert_fields', 'catalog_neighbors'));

CREATE UNIQUE INDEX IF NOT EXISTS ix_correlation_rule_catalog_global_rule_name
    ON correlation_rule_catalog (rule_name)
    WHERE tenant_id IS NULL;

CREATE UNIQUE INDEX IF NOT EXISTS ix_correlation_rule_catalog_tenant_rule_name
    ON correlation_rule_catalog (tenant_id, rule_name)
    WHERE tenant_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_correlation_rule_catalog_output_fields
    ON correlation_rule_catalog USING GIN (output_fields jsonb_path_ops);

CREATE INDEX IF NOT EXISTS ix_correlation_rule_catalog_rule_id
    ON correlation_rule_catalog (rule_id)
    WHERE rule_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_correlation_rule_catalog_shape
    ON correlation_rule_catalog (observation_shape);

CREATE INDEX IF NOT EXISTS ix_correlation_rule_catalog_content_name
    ON correlation_rule_catalog (lower(content_name));

CREATE INDEX IF NOT EXISTS ix_correlation_rule_catalog_source_scope
    ON correlation_rule_catalog (source, scope, tenant_id, learned_at DESC NULLS LAST);

CREATE INDEX IF NOT EXISTS ix_correlation_rule_catalog_schema_hash
    ON correlation_rule_catalog (schema_hash);

CREATE INDEX IF NOT EXISTS ix_correlation_rule_catalog_search_hash
    ON correlation_rule_catalog (search_hash)
    WHERE search_hash IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_correlation_rule_catalog_role_family
    ON correlation_rule_catalog (role_family)
    WHERE role_family IS NOT NULL;

ALTER TABLE correlation_observations
    ADD COLUMN IF NOT EXISTS hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS process_guids JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS process_names JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS urls JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS files JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS registry_keys JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS commands JSONB NOT NULL DEFAULT '[]'::jsonb,
    ADD COLUMN IF NOT EXISTS entity_artifacts JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS catalog_version VARCHAR(32),
    ADD COLUMN IF NOT EXISTS schema_hash CHAR(64),
    ADD COLUMN IF NOT EXISTS search_hash CHAR(64),
    ADD COLUMN IF NOT EXISTS role_family VARCHAR(64),
    ADD COLUMN IF NOT EXISTS role_detail VARCHAR(128),
    ADD COLUMN IF NOT EXISTS c2_family VARCHAR(128);

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = 'public'
          AND table_name = 'correlation_rule_identity_maps'
    ) THEN
        DELETE FROM correlation_rule_identity_maps
         WHERE rule_name = 'ESCU - *';
    END IF;
END $$;

COMMENT ON TABLE correlation_rule_catalog IS
    'Generated per-rule output schema for Splunk ESCU saved searches, plus tenant/operator overrides.';

COMMENT ON COLUMN correlation_rule_catalog.field_kinds IS
    'Map of output field -> canonical entity kind, including typed threat objects.';

COMMENT ON COLUMN correlation_rule_catalog.threat_object_types IS
    'security_content threat-object field -> declared type provenance.';

COMMENT ON COLUMN correlation_observations.entity_artifacts IS
    'Bounded typed security_content entities not represented by a legacy bucket.';

COMMENT ON COLUMN correlation_rule_catalog.tenant_id IS
    'Tenant-scoped runtime/operator schema. NULL means global reference data.';

COMMENT ON COLUMN correlation_rule_catalog.scope IS
    'global = shared seed; tenant = tenant runtime; operator = tenant or global override.';

COMMENT ON COLUMN correlation_rule_catalog.schema_hash IS
    'SHA-256 of the canonical field kinds, key columns, shape and role metadata.';

COMMIT;
