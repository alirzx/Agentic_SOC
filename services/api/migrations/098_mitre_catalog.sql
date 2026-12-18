-- 098_mitre_catalog.sql
--
-- Canonical MITRE ATT&CK reference catalog.
--
-- This is global reference data shared by the API, agents, ingest, and
-- correlation services. It is not tenant-scoped and must not carry tenant_id.

BEGIN;

CREATE TABLE IF NOT EXISTS mitre_catalog_versions (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    catalog_version     VARCHAR(64) NOT NULL,
    source_commit_hash  VARCHAR(64),
    attack_spec_version VARCHAR(32),
    release_date        TIMESTAMPTZ,
    domains             JSONB NOT NULL DEFAULT '[]'::jsonb,
    is_active           BOOLEAN NOT NULL DEFAULT TRUE,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (catalog_version)
);

CREATE TABLE IF NOT EXISTS mitre_tactics (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    catalog_version VARCHAR(64) NOT NULL,
    domain          VARCHAR(32) NOT NULL,
    external_id     VARCHAR(16) NOT NULL,
    stix_id         TEXT NOT NULL,
    name            VARCHAR(255) NOT NULL,
    shortname       VARCHAR(128) NOT NULL,
    description     TEXT,
    url             TEXT,
    deprecated      BOOLEAN NOT NULL DEFAULT FALSE,
    revoked         BOOLEAN NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ,
    modified_at     TIMESTAMPTZ,
    metadata        JSONB NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (catalog_version, domain, external_id),
    UNIQUE (catalog_version, domain, stix_id)
);

CREATE TABLE IF NOT EXISTS mitre_techniques (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    catalog_version     VARCHAR(64) NOT NULL,
    domain              VARCHAR(32) NOT NULL,
    external_id         VARCHAR(32) NOT NULL,
    stix_id             TEXT NOT NULL,
    name                VARCHAR(255) NOT NULL,
    description         TEXT,
    is_subtechnique     BOOLEAN NOT NULL DEFAULT FALSE,
    parent_external_id  VARCHAR(32),
    parent_stix_id      TEXT,
    url                 TEXT,
    platforms           JSONB NOT NULL DEFAULT '[]'::jsonb,
    data_sources        JSONB NOT NULL DEFAULT '[]'::jsonb,
    mitre_version       VARCHAR(32),
    deprecated          BOOLEAN NOT NULL DEFAULT FALSE,
    revoked             BOOLEAN NOT NULL DEFAULT FALSE,
    created_at          TIMESTAMPTZ,
    modified_at         TIMESTAMPTZ,
    metadata            JSONB NOT NULL DEFAULT '{}'::jsonb,
    UNIQUE (catalog_version, domain, external_id),
    UNIQUE (catalog_version, domain, stix_id)
);

CREATE TABLE IF NOT EXISTS mitre_technique_tactics (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    catalog_version VARCHAR(64) NOT NULL,
    domain          VARCHAR(32) NOT NULL,
    technique_id    VARCHAR(32) NOT NULL,
    tactic_id       VARCHAR(16) NOT NULL,
    tactic_shortname VARCHAR(128),
    kill_chain_name VARCHAR(64),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (catalog_version, domain, technique_id, tactic_id)
);

CREATE INDEX IF NOT EXISTS ix_mitre_tactics_catalog_domain
    ON mitre_tactics (catalog_version, domain);

CREATE INDEX IF NOT EXISTS ix_mitre_tactics_external_id
    ON mitre_tactics (external_id);

CREATE INDEX IF NOT EXISTS ix_mitre_tactics_shortname
    ON mitre_tactics (shortname);

CREATE INDEX IF NOT EXISTS ix_mitre_techniques_catalog_domain
    ON mitre_techniques (catalog_version, domain);

CREATE INDEX IF NOT EXISTS ix_mitre_techniques_external_id
    ON mitre_techniques (external_id);

CREATE INDEX IF NOT EXISTS ix_mitre_techniques_parent_external_id
    ON mitre_techniques (catalog_version, domain, parent_external_id)
    WHERE parent_external_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS ix_mitre_techniques_name
    ON mitre_techniques (lower(name));

CREATE INDEX IF NOT EXISTS ix_mitre_technique_tactics_technique
    ON mitre_technique_tactics (catalog_version, domain, technique_id);

CREATE INDEX IF NOT EXISTS ix_mitre_technique_tactics_tactic
    ON mitre_technique_tactics (catalog_version, domain, tactic_id);

CREATE TABLE IF NOT EXISTS mitre_tactic_role_mapping (
    tactic_id       VARCHAR(16) PRIMARY KEY,
    tactic_shortname VARCHAR(128) NOT NULL,
    role_family     VARCHAR(64) NOT NULL,
    role_detail     VARCHAR(128) NOT NULL DEFAULT '',
    confidence      VARCHAR(16) NOT NULL DEFAULT 'catalog',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMENT ON TABLE mitre_tactic_role_mapping IS
    'Canonical MITRE tactic to correlation role-family fallback. Rule and catalog overrides take precedence.';

COMMIT;
