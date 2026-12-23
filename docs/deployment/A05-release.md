# A05.1 and A05.2 coordinated source manifest

No rollout authorization. No images or registry digests supplied. Resolve the immutable SOC release revision with `git log -1 --format=%H -- docs/deployment/A05-release.md` on this candidate. Require its direct parent to be the source revision below and only documentation and disabled example settings in the release commit. Record the resolved commit as AISOC_TAG and compare all three full revisions against both remotes before building.

|Repository|Qualified source|Branch|
|---|---|---|
|Agentic_SOC|82398d873eaabd225e3b47d2364fd8e70cfb34b6|feat/soc-hermes-runtime-foundation-v1|
|SOC_HermesAgent_engine|47adab7c6707324c696d6b92271a24323a7266eb|feat/soc-hermes-runtime-foundation-v1|
|Soorin_Bidirectional_Temporal_Knowledge_Graph|deb2043a0134fe2bcc22a847accddf12bc792d2b|feat/soc-workspace-kb-provisioning-v1|

## Build in order

1. Follow the [sealed Hermes recipe](https://github.com/SoorinSecurity/SOC_HermesAgent_engine/blob/47adab7c6707324c696d6b92271a24323a7266eb/soc_engine/README.md#a02-sealed-build-and-acceptance) from the upstream archive and generated install stamp at v1.0.7 (364f6582025d4c9c85690e1030924699f175b02d). Build target runtime. Verify lock hashes, PM Python 3.14.9, SQLite 3.53.4, provenance, scans and SBOM. Build the child with `docker build -f soc_engine/Dockerfile --build-arg HERMES_BASE="$HERMES_BASE" -t "soc-hermes-engine:$(git rev-parse HEAD)" .` and run verify_build --image as documented. Require independent verified registry digests for HERMES_BASE and SOC_ENGINE_IMAGE. No host interpreter changes.
2. Build TKG app only from its checkout with `docker build -f docker/Dockerfile --build-arg SOORIN_BUILD_REVISION="$(git rev-parse HEAD)" --build-arg CARGO_BUILD_JOBS=1 -t "soorin-app:$(git rev-parse HEAD)" .`. Verify docker.arvancloud.ir Node 20-slim, Rust 1.99.1-slim-bookworm and Debian bookworm-slim base manifests. Pin the reviewed result in SOORIN_IMAGE. Preserve database and all model images.
3. Build SOC Agents, API and Web serially. Verify python:3.11-slim and node:20-alpine base manifests and retain approved mirrors. API supplies Sync, Reconcile and Provision. Web uses repository root and apps/web/Dockerfile. Preserve all unrelated services, external networks and volumes. Use clean contexts and private inputs outside Git. Follow the [build controls and isolated restore](SERVER55_SOC_BUILD.md) with the following additions.

```bash
set -eu
export AISOC_TAG="$(git rev-parse HEAD)" COMPOSE_PARALLEL_LIMIT=1 DOCKER_BUILDKIT=1
test "$(git rev-parse HEAD^)" = 82398d873eaabd225e3b47d2364fd8e70cfb34b6
export SOC_HERMES_OVERLAY=on SOC_TKG_OVERLAY=private-ca SOC_TKG_PROVISION_OVERLAY=on
export SOC_COMPOSE_ENV="${SOC_COMPOSE_ENV:?}" SOC_RUNTIME_OVERRIDE="${SOC_RUNTIME_OVERRIDE:?}"
bash scripts/server55_soc_build.sh config
bash scripts/server55_soc_build.sh preflight
bash scripts/server55_soc_build.sh build-candidate
```

## Private inputs and ownership

- The provisioning overlay defaults off. AISOC_TKG_PROVISION_ENABLED and AISOC_TKG_PROVISION_BACKFILL default false. The overlay derives API AISOC_TKG_GRAPH_WORKSPACE_KB_ENABLED from the former. Existing GRAPH_ENABLED, RECON_ENABLED, AUTO_INGEST_ENABLED and RECONCILE_ENABLED controls with prefix AISOC_TKG_ remain independent.
- In TKG set UTOPIA_SOC_PROVISIONER_USER_ID (empty disables) to a dedicated workspace administrator UUID. SOC AISOC_TKG_PROVISION_WORKSPACE_ID identifies that TKG deployment workspace. Each SOC tenant UUID owns one restricted KB. Display names use the first 64 characters after trimming. Never adopt by name. Review exact legacy identifiers, visibility, tenant, ontology and both existing KBs before activation.
- AISOC_TKG_ORIGIN_SERVER55 must be the verified HTTPS origin without path or userinfo. Mount AISOC_TKG_CA_FILE_HOST at /run/ca/tkg.pem. Only Provision receives AISOC_TKG_PROVISION_KEY_HOST as AISOC_TKG_PROVISION_KEY_FILE at /run/secrets/tkg-admin, a read-only dedicated JWT outside shared directories. Schedule admin rotation and verify expiry manually.
- Precreate AISOC_TKG_READER_DIR, AISOC_TKG_INGEST_DIR and AISOC_TKG_DIAGNOSTICS_DIR (defaults /etc/aisoc/tkg/reader, ingest and diagnostics under the same parent). Provision writes /run/secrets/tkg/{reader,ingest,diagnostics}. Set owner and group inheritance for each consumer, directory access 0750 plus setgid where needed. Check actual nested permissions and umask. Files use 0640, fsync and atomic replacement. API and Agents read reader only, Sync ingest only, Reconcile diagnostics only. Test denied cross-reads. Verify single-KB read and receipt_status PATs, 90-day issue, replacement on 401, and explicit old-token revocation after validating consumers.
- AISOC_TKG_PROVISION_DATABASE_URL uses a separate restricted LOGIN inheriting aisoc_tkg_provisioner only. No superuser, BYPASSRLS, CREATEROLE, app membership or object ownership. Never give the migration DSN to this worker.
- SOC_ENGINE_KEY_FILE is an independent private 32–256 character alphanumeric secret mounted at /run/secrets/soc_engine_key. Verify UID/GID 10001, read-only root, bounded tmpfs, no capabilities, no new privileges, 1 CPU, 1 GiB, 64 PIDs and one worker. Only API and Agents may reach http://agent-engine:8097 on hermes_internal. No host port or other engine networks. Both consumers retain aisoc-demo, aisoc-privacy and aisoc-tkg. The three TKG workers use aisoc-demo and aisoc-tkg only.

## Ordered activation after approval

Restore both backups in isolation first. Compare ledgers, grants, checksums, 093 drift, RLS and lock times. Quiesce connector changes and delivery. In TKG apply the normal app migration chain through 10014 with separate migration credentials. Check existing source authority, ontology and receipts before enabling provisioning. Use the existing project and private override last.

```bash
export SOORIN_SOC_INTEGRATION=on
bash scripts/server55_tkg_production.sh config
bash scripts/server55_tkg_production.sh preflight
docker compose --project-directory "$PWD" --env-file "${SOORIN_PROD_ENV_FILE:?}" -p soorin-tkg-server55 \
  -f docker-compose.production.yml -f docker-compose.models-production.yml --profile models \
  -f docker-compose.tkg-network.override.yml -f "${SOORIN_PROD_RUNTIME_OVERRIDE:?}" \
  up -d --no-deps --no-build --pull never --force-recreate app
```

In SOC run `python -m app.scripts.run_migrations` from the API image with the migration owner through 137 (145 forward files). Require zero pending on repeat. Precreate aisoc_tkg_provisioner NOLOGIN if the owner lacks CREATEROLE. Reapply services/api/scripts/provision_tkg_derived_roles.sql as owner with existing distinct Sync and Reconcile roles. Grant the provisioning group to its login. Verify tenant scope under each runtime identity.

Use the validated SOC shell environment above. Execute each stage separately after health checks. Never run blanket up, down or pull.

```bash
C=(docker compose --project-directory "$PWD" --env-file "$SOC_COMPOSE_ENV" -p aisoc-demo
 -f infra/compose/docker-compose.demo.yml -f infra/compose/privacy-network.override.yml
 -f infra/compose/privacy-ca.override.yml -f infra/compose/tkg-network.override.yml
 -f infra/compose/tkg-ca.override.yml --profile tkg-sync
 -f infra/compose/tkg-provisioning.override.yml -f infra/compose/hermes-production.override.yml
 -f "$SOC_RUNTIME_OVERRIDE")
roll() { "${C[@]}" up -d --no-deps --no-build --pull never --force-recreate "$@"; }
roll agent-engine
# Verify authenticated discovery, rejection and a controlled protected completion.
roll agents api web
"${C[@]}" run --rm --no-deps tkg-provision python -m app.services.tkg.provision
# After ownership review set AISOC_TKG_PROVISION_ENABLED=true, revalidate config.
roll tkg-provision api
# Verify scoped access and publication before starting enabled delivery workers.
roll tkg-sync tkg-reconcile
```

Provision runs `python -m app.services.tkg.provision --apply`. Watch pending, provisioning, retry_scheduled, ready, failed, conflict and disabled counts. The lease lasts 60 s. Network operations can run inside a 30 s transaction with 2 s lock timeout and 10 s HTTP timeout. Recheck ready workspaces every minute. Retry failures exponentially then hourly after eight attempts. Investigate conflicts manually. One new enabled Splunk connector and up to eight refreshed sources per pass. Other normalization formats are outside automatic registration. Confirm retired source denial remotely and audit orphan sources after interrupted creation or deletion. Historical replay requires separate approval. Inspect workspace_tkg_backfill and outbox uniqueness, rate and lag before enabling 100-row pages. Reconcile late commits against history.

Validate DLP registration for every tenant. Keep scripts/server55_privacy_tenant_sync.sh under separate approval because it can recreate the privacy service and replay the dead-letter queue. Never bypass privacy. Check empty and populated graphs, membership changes, search, Recon, delivery and credential rotation. Keep AISOC_RUNTIME_BACKEND=native, AISOC_RUNTIME_OPERATIONAL=false, AISOC_RUNTIME_WORKSPACES=[] and AISOC_RUNTIME_ROUTES={} until approved. Require AISOC_LLM_PRIVACY_ENABLED=1 and AISOC_LLM_PRIVACY_REQUIRED=1. For a pilot set operational true, approved UUID list and per-service [profile map](../engineering/hermes-integration-v1/A05-workloads.md) together. Verify actual provider usage, DLP denial, lease loss, cancellation, restart, browser journeys and rollback before expansion.

On failure remove pilot routing, disable backfill and provisioning, stop Provision explicitly, drain delivery and reconcile uncertain calls before replay. Restore saved private inputs and compatible image IDs selectively. Stop the engine after removing consumers. Older connector deletion and KB-wide authority code may be unsafe after migration. Keep affected writes paused and roll forward or use a rehearsed coordinated database restore with evidence reconciliation. Never erase ledger entries or historical KBs.
