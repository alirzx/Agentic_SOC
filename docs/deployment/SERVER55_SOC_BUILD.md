# Server 55: Mirror-aware, non-destructive SOC build

This workflow targets the existing `aisoc-demo` Compose project and preserves its PostgreSQL, Redis, Kafka and ZooKeeper containers, named volumes, and independently deployed `soorin-privacy-v2` production Gateway.

For A05.3 use the [three-repository release manifest](A05-release.md) first. Use its main revision checks and activation order.

## A05.3 selective candidate

This section takes precedence over the broad build and Web rebuild examples below for this candidate. Only source and local mocked behavior have been qualified. No production credentials, registry digest, deployment or provider acceptance are implied. Use the [engineering checkpoint](../engineering/hermes-integration-v1/A04-operations.md#a05-rc-checkpoint) and the three main checkouts. Confirm all three full SHAs against the release record and both remotes. Preserve existing private configuration and inventory running image IDs, including enabled TKG workers and any previous engine.

### Image sequence

1. Use the [pinned Hermes recipe](https://github.com/SoorinSecurity/SOC_HermesAgent_engine/blob/2cd4ec38cf1e55b08d74b4ca8bab4be2ab57fe83/soc_engine/README.md#a02-sealed-build-and-acceptance), starting at the upstream base build block. Build the clean v1.0.7 archive with its generated install stamp and original multi-stage Dockerfile targeting runtime. The host only writes JSON. PM provides Python 3.14.9 inside the image. Require SQLite at least 3.51.3, the upstream build targets 3.53.4. Do not upgrade the host or SOC interpreters.
2. Verify the approved base manifest and supply its actual repository digest as HERMES_BASE. Build the SOC child from the pinned engine checkout. Require the child build gate and isolated `verify_build --image` probe, interpreter and SQLite reports, provenance, SBOM and vulnerability review. Preload the approved engine repository digest on the target. The overlay never pulls. Obtain a new independent random alphanumeric service credential of 32–256 characters from the secret manager. Keep the source file outside Git and readable only by authorized processes including UID 10001. Compose file secrets may preserve host permissions. Test actual read access from all three container users without printing the key. Do not reuse DLP, TKG or model credentials.
3. From a clean SOC checkout export the existing private file paths and approved mirrors. Keep the effective HTTPS APT mirrors identical in the shell and Compose so the probe checks the build sources. Use the existing trusted PyPI index without embedded credentials. Preserve signatures, certificate verification, expiry checks and BuildKit cache. Use a dedicated clean build context without ignored local files or secrets. Run only the following build commands in the authorized server stage.

```bash
set -eu
export SOC_HERMES_OVERLAY=on
export SOC_TKG_OVERLAY=private-ca SOC_TKG_PROVISION_OVERLAY=on
export AISOC_TKG_PROVISION_ENABLED=false AISOC_TKG_PROVISION_BACKFILL=false
test "$(git rev-parse HEAD)" = "${SOC_REV:?approved revision required}"
export AISOC_TAG="$(git rev-parse HEAD)"
export DOCKER_BUILDKIT=1 COMPOSE_PARALLEL_LIMIT=1
: "${SOC_ENGINE_IMAGE:?approved engine repository digest required}"
: "${SOC_ENGINE_KEY_FILE:?independent secret path required}"
export SOC_ENGINE_IMAGE SOC_ENGINE_KEY_FILE
docker image inspect "$SOC_ENGINE_IMAGE" >/dev/null
bash scripts/server55_soc_build.sh config
bash scripts/server55_soc_build.sh build-candidate
```

The helper uses project aisoc-demo and its existing SOC_COMPOSE_ENV and SOC_RUNTIME_OVERRIDE paths. The private override remains last after the demo, privacy network and CA, TKG network, TKG CA, tkg-provisioning and hermes-production overlays. Never add hermes-runtime or hermes-evaluation to this stack. The candidate command checks the project, networks and mounts, enforces revision tags and inactive routes, probes Debian, snapshots running images, then builds Agents, API and Web serially. Verify the three new local IDs. Sync and Reconcile reference the exact API image. AISOC_TAG also affects unrelated definitions, so never issue a blanket Compose up or pull. The coordinated release also needs the separate TKG app build.

### Rendered network and configuration policy

| Services | aisoc-demo | aisoc-privacy external | aisoc-tkg external | hermes_internal |
| --- | --- | --- | --- | --- |
| API and Agents | yes | yes | yes | yes |
| tkg-sync, tkg-reconcile and tkg-provision | yes | no | yes | no |
| agent-engine | no | no | no | yes |
| Remaining SOC services | yes | no | no | no |

The engine uses internal DNS at `http://agent-engine:8097`, one replica and no published ports. This is a private bearer-authenticated HTTP link. Reassess transport security before extending it beyond the isolated host. The overlay sets SOC_ENGINE_MODE to operational, SOC_ENGINE_BIND to 0.0.0.0 and SOC_ENGINE_CONCURRENCY to one. It mounts SOC_ENGINE_KEY_FILE at /run/secrets/soc_engine_key. Require UID/GID 10001, read-only root, no capabilities, no new privileges, bounded tmpfs, one CPU, 1 GiB and 64 PIDs. Preserve external network names, DNS aliases, CA paths and signing keys. API and Agents keep TKG reader mounts. Sync keeps ingest and Reconcile keeps diagnostics.

Only API and Agents receive AISOC_RUNTIME_URL, AISOC_RUNTIME_KEY_FILE, AISOC_RUNTIME_HERMES_ENABLED=true, AISOC_RUNTIME_BACKEND=native, AISOC_RUNTIME_OPERATIONAL=false, AISOC_RUNTIME_WORKSPACES=[] and AISOC_RUNTIME_ROUTES={}. Require existing remote HTTPS privacy with AISOC_LLM_PRIVACY_ENABLED=1 and AISOC_LLM_PRIVACY_REQUIRED=1. Keep human traces disabled and local model variables absent. Unreadable configured keys block startup. For a later authorized pilot, change all three authorization fields together in a reviewed per-service private override. Set operational true, workspaces to a JSON list of approved canonical tenant UUIDs and routes to a JSON map such as `{"auto":"hermes"}` on Agents or `{"api":"hermes"}` on API. Authorize only reviewed [workloads](../engineering/hermes-integration-v1/A05-workloads.md) for each service. Keep unselected routes native. Revalidate config and reset all three fields for rollback.

### Restored database and acceptance

Compare the actual server migration ledger by **filename** with the 145 forward SQL files. Exclude 074_three_layer_dedup_down.sql. The tree matches reviewed main. Reconciliation adds 115–118 correlation and MITRE catalogs and seeds, 119–121 deduplication, evidence windows and worker status, 122–125 case merge/split, TKG scope, entities and Splunk rule context, 126–130 streaming reassessment, connector deletion, rebuild and indexes, 131–135 witness backfill, membership guards and cleanup, and 136 forced tenant RLS and 137 workspace provisioning. Review data changes and lock windows before rollout. Main also corrected the 077 outcome comment and changed 093 defaults, timestamps, nullability and owner membership insertion. A prior 093 ledger entry will skip those changes. Compare actual schema and memberships, block cutover on drift and prepare a separately reviewed forward repair. Never delete ledger rows or mark scripts applied manually.

Restore a verified backup into a new isolated database with no route to production. Record database identity, migration ledger, grants, ownership, per-tenant counts and representative checksums for alerts, correlations, cases, memberships, cost rows, investigation history, TKG bindings and receipts. Verify restoration and rollback before proceeding. Set DATABASE_URL only in an isolated restore environment file using the migration owner with required schema, DDL and backfill access. Check the resolved host and database from the disposable network. Run the API image twice with the following command, expecting zero pending files on the second pass.

```bash
docker run --rm --network "${RESTORE_ONLY_NETWORK:?}" --env-file "${RESTORE_ONLY_ENV:?}" \
  -e AISOC_MIGRATIONS_REQUIRED=1 --entrypoint python \
  "ghcr.io/beenuar/aisoc-core-api:$AISOC_TAG" -m app.scripts.run_migrations
```

Compare data and explain every delta. Verify actual API, Agents, correlation, Sync and Reconcile role grants separately, including the scoped cost ledger and non-owner RLS checks with app.current_tenant_id set, unset and switched. Confirm both correlation and API enforce the same tenant setting before 136 is accepted. Inventory the deployed main baseline for Web, correlation, connectors, ingest and fusion compatibility. If it predates the reviewed main behavior, stop and qualify those differences separately before cutover.

After separate activation authorization, verify existing dependencies first. Start only agent-engine, verify authenticated discovery and negative auth, then Agents and API with native defaults, then enabled Sync and Reconcile using the same API ID. Use the exact validated file order and project with selective `up -d --no-deps --no-build`. Do not recreate existing networks. Test native behavior, DLP encode/decode and denial, TKG certificates and workspace isolation, restored persistence and replay fencing, then one permitted pilot workspace. Check model aliases, tenant credentials, actual usage and cost, cancellation, busy/timeout, duplicate receipts, restart, degraded reports, authenticated Alert and Case UI and rollback. No live response actions.

On failure disable pilot routes, drain or reconcile outstanding calls, restore the previous private inputs and snapshot image IDs, recreate only affected consumers and workers with their matching API revision, and stop the candidate engine after routing is removed. Verify native health, scoped access, queues and data continuity. Preserve volumes and external networks. Use the separately rehearsed database recovery procedure if schema compatibility fails.

## Current server prerequisites

- Approved source revision synced with the authorized remotes and a clean worktree.
- Existing `.env` mode 0600, remote Privacy backend enabled and required; current SOC Bearer token and tenant signing key already match DLP. **Never regenerate the DLP master key or its registered SOC token for a routine SOC build.**
- Gateway Caddy, FastAPI and TLS Redis healthy; external network `aisoc-privacy` exists.
- Private CA at `/opt/soorin/secrets/dlp/soc-ca-bundle.pem`; runtime override `~/soc-deploy/runtime-security.override.yml`.
- Baseline Compose inputs are the demo base, privacy networking, privacy CA and the server-only runtime override. TKG adds its own network and optional CA overlay before that final override.
- Check the disk and memory available for the affected builds. Preserve the current image IDs for rollback and build one service at a time.

For this release, complete the [runtime qualification and selective rollout](SOC_RUNTIME_HARDENING.md#server-55-qualification-sequence) before using the general build stages. Review migrations 096 and 097 against a restored database. The release checklist includes the five-file server patch comparison and the expected API image sharing with TKG Sync and Reconcile.

## Selective pre-release procedure

Run these steps on Server 55 only after approval of the exact immutable Git revision and its required CI run. The default helper builds all eight application images. This release changes API, Agents and Web. The TKG Sync and Reconcile services consume the same API image. API and Agents build from `services/api` and `services/agents`. Web uses the repository root and `apps/web/Dockerfile`.

1. Inventory the current Git revision and tracked changes, Compose project, containers and image IDs, disk use, free memory, data mounts, private override paths and existing networks. Compare the five locally changed server files against teammate commit `c1fb0eb2` and preserve the server patch in private storage before changing the checkout.
2. Back up the private runtime configuration and existing credential material to access-controlled storage. Back up the PostgreSQL data and rehearse restoration in isolation. Confirm alerts, cases, investigation history, institutional memory, workspace bindings, TKG knowledge bases and receipts survive. Verify migrations 020, 096 and 097 through the restored schema and preserve PostgreSQL, Redis, Kafka and ZooKeeper volumes.
3. Verify the migration role can apply the migration chain. Check the existing service roles with the restored configuration. The Agents aggregate writer needs `INSERT`, the `SELECT` columns used by conflict handling, and `UPDATE` on the existing cost aggregate columns. The call-ID write requires `INSERT` and `SELECT` for its returning column. The API readers need `SELECT` for the scoped ledger and cost queries. Verify schema access and tenant policy behavior without assuming production grants.
4. Capture and tag the currently running application images with the helper's `snapshot` stage. Keep those image references and record the approved Git SHA and resolved image tags for the new release. Preserve the existing private configuration, Docker networks, credentials, and DLP master key.
5. Build only API, Agents and Web using the same Compose project and overlay order as the helper. Review the resolved image references, then selectively recreate those services and the enabled Sync and Reconcile workers, without rebuilding or recreating dependencies. Keep infrastructure and unrelated services running. Use the previously captured images and private settings if rollback is required. Leave the additive migrations in place during application rollback unless a separate reviewed database restoration is required.
6. Verify running image IDs, resolved configuration, health and migration status. Run the authorized production acceptance sequence for workspace isolation, signed DLP/TKG, one Alert and one Case investigation, cost and stage tracking, and scoped delivery and receipts. Validate rollback image availability and record the acceptance result separately from CI.

The following operator example selects only the affected builds. Set `SOC_TKG_OVERLAY` and the private paths to the currently deployed values. Confirm the approved checkout before exporting the immutable tag.

```bash
export AISOC_TAG="$(git rev-parse HEAD)"
export SOC_TKG_OVERLAY=on  # use private-ca if that is the deployed profile
bash scripts/server55_soc_build.sh config
bash scripts/server55_soc_build.sh preflight
bash scripts/server55_soc_build.sh apt-probe
bash scripts/server55_soc_build.sh snapshot

soc_compose=(
  docker compose --project-directory "$PWD" --env-file "${SOC_COMPOSE_ENV:-$PWD/.env}"
  -p aisoc-demo -f infra/compose/docker-compose.demo.yml
  -f infra/compose/privacy-network.override.yml -f infra/compose/privacy-ca.override.yml
  -f infra/compose/tkg-network.override.yml --profile tkg-sync
)
if [[ "$SOC_TKG_OVERLAY" == private-ca ]]; then
  soc_compose+=(-f infra/compose/tkg-ca.override.yml)
fi
soc_compose+=(-f "${SOC_RUNTIME_OVERRIDE:-$HOME/soc-deploy/runtime-security.override.yml}")

"${soc_compose[@]}" config --images
for service in api agents web; do
  "${soc_compose[@]}" build "$service"
done
```

For controlled recreation, use the same `soc_compose` command, approved image tags and explicit service names with `up -d --no-deps --no-build --pull never --force-recreate`. Include `tkg-sync` and `tkg-reconcile` only when those workers are already part of the deployment. A runtime-only settings change needs recreation of the owning service from its existing image. For a source change, use the reviewed new image. Never regenerate secrets for either operation.

## Safe one-command stages

```bash
cd /home/api/Agentic_SOC
git status -sb
bash scripts/server55_soc_build.sh config
bash scripts/server55_soc_build.sh preflight
bash scripts/server55_soc_build.sh build
bash scripts/server55_soc_build.sh smoke
bash scripts/server55_soc_build.sh images
```

`config` resolves Compose and prints a policy result with values hidden. `preflight` checks the existing `aisoc-demo` project, host credential mount paths and required networks. Set `SOC_COMPOSE_ENV` and `SOC_RUNTIME_OVERRIDE` to use explicitly selected protected files. Set `SOC_TKG_OVERLAY=on` for the private TKG network or `private-ca` when the TKG HTTPS endpoint uses a private CA. The default `off` uses the previous DLP-only workflow. The application flags in `.env.example` independently control history, planner, submission and receipt polling.

The Server 55 DLP checkout was `/root/Agent_Data_privacy_gateway` under `soorin-privacy-v2`. Verify the existing project independently. SOC API and Agents use the `agentic-soc-v1` policy profile and the combined CA bundle mounted at `/run/secrets/aisoc-dlp-ca.pem`. Keep unsigned tenant headers and raw LLM human tracing disabled. The optional TKG CA is a separate mount and trust setting. Ingest, Correlation, Fusion and Connectors keep their loopback-only operational ports. The correlation service reaches the API over the internal SOC network.

`build` saves a private image inventory under `~/soc_git_backups`, tags existing application images for rollback and builds one service at a time. A first-time Correlation deployment records `absent` in that inventory. Sync and Reconciler use the one locally built API image and require no separate build. The project name, normal container names and DB, Redis and Kafka volumes remain in the existing SOC Compose project. When using an external runtime override, verify the API and both workers resolve to the same immutable release tag before activation. `smoke` uses the new API and Agents images to check DLP TLS, health, readiness and authenticated policies with synthetic inputs. Build and smoke are explicit operator stages. See the [TKG rollout and rollback sequence](SERVER55_TKG_QUALIFICATION.md#operator-preflight).

## Registry selection

Python service Dockerfiles use one configurable **trusted** mirror for both pip (Poetry bootstrap) and Poetry resolution, default Liara. Select Chabokan only if it is trusted and tested with HTTP GET:

```bash
curl -fLsS --max-time 15 -o /dev/null https://mirror2.chabokan.net/pypi/simple/poetry/
# Select Chabokan for this invocation. Compose reads the exported variable:
export PYPI_INDEX_URL=https://mirror2.chabokan.net/pypi/simple/
bash scripts/server55_soc_build.sh build
unset PYPI_INDEX_URL
```

No source mixing and no TLS-disable option. The Python Dockerfiles resolve within the image and fail loudly on a dependency incompatibility, rather than installing partial manual pip fallback lists. **Only Agents currently has a committed Poetry lockfile.** For reproducible supply-chain pinning, create/review locked dependencies for API, Fusion and Connectors separately; this is not silently auto-committed during an operations build.

The web Dockerfile installs pnpm itself using the configured npm mirror. Realtime uses `npm ci` and its existing `package-lock.json`. Go ingest already uses the Liara proxy and its checked-in `go.sum`. Debian `apt` / Alpine `apk` mirrors are separate. If those fail, use documented trusted OS mirrors, not Python mirrors.

## Production caveats and controlled cutover

The source tree is based on a demo Compose whose DB/Redis/secret defaults need a separate migration and hardening plan. Merely setting `ENV=production` does not make a deployment production-certified. Previously exposed temporary SLA SSH credentials require revocation/rotation.

After successful image build and disposable-container DLP smoke, validate authorized and unauthorized Tenant Context/Encode/Decode, confirm strict fail-closed model egress, and only then plan a **selective** `up -d --no-deps --no-build` application cutover with tested rollback tags. Never run `docker compose down -v`, seed/bootstrap, unreviewed migrations, or volume pruning. Preserve the standalone DLP production Compose, Redis TLS volume, and legacy services during the rollback window.

## Debian APT mirror preflight (API and Agents)

Python mirrors do **not** provide Debian operating-system packages. The two images based on `python:3.11-slim` install OS libraries via signed Debian APT repositories. The base image currently uses Debian 13 `trixie`; the previous build failed reaching `deb.debian.org` over HTTP port 80.

The Dockerfiles select the Dogado Debian archive and its signed Debian Security repository over HTTPS by default. The regional archive used earlier (`archive.debian.petiak.ir`) stopped syncing in Dec 2026: its `trixie-updates` index expired and APT aborts the build. Both Dogado indexes were current and reachable from Server 55 on 2026-12-21; `scripts/server55_soc_build.sh apt-probe` now also rejects an expired `Valid-Until`. Mirror selection is configurable without changing any credentials or runtime Compose service configuration. Debian APT signature verification remains enforced. The regional archive is listed by Debian's mirror service, but its HTTPS availability from Server 55 must be tested.

```bash
cd /home/api/Agentic_SOC
# Use GET, not HEAD. Check BOTH releases and refuse invalid/empty responses.
curl -fLsS --max-time 15 -o /dev/null https://mirror.dogado.de/debian/dists/trixie/InRelease
curl -fLsS --max-time 15 -o /dev/null https://mirror.dogado.de/debian-security/dists/trixie-security/InRelease

# If a reachable trusted Debian mirror differs, override WITHOUT changing tracked files:
export APT_DEBIAN_MIRROR=https://mirror.dogado.de/debian
export APT_SECURITY_MIRROR=https://mirror.dogado.de/debian-security

# Build the previously blocked API first:
docker compose --project-directory "$PWD" -p aisoc-demo \
  -f infra/compose/docker-compose.demo.yml \
  -f infra/compose/privacy-network.override.yml \
  -f infra/compose/privacy-ca.override.yml \
  -f "$HOME/soc-deploy/runtime-security.override.yml" build api agents
```

If either preflight request fails, select another **trusted, reachable HTTPS mirror that actually serves the matching signed trixie/trixie-security repository** before attempting the build. Do not disable signature checks or switch to `http://` merely to bypass connectivity issues.

A fresh `python:3.11-slim` tag might eventually move beyond Debian trixie. The Dockerfile currently assumes the standard `/etc/apt/sources.list.d/debian.sources` layout and must be revised if the base image layout changes; pinning the base image by digest after acceptance is recommended.

The CLI warning that `--progress` is a global Compose flag is harmless. For detailed logs use `docker compose --progress plain ... build api`, or simply run the build helper's `build` stage.

## OpenSSL APT version skew: root cause and safe recovery

On 2026-11-09, `deb.debian.org/debian-security` timed out in the Docker build. APT printed a warning but continued with only the regional `trixie`/updates indexes. The base Python Trixie image already contained `libssl3t64` at `3.5.7-1~deb13u3`, while the available `libssl-dev` candidate required `3.5.7-1~deb13u2`. This was **both** a network problem and a resulting OS package-version mismatch, not a Python/Poetry dependency conflict.

The Dockerfiles now use `APT::Update::Error-Mode=any`, so missing Debian Security metadata fails the build immediately; they do not disable GPG signature checks, remove `trixie-security`, pin a stale OpenSSL version, or downgrade system libraries. The security URL is selected with `APT_SECURITY_MIRROR`; default `https://mirror.dogado.de/debian-security`. The Debian security index is publicly available, but always confirm access from this server:

```bash
cd /home/api/Agentic_SOC
bash scripts/server55_soc_build.sh apt-probe
```

Only proceed when both GET probes pass. If security mirror is unreachable, select another trusted mirror **that actually serves** `/debian-security/dists/trixie-security/InRelease` and rerun; do not proceed with the partial APT indexes. The Docker build prints `apt-cache policy libssl-dev libssl3t64` for further troubleshooting; if an exact-version mismatch persists after a fully successful APT update, review the mirror sync state and base image digest before changing package requirements.

After a successful probe, build the blocked API and Agents first, then the remaining app images using the helper. Do not rebuild or update running DLP containers as part of this fix.

## Poetry application isolation: packaging/virtualenv conflict (2026-11-09)

After Debian APT and Liara PyPI connectivity were fixed, the API build reached dependency installation but `python -m pip check` reported:

```
virtualenv 21.15.6 has requirement packaging>=26.3, but you have packaging 24.2
```

This is a **build-tool versus runtime environment collision**, not a failed Python dependency resolution: Poetry 2.5.1 and its own `virtualenv` requirement had been installed in the system interpreter, while `POETRY_VIRTUALENVS_CREATE=false` made the API install runtime dependencies in that *same* interpreter, downgrading `packaging`.

All four Python images now set `POETRY_VIRTUALENVS_CREATE=true` and `POETRY_VIRTUALENVS_IN_PROJECT=true`. Poetry still bootstraps using the configured Liara mirror, but creates an isolated `/app/.venv` for application dependencies. The integrity check is now `/app/.venv/bin/python -m pip check`, and the runtime `PATH` begins with `/app/.venv/bin`. Poetry itself remains outside that project virtualenv. Neither the private Gateway nor any Docker data volume is affected.

```bash
cd /home/api/Agentic_SOC
bash scripts/server55_soc_build.sh preflight
# API had already passed OS mirror and PyPI resolution; rebuild first.
docker compose --project-directory "$PWD" -p aisoc-demo \
  -f infra/compose/docker-compose.demo.yml \
  -f infra/compose/privacy-network.override.yml \
  -f infra/compose/privacy-ca.override.yml \
  -f "$HOME/soc-deploy/runtime-security.override.yml" build api
# If this succeeds, build agents, fusion and connectors, then web/realtime/ingest:
bash scripts/server55_soc_build.sh build
bash scripts/server55_soc_build.sh smoke
```

Do not remove `pip check`, force a newer `packaging` in the application, or pin/downgrade Poetry's `virtualenv` solely to make an unsafe shared environment pass. If `/app/.venv/bin/python -m pip check` reveals another conflict, that is now a true **application** dependency consistency issue and should be resolved using its Poetry constraints and lockfile. Create and commit the missing API/Fusion/Connectors lockfiles in a separate reviewed reproducibility task.


## Privacy/LLM probe execution inside the Agents image

Agents code lives in `/app/app`; operational scripts live in `/app/scripts`.
The Agents Dockerfile sets `PYTHONPATH=/app` and verifies both CLI help entrypoints
during image build. Use `python -m scripts.<module>` with `--workdir /app`
for Compose one-off runs. **Never run a production LLM call with privacy disabled.**

Set `AISOC_PRIVACY_TEST_TENANT_ID` to the existing canonical UUID
authorized for the SOC DLP client. The test uses a fake *local* model, but the
real HTTPS DLP for context, encode, decode and cleanup. No external provider
is contacted:

```bash
cd /home/api/Agentic_SOC
SOC_COMPOSE=(
  docker compose --project-directory "$PWD" -p aisoc-demo
  -f infra/compose/docker-compose.demo.yml
  -f infra/compose/privacy-network.override.yml
  -f infra/compose/privacy-ca.override.yml
  -f "$HOME/soc-deploy/runtime-security.override.yml"
)
"${SOC_COMPOSE[@]}" config --quiet
"${SOC_COMPOSE[@]}" build agents
"${SOC_COMPOSE[@]}" run --rm --no-deps --workdir /app \
  -e AISOC_PRIVACY_TEST_TENANT_ID \
  --entrypoint python agents -m scripts.check_protected_llm_flow
```

After this succeeds, stop any active investigations and selectively recreate
only `agents` with `--no-deps --no-build --force-recreate`. Run
`docker exec -e AISOC_PRIVACY_TEST_TENANT_ID="$AISOC_PRIVACY_TEST_TENANT_ID"
aisoc-demo-agents python -m scripts.check_protected_llm_flow` to verify the
new running image. Existing infrastructure volumes and DLP Compose are untouched.

A **separate**, explicitly authorized real-LLM Auto-Triage test is
`python -m scripts.privacy_provider_probe --privacy on --allow-provider-call`
with the same tenant variable. It contacts the configured LLM provider, so run
only after checking model routing, budget and operator approval. This probe
does not exercise Kafka consumer offsets, tenant BYOK resolution or the full
API→Agents Investigation route.

If a script fails with `ModuleNotFoundError: app` despite this build gate,
inspect `PYTHONPATH` and Python working directory on that exact image;
do not reinstall Poetry dependencies or modify CA / DLP credentials.
