# A03 reproducibility and image register

Run from the SOC root, in a clean shell without provider credentials. All inputs are synthetic. Keep generated keys, gateway state, build contexts, package caches and logs outside Git. Only the six named services are needed. Never attach the project to shared infrastructure.

## Host regression

Use the [A02 command block](A02-acceptance.md#reproduction-on-a-compatibility-interpreter) unchanged with a fresh private Q directory. The explicit test filenames now collect the additional A03 tests. The optional sibling compatibility imports were pre-existing links to psutil 7.2.2, ruamel.yaml 0.19.1 and snowballstemmer 3.1.1. Use a disposable HOME and terminate the temporary listener after the two client suites. The two-worker overlap case is host-only. A03 used CPython 3.11.9 for SOC and Hermes compatibility and a separate Poetry 3.12 environment for API.

Additional exact commands follow. The API interpreter comes from the existing API environment. The two host pytest groups below require no running containers.

```bash
S=$PWD
A=services/agents
H=$S/../SOC_HermesAgent_engine
API_ENV=$(echo "$HOME"/.cache/pypoetry/virtualenvs/aisoc-api-*-py3.12)
API_PY=$API_ENV/bin/python
(cd $A;env -i PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL= REDIS_URL= AISOC_SKIP_EMBEDDINGS=1 "$S/.venv/bin/python" -m pytest -q -p no:cacheprovider -rs tests/test_{telemetry_routing,playbook_nl_drafter,playbook_nl_drafter_api,explain_endpoint,router_report,privacy_gateway,privacy_final_ownership,privacy_redactor,privacy_remote_contract}.py --tb=short)
(cd services/api;env -i  PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL=postgresql://127.0.0.1:1/test "$API_PY" -m pytest -q -p no:cacheprovider tests/test_{agents_investigation_proxy_contract,agents_tenant_auth,bilingual_incident_report,case_investigation_report_proxy_contract,copilot_digest_context,investigation_explain_report_resolve,investigation_run_summary,playbook_privacy_proxy,report_builder}.py --tb=short -rs)
(cd apps/web && node_modules/.bin/vitest run src/lib/investigationPolling.test.ts src/components/{alerts/AlertInvestigation,alerts/InvestigationRail,cases/CaseWorkspace,layout/Sidebar}.test.tsx)
.venv/bin/python scripts/check_engine_contract.py --hermes "$H"
.venv/bin/python scripts/sync_vendored_nl_query.py --check
(cd "$H" && python3.14 -B -m soc_engine.verify_build --source-only)
```

## Isolated development build

The versioned [helpers](../../../scripts/hermes_acceptance/) stage tracked source plus installed distributions. Review the local environments first. They are compatibility inputs without sealed provenance. No resolver runs inside Docker. Base tags must already resolve to reviewed local IDs. The engine is intentionally a separate development build. Never publish these images. For the supported build follow the sibling `soc_engine/README.md` procedure with the independently approved upstream digest, provenance and sealed extras.

```bash
set -euo pipefail
S=$PWD
H=$S/../SOC_HermesAgent_engine
G=$S/../data_privacy_gateway
J=scripts/hermes_acceptance
PY=$S/.venv/bin/python
API_ENV=$(echo "$HOME"/.cache/pypoetry/virtualenvs/aisoc-api-*-py3.12)
Q=$(mktemp -d)
export COMPOSE_PROJECT_NAME="a03soc$(id -u)$(date +%s)"
export A03_DIR=$Q/private
"$PY" "$J/prepare.py" "$A03_DIR"
export SOC_ENGINE_KEY_FILE=$A03_DIR/engine
export AISOC_RUNTIME_HERMES_ENABLED=true
export AISOC_RUNTIME_ROUTES='{"planner":"hermes","summary":"hermes","api":"hermes"}'
export AISOC_RUNTIME_ROLES='{"planner":"recon","summary":"summary","api":"summary"}'
export AISOC_RUNTIME_BACKEND=native
# Run with a normal 022 file mask inside the mode-0700 build directory.
umask 022
"$PY" "$J/stage.py" engine "$H" .venv/lib/python3.11/site-packages "$Q/engine" --compat /tmp/a01-libs
"$PY" "$J/stage.py" agents "$S" .venv/lib/python3.11/site-packages "$Q/agents"
"$PY" "$J/stage.py" api "$S" "$API_ENV/lib/python3.12/site-packages" "$Q/api"
"$PY" "$J/stage.py" gateway "$G" "$G/.venv/lib/python3.12/site-packages" "$Q/gateway"
for svc in engine agents api gateway; do
    rev=$(cut -d '"' -f2 "$Q/$svc/Dockerfile" | sed -n 2p)
    tag="$COMPOSE_PROJECT_NAME-$svc:dev-${rev:0:12}"
    docker build --network=none --pull=false -t "$tag" "$Q/$svc"
    docker image inspect "$tag" --format '{{.Id}} {{.Size}}'
    printf '%s\n' "$tag" >>"$Q/tags"
    case "$svc" in
      engine) export SOC_ENGINE_IMAGE="$tag" ;;
      agents) export A03_AGENTS="$tag" ;;
      api) export A03_API="$tag" ;;
      gateway) export A03_GATEWAY="$tag" ;;
    esac
done
a03compose() {
  docker compose --env-file /dev/null -p "$COMPOSE_PROJECT_NAME" \
    -f infra/compose/hermes-acceptance.yml -f infra/compose/hermes-runtime.override.yml \
    --profile hermes-eval "$@"
}
a03compose config --format json | "$PY" "$J/verify_compose.py" --development
a03compose up -d --wait --no-build --pull never agent-engine
a03compose exec -T agent-engine python -B -m soc_engine.ready
a03compose exec -T agent-engine python -B - <"$J/measure.py"
a03compose up -d --wait --no-build --pull never db redis gateway
for pass in 1 2; do
    a03compose run --rm --no-deps -T api python -m app.scripts.run_migrations
done
a03compose up -d --wait --no-build --pull never agents api
a03compose exec -T api python -B - <"$J/proxy.py"
source "$J/database.sh"
for svc in agents api; do
    a03compose exec -T "$svc" python -B - "$svc" <"$J/projection.py"
done
source "$J/restart.sh"
source "$J/restart.sh" durable
a03compose exec -T agent-engine python -B - <"$J/cancel.py"
a03compose exec -T redis redis-cli -n 3 --scan --pattern 'dlp:v1:ctx:*' | wc -l
a03compose stop -t 25 agent-engine
a03compose stop -t 25 agents api gateway
a03compose logs --no-color >"$Q/logs"
a03compose down -v --timeout 20
while read -r tag; do docker image rm "$tag"; done <"$Q/tags"
```

Inspect the private logs for canary and key leakage, correlate attempt IDs and remove the disposable directory after review. On failure, keep the same project variables for cleanup. Never use global prune. The project creates a temporary database and never publishes ports. The restart probes require exclusive access and wait for an additional engine admission before stopping it. The durable probe substitutes only a synthetic domain workflow inside a short-lived interpreter. It persists a synthetic triage verdict, uses real coordinator admission, lease, projection and model dispatch, then deliberately returns a stale fallback on transport loss. It requires terminal failure with one attempt, no report and no future claim.

## Recorded artifacts

The A03 project was `a03soc1000rc48183`. All 12 local builds are listed below including superseded attempts. IDs are local Docker image IDs, not approved registry digests. The tag suffix identifies the source commit. The successful engine used r4. The final Agents and API pair used a67ba1464738 and 9dbfdde02e5d. Later SOC commits affecting Agents did not change the API sources.

| Local development tag | Image ID (SHA-256) | Bytes |
| --- | --- | ---: |
| `a03soc1000rc48183-agents:dev-a67ba1464738` | `2d6b8e9a314748ab3066b2c8f04403c194dc62adbabfa173e99a45d24f753a27` | 694260342 |
| `a03soc1000rc48183-agents:dev-e1fee6f924ab` | `edffe379d5ddcdc36b32f0792c3b190a50fbe0d78866246c5735a31fdb6446ce` | 694260359 |
| `a03soc1000rc48183-api:dev-9dbfdde02e5d` | `a9ce13ccb076c67a9e2e6487e7559071f42aeca144efcd10d3c3733f35fc977b` | 490961843 |
| `a03soc1000rc48183-agents:dev-9dbfdde02e5d` | `ff9ab38f4b2da9ef44896366d8e30eefbf7ababdfbdda4cc3831fe41680ef5a1` | 694256110 |
| `a03soc1000rc48183-agents:dev-47d0e34eeeed` | `d9b11b615f8943eda164c7b9a5efdceaabd362d23ac0d740897bfa1f23505171` | 694251846 |
| `a03soc1000rc48183-engine:dev-585258b31f55-r4` | `12bb4df913db1ca980248d8665875c62f81a02499cb1b32a24f6205543c768c6` | 783361487 |
| `a03soc1000rc48183-agents:dev-ece9a370e117` | `b5d73828b7a5c32d31aaac5d2debdb3ba353a0155ba75b4072ba1e9ad58e46fa` | 694247052 |
| `a03soc1000rc48183-api:dev-ece9a370e117` | `8760822201948faf1f4e1b2e8471e8b2f5454f3b585d0f384472665a4b7a8f5d` | 490961590 |
| `a03soc1000rc48183-engine:dev-585258b31f55` | `68d241de929c28ca7146c6ad985cf7e9453d430d5f6257c6e1c86aeaf5a3bf24` | 783342515 |
| `a03soc1000rc48183-engine:dev-1c285e5ee982-r2` | `686bab860102e1304602cfdec82f5273a3278767010fe1d38878e5a1e5e6d22d` | 782970206 |
| `a03soc1000rc48183-engine:dev-1c285e5ee982` | `dbf9e63593a22b5cd7fe612fed71e388b423b5d24f6e7f94a1d9c8596ecf217e` | 782967120 |
| `a03soc1000rc48183-gateway:dev-226af03eda94` | `8bbfc1fe76f0597a176e1b726c1dd73ce28ca13f7477a4a45c6564ffdb9c9523` | 255298815 |

| Base or infrastructure tag | Image ID (SHA-256) | Bytes |
| --- | --- | ---: |
| `public.ecr.aws/docker/library/python:3.11-slim` | `7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34` | 187070458 |
| `python:3.12-slim` | `57cd7c3a7a273101a6485ba99423ee568157882804b1124b4dd04266317710de` | 176920566 |
| `pgvector/pgvector:pg16` | `7b822b0aac60967beb1ea5e576b8602c94c300a157d187f385ae3e0da199b90a` | 630860109 |
| `public.ecr.aws/docker/library/redis:7-alpine` | `7f7d30b7fdd09467bac58198a1f166dd69789d348d4fe859cccb20e0cf287fbe` | 57976413 |

The slim bases, pgvector and Python packages were cached. Docker Hub returned 403 for Redis. The small public ECR Redis image was the only infrastructure pull and was removed. Engine and Agents used 157 local distributions including aiohttp 3.14.1, OpenAI 2.53.0 and Pydantic 2.13.4. The engine also used the three compatibility packages above. API used 110 distributions with Pydantic 2.13.5. The gateway used 35 from its own Python 3.12 environment. The final stager adds a clean-source check and a CA load check. The earlier gateway image predates the CA check. These development contexts are not equivalent to a production lock or SBOM.

Root configuration verification used the following pipeline with a temporary host key. The default local tag passed development checks and failed the candidate digest check. A non-pulled example digest passed syntax and topology checks only. The validator does not authenticate provenance. Never print the interpolated JSON or rely on this check for release approval.

```bash
docker compose --env-file /dev/null -f docker-compose.yml -f infra/compose/privacy-network.override.yml -f infra/compose/hermes-evaluation.override.yml -f infra/compose/hermes-runtime.override.yml --profile hermes-eval config --format json | .venv/bin/python scripts/hermes_acceptance/verify_compose.py
```
