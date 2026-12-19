# A02 acceptance, configuration and build gates

## Evidence from separate bounded runs

| Group | Passed | Failed | Skipped | Limitation |
| --- | ---: | ---: | ---: | --- |
| Agents v1, v2, lifecycle and workflow tests | 63 | 0 | 0 | Synthetic model and records, original Hermes and loopback HTTP |
| Core API privacy and inventory | 28 | 0 | 0 | Synthetic Gateway and model, one original runtime HTTP exercise |
| Existing Agents suites plus budget regression | 369 | 0 | 0 | No external stores |
| Four offline evaluation suites and prompt tests | 116 | 0 | 0 | Synthetic substrate checks only, no live quality score |
| Hermes checks | 7 | 0 | 0 | Includes mocked process failure and cleanup |
| Total | 583 | 0 | 0 | Separate stock lifecycle probe and static checks excluded |

The independent stock Runs probe passed including terminal SSE, replay and stop. Authenticated ready passed. Worker overlap, 429, duplicate 409 and forced 504 with replay rejection were exercised over HTTP. Caller cancellation, late response, worker failure and no-repeat behavior also use controlled doubles. Process restart is represented by fresh workers and simulated loss of response. Parent restart with a live pending request, durable recovery and multi-replica fencing remain untested. No production service, database, TKG, SIEM, external provider or real DLP was used. Synthetic usage is fixed at 10 input and 2 output tokens per completion. It is unrelated to real prompt length, cost, accuracy or throughput.

Initial development runs exposed a stale Copilot test signature (363 passed, one failed), then whitespace mismatch (44 passed, three failed) and a remaining bilingual fallback (47 passed, one failed). The test double now checks tenant and optional context. Exact prompt comparison and explicit bilingual assertions remain enabled. An intermediate offline-only lifecycle run skipped the loopback test without a key. The final groups above ran with the correct prerequisites. Agents emitted the LangGraph allowed_objects pending deprecation, API emitted the pytest-asyncio unset fixture-loop warning. The synthetic graph can log a missing incident_id during optional bundle formatting. Evidence in that graph is minimal. Hermes logged expected auth rejections and selected DELETE journal mode for disposable stores on SQLite 3.45.1. No SQLite upgrade was performed.

## Configuration reference

Use the repository .env.example as the sanitized template. RuntimeSettings is read at evaluation entry. Profile routes override the global backend only after deployment authorization. The requested role must match the source profile. Lower caller limits and remaining time constrain each attempt. A configured request above an output ceiling fails. Disabled feature settings reject activation. The opt-in Compose layer fixes the internal destination and service key path. It does not set test mode. JSON maps stay in the environment. The simple maps select existing profiles and cannot add prompts or grants.

| AISOC_RUNTIME_ suffix | Default and permitted scope |
| --- | --- |
| BACKEND, HERMES_ENABLED | native or hermes, false. Remote routes require explicit enablement and a key file |
| ROUTES, ROLES | Empty JSON objects. Workload to backend, workload to allowed logical role. Shared profiles share routing |
| URL, KEY_FILE | http://127.0.0.1:8097 locally or http://agent-engine:8097 in Compose. Independent alphanumeric bearer file of at least 32 characters |
| POOL, CONNECT_SECONDS, TIMEOUT_SECONDS | 2 connections per scope (1–32), 2s connect (up to 30), 240s shared deadline (up to 600) |
| CONTEXT_BYTES, OUTPUT_TOKENS | 524288 and 16384 maximum, lower profile and SOC limits apply |
| ITERATIONS, ATTEMPTS, RETRIES, TOOL_CALLS | 20 logical turns, 21 reservations, zero extra attempts by default (up to two explicit retries or repairs combined), one synthetic lookup |
| REASONING, COMPRESSION, MEMORY, STREAMING, RETENTION_SECONDS | off, false, false, false, 0. No request enables them |
| TELEMETRY | true. Disabling start events preserves terminal accounting |

The service uses SOC_ENGINE_KEY_FILE, SOC_ENGINE_BIND (loopback by default) and SOC_ENGINE_CONCURRENCY (1–8, default 1). A01 SOC_ENGINE_URL and AISOC_EVAL_BACKEND remain independent. Native roles use authorized request override then AISOC_MODEL_PIN_<ROLE> or aisoc-<role> in model_pins.py. The explicit factory base order is OPENAI_BASE_URL then LLM_BASE_URL then the provider default. LLM_GATEWAY_URL alone does not select the gateway. OPENAI_API_KEY precedes LLM_API_KEY for factory defaults. The gateway alias mapping remains in infra/litellm. Tenant-enabled decrypted BYOK fields in both Explain resolvers take precedence over process defaults, with final air-gap enforcement. Other API clients retain their original per-route model resolution. No live model or key passes to Hermes. Native transport defaults remain 5/240/30/5 seconds connect/read/write/pool and two SDK retries, with explicit Recon overrides. Existing temperatures including zero and contextual 0.2 are preserved. Provider-specific reasoning, service tiers, JSON mode and arbitrary tools remain native only.

## Reproduction on a compatibility interpreter

Use a clean shell at the SOC root. The runs used the existing SOC 3.11.9 interpreter, API Poetry 3.12 environment and an isolated compatibility path for Hermes. See [A01 dependency notes](validation.md). This path contained psutil 7.2.2, ruamel.yaml 0.19.1 and snowballstemmer 3.1.1. OpenAI 2.53.0, Pydantic 2.13.4 and aiohttp 3.14.1 came from the existing interpreter. For the supported environment use the separate interpreter provisioned below, omit the compatibility PYTHONPATH and keep SOC interpreters unchanged.

```bash
S=$PWD
H=$(cd ../SOC_HermesAgent_engine && pwd)
A=services/agents
Q=$(mktemp -d)
API_PY=$(cd services/api && poetry env info --executable)
"$S/.venv/bin/python" scripts/check_engine_contract.py --hermes "$H"
"$S/.venv/bin/python" scripts/sync_vendored_nl_query.py --check
(cd $H; home=$(mktemp -d);timeout 30 env -i HOME=$home HERMES_HOME=$home/state PATH=/usr/bin:/bin PYTHONPATH=/tmp/a01-libs $S/.venv/bin/python -B -m soc_engine.checks)
(cd $H; home=$(mktemp -d);timeout 30 env -i HOME=$home HERMES_HOME=$home/state PATH=/usr/bin:/bin PYTHONPATH=/tmp/a01-libs $S/.venv/bin/python -B -m soc_engine.check_runs)
# Run in a separate shell with the same S, H and Q values, stop with Ctrl-C.
(cd $H;umask 077;mkdir -p $Q/home; $S/.venv/bin/python -c 'import secrets;print(secrets.token_hex(24))' >$Q/key;timeout 900 env -i PATH=/usr/bin:/bin HOME=$Q/home HERMES_HOME=$Q/home/state SOC_ENGINE_KEY_FILE=$Q/key SOC_ENGINE_CONCURRENCY=2 PYTHONPATH=/tmp/a01-libs $S/.venv/bin/python -u -B -m soc_engine.server)
```

With the authenticated listener running at concurrency two, execute from the SOC root with the same variables. The API fixture stubs the remote privacy service. The listener key stays in the temporary directory.

```bash
(cd $H;env -i SOC_ENGINE_KEY_FILE=$Q/key PATH=/usr/bin:/bin $S/.venv/bin/python -B -m soc_engine.ready)
(cd $A;env -i SOC_ENGINE_KEY_FILE=$Q/key PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL= REDIS_URL= AISOC_SKIP_EMBEDDINGS=1 "$S/.venv/bin/python" -m pytest -q -p no:cacheprovider -rs tests/test_execution_backend.py tests/test_hermes_backend.py tests/test_engine_v2.py tests/test_engine_workflows.py tests/test_engine_lifecycle.py --tb=short)
(cd services/api;env -i SOC_ENGINE_KEY_FILE=$Q/key PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL=postgresql://127.0.0.1:1/test "$API_PY" -m pytest -q -p no:cacheprovider tests/test_privacy_llm_api_boundary.py tests/test_privacy_api_workflow_inventory.py)
(cd $A;env -i PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL= REDIS_URL= AISOC_SKIP_EMBEDDINGS=1 "$S/.venv/bin/python" -m pytest -q -p no:cacheprovider -rs tests/test_{agentic_runtime,agentic_shadow,agentic_llm_agents,agentic_evaluation,runtime_llm_privacy,runtime_hardening,phase21_budget_enforcement,phase21_shadow_isolation,structured_investigation,auto_triage_schema,auto_triage_llm_payload,llm_contract,llm_contract_extra,llm_contract_http,llm_contract_no_bypass,llm_boundary_audit,llm_factory,llm_gateway}.py tests/test_{tkg_workspace_recon,orchestrator_router_privacy,orchestrator_router_stream,orchestrator_router_stream_kwargs,investigator_stage_tracking,auto_triage_injection,auto_triage_dispositions,privacy_remote_adapter,privacy_remote_rest_contract,privacy_remote_tool_calls,nl_query_privacy,canonical_tenant_privacy,persian_report,siem_agent,contextual_disposition_grounding,privacy_api_context,alert_investigation_tenant_boundary,investigation_run_store,privacy_compose}.py tests/test_mitre_embedding_skip.py --tb=short)
(cd $A;env -i PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL= REDIS_URL= AISOC_SKIP_EMBEDDINGS=1 "$S/.venv/bin/python" -m pytest -q -p no:cacheprovider -rs tests/test_{mitre_accuracy,alert_reduction,investigation_completeness,response_quality,explanation_prompt,prompt_envelope,prompt_sanitizer}.py --tb=short)
```

## Static validation and next authorized stage

Cross-repository schema and API dispatch/settings parity passed. Synchronize by updating SOC first, copying v2.py to the Hermes extension, then running the checker with --sync-api and --hermes. The existing NL vendor check also passed. Mypy passed on eight runtime modules. Ruff passed for the runtime, engine tests and Hermes directory. A broader scan found the same 16 lint findings as A01 in TKG Recon, Recon Agent, SIEM imports and test_structured_investigation. No clean full-repository lint claim.

```bash
ruff check --no-cache services/agents/app/runtime/engine services/agents/tests/test_engine*.py "$H/soc_engine"
(cd services/agents && mypy --python-executable "$S/.venv/bin/python" --cache-dir /tmp/a02-mypy --follow-imports=silent --ignore-missing-imports app/runtime/engine)
(cd "$H" && python3.14 -B -m soc_engine.verify_build --source-only)
SOC_ENGINE_KEY_FILE=$Q/key docker compose --env-file /dev/null -f docker-compose.yml -f infra/compose/privacy-network.override.yml -f infra/compose/hermes-evaluation.override.yml -f infra/compose/hermes-runtime.override.yml --profile hermes-eval config --quiet
SOC_ENGINE_KEY_FILE=$Q/key docker compose --env-file /dev/null -f docker-compose.yml -f infra/compose/privacy-network.override.yml -f infra/compose/hermes-evaluation.override.yml -f infra/compose/hermes-runtime.override.yml --profile hermes-eval config --format json | .venv/bin/python -c 'import json,sys
c=json.load(sys.stdin)
services=c["services"]
e=services["agent-engine"]
assert set(e["networks"])=={"engine_eval"} and c["networks"]["engine_eval"]["internal"] and not e.get("ports") and not e.get("volumes")
assert e["read_only"] and e["pull_policy"]=="never" and len(e["tmpfs"])==2 and e["user"]=="10001:10001"
for s in ("agents","api"):
 assert {"engine_eval","aisoc","privacy_gateway"}<=services[s]["networks"].keys()
 assert services[s]["environment"]["AISOC_RUNTIME_BACKEND"]=="native"
assert {k for k,v in services.items() if "engine_eval" in v.get("networks",{})}=={"api","agents","agent-engine"}
print("network and resource configuration passed")'
```

The evaluation override remains intact. Apply the runtime override last. Compose config validated both service attachments to aisoc, privacy_gateway and engine_eval. Only the two consumers join the engine on its internal network. No ports, database connections, Docker socket or personal mounts. The service runs as 10001 with read-only root, no capabilities, no new privileges, bounded tmpfs, one CPU, 1 GiB and 64 PIDs. Test key readability as the target UID, cold start, readiness, shutdown, image size and limits before accepting containers. Service health only probes authenticated discovery. No engine dependency is added to ordinary startup.

For an authorized container smoke after building, use an isolated Compose project and a managed key readable by UID 10001. This starts only the disposable worker service. Verify the internal health check, then stop that service. Do not start product services for this smoke.

```bash
engine_compose() {
  SOC_ENGINE_KEY_FILE="$Q/key" docker compose -p hermes-acceptance --env-file /dev/null \
    -f docker-compose.yml -f infra/compose/hermes-evaluation.override.yml \
    -f infra/compose/hermes-runtime.override.yml --profile hermes-eval "$@"
}
engine_compose up --no-deps --no-build --pull never --wait agent-engine
engine_compose exec -T agent-engine /opt/hermes/.venv/bin/python -B -m soc_engine.ready
engine_compose stop agent-engine
```

Only source pin verification ran on Python 3.14.7. Installed packages for that interpreter do not provide the locked runtime. Required Linux pins include openai 2.54.0, pydantic 2.14.1, aiohttp 3.14.5, psutil 7.2.2, ruamel.yaml 0.18.16 and snowballstemmer 3.1.1. Upstream metadata says 1.0.6 while release and health say 1.0.7. Verify by commit, project and lock hashes. Upstream license, notices and source are unchanged. Compare the entire extension with git diff 364f6582 HEAD -- soc_engine in the engine checkout. Source and build specifications are prepared. Supported runtime installation, approved base digest, build, dependency and image scans, SBOM, non-root acceptance and deployment are pending.

The following commands run from the Hermes checkout. They are also preserved there in soc_engine/README.md.

## A02 sealed build and acceptance

Only the soc_engine directory differs from the release. The v2 schema is copied from SOC. attempt.py exercises one original AIAgent turn with protected history, explicit limits, no model tools and synthetic completions. It restores outer whitespace trimmed by upstream and rejects every other divergence before substituting the response. The parent supports both protocols, rejects duplicate IDs in process for 900 seconds and limits active workers via SOC_ENGINE_CONCURRENCY (1–8, default 1, no queue). A restart loses this fence. The caller must fence and reconcile uncertain attempts. check_runs.py runs stock lifecycle handlers on a separate temporary listener with synthetic agent construction. Stock Runs are never mounted by server.py.

verify_build.py checks the exact upstream project and lock hashes, six Linux pins and, in image mode, provenance. Use this sequence only during an authorized provisioning stage on a clean Linux builder. It requires the pinned PM toolchain and caches or permission to download dependencies. Use a disposable working directory and an existing CPython 3.14 with SQLite 3.51.3 or newer. The test interpreter in A02 did not meet these requirements.

```bash
set -eu
H=$PWD
PIN=364f6582025d4c9c85690e1030924699f175b02d
git diff --exit-code "$PIN" HEAD -- . ':(exclude)soc_engine'
python3.14 -B -m soc_engine.verify_build --source-only
umask 077
D=$(mktemp -d)
python3.14 -m pm.build_env --source "$H" --python "$(command -v python3.14)" \
  --cache "$D/uv-cache" --out "$D/venv" --no-install-project --sealed --all-extras --record-selection
PY=$D/venv/bin/python
"$PY" -B -m soc_engine.verify_build
for mod in checks check_runs; do
  env -i HOME="$D" HERMES_HOME="$D/$mod" PATH=/usr/bin:/bin "$PY" -B -m "soc_engine.$mod"
done
"$PY" -c 'import secrets; print(secrets.token_hex(24))' > "$D/key"
env -i HOME="$D" HERMES_HOME="$D/state" PATH=/usr/bin:/bin SOC_ENGINE_KEY_FILE="$D/key" \
  SOC_ENGINE_CONCURRENCY=2 "$PY" -B -m soc_engine.server
```

Use the adjacent SOC A02 acceptance commands from a second shell with the same temporary key file. Stop the foreground process after acceptance. No model credentials or personal home should be available. The process audit hook is defense in depth. Require network isolation and filesystem confinement.

For an upstream base build in an authorized environment, use the unmodified commit and stamp it before building. The pinned upstream Dockerfile uses pm.build_env with sealed all-extras installation. Use an approved builder and supply a reviewed registry digest after provenance, SBOM, license, dependency and image review. A mutable local tag alone will be rejected.

```bash
set -eu
PIN=364f6582025d4c9c85690e1030924699f175b02d
BASE=$(mktemp -d)
git archive "$PIN" | tar -xf - -C "$BASE"
(cd "$BASE" && python3.14 scripts/write_install_stamp.py --output install-stamp.json \
  --commit "$PIN" --branch v1.0.7 --base-version 1.0.7 --distance 0 \
  --distribution docker --update-mechanism external --source local)
docker build --target runtime -t hermes-pinned:1.0.7 "$BASE"
# After independent review and digest assignment in the approved build system
: "${HERMES_BASE:?set reviewed repository@sha256 digest}"
docker build --build-arg HERMES_BASE="$HERMES_BASE" -f soc_engine/Dockerfile -t soc-hermes-engine:0.2.0 .
docker image inspect soc-hermes-engine:0.2.0 --format '{{.Config.User}} {{json .Config.Entrypoint}}'
```

Require a build context free of local credentials and configuration. Validate UID 10001 read access to the key via managed secret provisioning, writable temporary directories, cold start, readiness, shutdown, concurrency and memory use with the SOC overlays. The upstream volume at /opt/data is masked with tmpfs by the A02 layer. Default concurrency 1 is deliberate under the evaluation memory cap. The two-worker overlap test uses a host listener with concurrency 2. Production installation, image scan, container execution and deployment remain pending.
