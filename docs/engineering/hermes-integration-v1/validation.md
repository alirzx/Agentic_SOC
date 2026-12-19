# A01 reproduction and deployment · 2026-12-20

## Evidence

| Final group | Passed | Failed | Skipped | Warnings |
| --- | ---: | ---: | ---: | --- |
| Agents contract, HTTP and original loopback | 21 | 0 | 0 | 1 LangGraph allowed_objects pending deprecation |
| Existing Agents regressions | 183 | 0 | 0 | 1 same LangGraph warning |
| Hermes isolated unittest | 6 | 0 | 0 | Two SQLite journal warnings and expected authentication rejection logs |

210 passing tests across separate runs. The loopback test contains five profile executions plus summary and registry triage, a rejected request and a forced deadline. The tool success path consumed two synthetic responses and one actual registered invocation. Fixture usage is deliberately fixed. This is Level 3 for this subset only. No benchmark quality score or further acceptance level. No database or production service was required. SQLite 3.45.1 triggered Hermes DELETE journal mode for disposable response and idempotency stores. Verify the supported SQLite build before deployment.

Development failures included missing ruamel.yaml, psutil and snowballstemmer, an intercepted streaming path missed in the first probe, and a sandbox loopback bind denial. Both call paths are covered now. Full disconnect on a never-connected test adapter stalled asyncio executor teardown. The check and service close only the owned stores after work ends. The final rerun passed. Without the explicit service key the loopback test skips. Server shutdown by Ctrl-C was intentional.

## Reproduce

From the SOC root in a clean shell, set H to the absolute adjacent pinned engine checkout. The measured compatibility run used the existing Python 3.11.9 binary read-only, with OpenAI 2.53.0, Pydantic 2.13.4 and aiohttp 3.14.1. Only the Hermes process used a temporary PYTHONPATH with psutil 7.2.2, snowballstemmer 3.1.1 and an existing pure Python ruamel.yaml 0.19.1. Both small wheels were installed with pip install --no-deps --only-binary=:all: --target into temporary storage. No SOC environment mutation. The following commands assume equivalent temporary paths. A supported standalone Hermes interpreter should omit PYTHONPATH.

```bash
S=$PWD
H=$(cd ../SOC_HermesAgent_engine && pwd)
PY="$S/.venv/bin/python"
cmp services/agents/app/runtime/engine/contract.py "$H/soc_engine/contract.py"
cd "$H"
umask 077
home=$(mktemp -d)
timeout 30 env -i HOME="$home" HERMES_HOME="$home/state" PATH=/usr/bin:/bin PYTHONPATH=/tmp/a01-libs "$PY" -B -m soc_engine.checks
"$PY" -c 'import secrets; print(secrets.token_hex(24))' > /tmp/a01-key
timeout 240 env -i PATH=/usr/bin:/bin HOME=/tmp/a01-home HERMES_HOME=/tmp/a01-home/state SOC_ENGINE_KEY_FILE=/tmp/a01-key PYTHONPATH=/tmp/a01-libs "$PY" -u -B -m soc_engine.server
```

Use a newly created private temporary directory for the key on a shared host. In a second shell with S, H and PY set as above, run the following. Both HTTP processes must share the same loopback namespace.

```bash
cd "$H"
env -i PATH=/usr/bin:/bin SOC_ENGINE_KEY_FILE=/tmp/a01-key HOME=/tmp/a01-home "$PY" -B -m soc_engine.ready
cd "$S/services/agents"
env -i SOC_ENGINE_KEY_FILE=/tmp/a01-key PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL= REDIS_URL= AISOC_SKIP_EMBEDDINGS=1 "$PY" -m pytest -q -p no:cacheprovider -rs tests/test_execution_backend.py tests/test_hermes_backend.py
env -i PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL= REDIS_URL= AISOC_SKIP_EMBEDDINGS=1 "$PY" -m pytest -q -p no:cacheprovider -rs tests/test_{agentic_runtime,agentic_shadow,agentic_llm_agents,agentic_evaluation,runtime_llm_privacy,runtime_hardening,phase21_budget_enforcement,phase21_shadow_isolation,structured_investigation,auto_triage_schema,auto_triage_llm_payload,llm_contract,llm_contract_extra,llm_contract_http,llm_contract_no_bypass,llm_boundary_audit,llm_factory,llm_gateway}.py
mypy --python-executable "$PY" --cache-dir /tmp/a01-mypy --follow-imports=silent --ignore-missing-imports app/runtime/engine app/runtime/evaluation/engine.py app/runtime/llm_agents/triage.py
cd "$S"
A=services/agents
D=$A/app/runtime/engine
ruff check "$D" $A/app/runtime/{evaluation/engine,llm_agents/triage}.py $A/tests/{test_execution_backend,test_hermes_backend}.py
ruff check --isolated "$H/soc_engine"
PYTHONPYCACHEPREFIX=/tmp/a01-bytecode "$PY" -m compileall -q "$D" $A/app/runtime/{evaluation/engine,llm_agents/triage}.py "$H/soc_engine"
SOC_ENGINE_KEY_FILE=/tmp/a01-key docker compose --env-file /dev/null -f docker-compose.yml -f infra/compose/hermes-evaluation.override.yml --profile hermes-eval config --quiet
```

All static commands passed. mypy covered six SOC sources with existing API-environment tooling. Graphify 0.9.51 queried the existing SOC graph and explained safe_ainvoke. A directed AgentRuntime to AgentContext lookup was ambiguous. Source inspection and graphify update . --no-cluster on bounded temporary Python copies supplemented it. No generated indexes shipped.

## Provisioning checklist for A02

1. Obtain a private engine destination and review rights. Keep the v1.0.7 commit and compare both contract files. Provision an independent locked Python 3.14 environment. pyproject.toml allows older updater interpreters while core pins target 3.14. Verify SQLite and run the checks above without supplemental paths.
2. With separate build authorization, supply a digest-pinned upstream base with matching revision provenance and required extras. Review the engine Dockerfile, build soc-hermes-engine:0.1.0 locally and inspect layers, ownership and absence of secrets. No build, pull or startup was attempted in A01.
3. For an isolated fixture stack only, supply a random engine_key file readable by container UID 10001 and the evaluation client. Validate the overlay with the existing networks. It adds an internal network for Agents and agent-engine, no published port, read-only root, bounded tmpfs, one CPU, 1 GiB memory and 64 PIDs. The overlay supplies URL and key path only. Never change a live Agents service to test mode. Verify authenticated discovery, process cleanup, denial of network egress, overlap rejection, resource limits and a complete synthetic turn before accepting readiness.
4. Qualify per-attempt SOC authorization, remote DLP, workspace binding, accounting, transport encryption and cancellation before any external model. Exercise the original runs lifecycle with isolated fixtures and compare prompt transformations, tool scope and retries. Evaluate Report Writer and Forensic contracts separately before Auto Triage. Require explicit live acceptance authorization.
