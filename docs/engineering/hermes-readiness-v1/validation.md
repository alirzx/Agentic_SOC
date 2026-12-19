# Test evidence and minor hardening

Baseline 4d0c47274e07c3fde88193ea698eb90ff3c6606e. Dedicated audit branch. Two source-level files affected by the hardening, plus this documentation directory. Existing environments and synthetic fixtures, no package installation or database/container provisioning.

## Reproduced defect and patch

`services/agents/app/graph/runner.py` previously stored _active_budget as a single module global. Overlapping async graphs therefore read each other's budget and could clear the budget while another graph was still active. The new controlled concurrency regression in `services/agents/tests/test_phase21_budget_enforcement.py` starts two graph stubs with separate synthetic tenant IDs and waits until both are active. Baseline result: 1 failed, 4 passed, with current_investigation_budget returning the other graph's InvestigationBudget instance.

Patch: use a ContextVar with default None and a scope token around graph execution, reset in finally, and update the existing guard test to set/reset that context. The budget binding begins after ledger setup so failed ledger initialization cannot leave a binding behind. This keeps public signatures, stop semantics, workflow order and persistence unchanged. Risk: child tasks inherit the mutable budget of their own run, as required for accounting, but any intentionally detached tasks must remain within their run lifetime. The scope change does not add missing admission counters or solve distributed budget enforcement. The header now accurately describes the existing deadline and counter semantics.

## Commands and outcomes

Test shells used an empty inherited environment (env -i), explicit Python binary, synthetic/test configuration, no production DSN, no provider credentials and no external network requests. Root .venv Python 3.11.9 for Agents, installed API Poetry Python 3.12 environment for API. Reproduce from repository root with locally installed equivalent environments. `-p no:cacheprovider` and PYTHONDONTWRITEBYTECODE prevent checkout artifacts.

| Batch | Result |
| --- | --- |
| Agents initial runtime/privacy/TKG/memory checks | 251 passed, 21 skipped (before patch) |
| Concurrent-budget test on old implementation | 4 passed, 1 failed (expected reproduction) |
| Agents regression batch A, including corrected budget and LLM contract | 263 passed, 21 skipped |
| Agents regression batch B, additional specialist/shadow/router/SIEM/privacy | 194 passed, 15 subtests passed |
| API first attempt using root .venv and empty DSN | Collection blocked by invalid empty DATABASE_URL and missing jose (3 errors); wrong environment |
| API batch A, correct existing Poetry environment and inert loopback DSN | 59 passed |
| API batch B, TKG delivery/client/recovery contracts | 64 passed, 19 skipped |
| Ruff targeted check | Passed, 2 files |
| mypy targeted check | Success, no issues found in 2 files (silent imports, missing imports ignored) |
| Final cumulative selected suites | **580 passed, 40 skipped**, 15 additional subtests passed; no final failures |

Warnings: installed LangGraph allowed_objects deprecation and API pytest-asyncio default fixture-loop-scope deprecation. These are pre-existing dependency warnings. Skips: all 21 Agent coordinator cases require migrated disposable database; 19 API cases require disposable TKG_TEST_POSTGRES_DSN/TKG_TEST_CHAIN_DSN or adjacent coordinated TKG checkout. Actual TKG/DLP gateway, Kafka and Postgres transactional readiness, crash recovery with live stores, full CI/E2E, provider latency, real model token/quality/billing and server deployments were outside local test evidence. Full repository test suites and unrelated frontend tests were not run.

### Agents batch A

From services/agents, set PY to the absolute repository .venv/bin/python.

```bash
env -i PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL= REDIS_URL= AISOC_SKIP_EMBEDDINGS=1 "$PY" -m pytest -q -p no:cacheprovider -rs \
  tests/test_agentic_runtime.py tests/test_runtime_llm_privacy.py \
  tests/test_privacy_remote_rest_contract.py tests/test_privacy_remote_tool_calls.py \
  tests/test_canonical_tenant_privacy.py tests/test_tkg_workspace_recon.py \
  tests/test_coordinator.py tests/test_auto_triage_schema.py tests/test_memory_recall.py \
  tests/test_tool_calling.py tests/test_structured_investigation.py tests/test_runtime_hardening.py \
  tests/test_orchestrator_router_privacy.py tests/test_siem_agent.py tests/test_persian_report.py \
  tests/test_prompt_envelope.py tests/test_prompt_sanitizer.py \
  tests/test_phase21_budget_enforcement.py tests/test_llm_contract.py
```

### Agents batch B

```bash
env -i PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL= REDIS_URL= AISOC_SKIP_EMBEDDINGS=1 "$PY" -m pytest -q -p no:cacheprovider \
  tests/test_agentic_llm_agents.py tests/test_agentic_shadow.py tests/test_specialist_planner.py \
  tests/test_orchestrator_router_stream.py tests/test_orchestrator_router_stream_kwargs.py \
  tests/test_router_report.py tests/test_auto_triage_llm_payload.py tests/test_auto_triage_injection.py \
  tests/test_model_router.py tests/test_ledger_auto_triage_tokens.py tests/test_splunk_integration.py \
  tests/test_splunk_evidence.py tests/test_hunt_corpus.py tests/test_swarm.py \
  tests/test_investigation_run_store.py tests/test_alert_investigation_tenant_boundary.py \
  tests/test_privacy_remote_contract.py tests/test_privacy_remote_adapter.py tests/test_privacy_gateway.py
```

### API batches

From services/api, set PY to the installed API Poetry environment's absolute Python binary (Python 3.12). Database URL below is syntactically valid but targets a closed local port. Selected fixtures mock relevant transport or skip real DB work when no disposable DSN is provided.

```bash
env -i PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL=postgresql://127.0.0.1:1/test "$PY" -m pytest -q -p no:cacheprovider \
  tests/test_privacy_llm_api_boundary.py tests/test_privacy_api_workflow_inventory.py \
  tests/api/v1/test_tkg_knowledge.py tests/api/v1/test_tkg_graph.py tests/test_memory_poisoning.py

env -i PATH="$PATH" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 AISOC_ENV=test DATABASE_URL=postgresql://127.0.0.1:1/test "$PY" -m pytest -q -p no:cacheprovider -rs \
  tests/api/v1/test_tkg_outbox.py tests/api/v1/test_tkg_store.py \
  tests/api/v1/test_tkg_client.py tests/api/v1/test_tkg_recovery.py \
  tests/api/v1/test_tkg_derived.py tests/api/v1/test_tkg_polishing.py \
  tests/api/v1/test_tkg_rubric.py tests/api/v1/test_tkg_bundle.py
```

### Static checks

Run installed Ruff and mypy from repository root.

```bash
ruff check --no-cache services/agents/app/graph/runner.py services/agents/tests/test_phase21_budget_enforcement.py
mypy --cache-dir /tmp/hermes-audit/mypy --follow-imports=silent --ignore-missing-imports \
  services/agents/app/graph/runner.py services/agents/tests/test_phase21_budget_enforcement.py
git diff --check
```

Graphify query "safe_ainvoke AgentRegistry AgentRuntime InvestigationOrchestrator RuntimeOrchestrator" used the existing graph (226 nodes reachable at depth 2, output budget limited the display); direct source review verified call paths. Static source-index generation used git ls-files, Python 3.12 AST (parse errors zero), and non-Python provider-pattern scanning. It reports call candidates, context names, line anchors, and UTF-8 prompt literal sizes. Graphify code-only refresh completed (46,232 nodes, 98,538 edges); SQL/HCL parser dependencies absent and four unrelated TSX syntax warnings. Raw local logs and generator script are in /tmp/hermes-audit (temporary, excluded from commit).

## Skill selection

Discovered installed user-level skills from ~/.agents/skills. Used Soorin project-context, repository-audit, agentic-runtime, prompt-tool-engineering, integration-contracts, TKG engineering, ontology engineering, regression-benchmark, job-performance, documentation-sync, safe-git-workflow, standalone safe-git-branch-workflow, ai-research-reproducibility and repository Graphify. Runtime-stabilization and layer-smoke-stabilization were reviewed but target the independent asset intelligence system; live service and artifact procedures were inapplicable to this source-only audit. No external semantic graph extraction.

### Reproduce pre-DLP prompt overhead

From services/agents using the same offline Agents Python environment:

```python
import json
from app.agents.auto_triage_agent import _SYSTEM_PROMPT
from app.context.auto_triage import compose_auto_triage_context
from app.integrations.tkg.tools import SCHEMAS
from app.llm.prompt_registry import default_registry
from app.prompting.envelope import system_rule
from tests.test_auto_triage_llm_payload import _payload, _state, NONCE

system = _SYSTEM_PROMPT + "\n\n" + system_rule(NONCE)
fixtures = {
    "curated": {"llm_payload": _payload()},
    "fallback": {"severity": "medium", "risk_score": .4,
                 "mitre_techniques": ["T1110.003"]},
}
for label, raw in fixtures.items():
    user = compose_auto_triage_context(_state(raw), nonce=NONCE).text
    print(label, len(system.encode()), len(user.encode()))
schemas = {name: cls.model_json_schema() for name, cls in SCHEMAS.items()}
for schema in schemas.values():
    schema.pop("title", None)
    for field in schema.get("properties", {}).values():
        field.pop("title", None)
schema_json = json.dumps(schemas, separators=(",", ":"))
guidance = "\n".join(default_registry().get("recon." + name).text for name in (
    "system", "planner", "tool_guide", "evidence_policy", "case_investigation"
)) + "\nTool argument schemas:\n" + schema_json
print(len(schema_json.encode()), len(guidance.encode()))
```
