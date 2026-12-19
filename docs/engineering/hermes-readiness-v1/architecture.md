# Architecture and ownership at the audited revision

Source anchors in this document use paths relative to repository root. Line numbers refer to the audit baseline except the small graph-runner patch described in validation.

```mermaid
flowchart TD
  Browser[Analyst browser] --> API[SOC API tenant auth and product routes]
  Connector[Connectors] --> Ingest[Ingest and Kafka]
  Ingest --> Fusion[Fusion canonical alerts]
  Fusion --> Kafka[Fused alert topic]
  Fusion --> DB[(SOC PostgreSQL alert and outbox)]
  Kafka --> Auto[Agents auto-triage worker]
  API --> Router[Router Orchestrator]
  API --> Coord[Durable coordinator]
  API --> Old[Legacy graph entry]
  Auto --> Gov[Override memory and governor]
  Gov --> Triage[Auto-triage inference or deterministic verdict]
  Triage --> DB
  DB --> Coord
  DB --> Sync[TKG delivery and receipt reconciliation]
  Sync --> TKG[Soorin TKG]
  Coord --> Inv[Investigator LangGraph]
  Inv --> Recon[Recon and knowledge loop]
  Recon --> TKG
  Inv --> SIEM[SIEM read tools]
  Inv --> Forensic[Forensic responder report]
  Kafka --> Shadow[Optional shadow]
  Shadow --> Runtime[Versioned AgentRuntime and SocOrchestrator]
  Router --> Safe[Agents protected model contract]
  Triage --> Safe
  Inv --> Safe
  Runtime --> Safe
  API --> SafeAPI[API protected HTTP model boundary]
  Safe --> Privacy[DLP encode and decode]
  SafeAPI --> Privacy
  Safe --> Model[Configured model endpoint or LiteLLM]
  SafeAPI --> Model
  Inv --> DB
  Runtime --> DB
  Router --> DB
  API --> UIEvents[Redis realtime and persisted run reads]
```

Arrows to DLP represent encoding before model transport and restoration afterward. The model endpoint is chosen separately from the SOC-to-DLP transport. This is a logical dependency map. Optional edges depend on runtime flags and configuration.

## Entry and call paths

| Entry | Trace and ownership |
| --- | --- |
| Agents startup | `services/agents/app/main.py:42` lifespan validates privacy and investigation/Recon settings, seeds playbooks, loads ATT&CK, optionally embeds, warms ledger, starts hunt/inventory schedulers, starts coordinator at 123, Kafka triage at 130–145 and shadow consumer at 148–158. Routers mounted at 247–258. |
| Kafka operational triage | `workers/fused_alert_consumer.py:291` FusedAlertTriageWorker; start 317, supervised retry/DLQ 360–445, triage 488/_triage 518, outcome and human override suppression 814/898, escalation 975, tenant model resolution 1070, _llm_triage 1079, record 1090. `investigator/ledger.py:493–719` claim, fenced ownership and canonical verdict persistence. Case promotion and durable intent admission occur under existing policy. |
| Router manual/specialist workflow | `api/triage.py:265` launch and :172 _run_router_and_store → `orchestrator/router.py:634,644` run/_run_bound; :220 classify_signals, :267 _resolve_runner, :392–405 auto triage and sequential/parallel execution, :294 join, :366 response summarization, :555 report artifact. Streaming :732–1151 records events and progress. Parallel topology defaults on (:76). |
| Legacy investigation | `api/router.py:61` start → :40 background _run_investigation → `graph/runner.py:205` run_full_investigation → `graph/workflow.py` auto-triage → heuristic triage → enrichment → investigation → attack path. Kafka optional escalation calls run_escalation at worker :987, using the post-triage graph. Mounted compatibility path, still reachable. |
| Alert and Case Investigate | API `services/api/app/api/v1/endpoints/agents.py:414` checks ownership, signs tenant header, sends alert to Agents `api/alert_investigate.py:247` / :168; case proxy reaches `api/investigate.py:269` / :165. Both examine coordinator/manual path, retaining fallback routes for disabled rollout. Case fallback selects the router only when AISOC_INVESTIGATE_USE_ROUTER is true (default off, api/investigate.py:50–97); alert fallback uses InvestigatorOrchestrator directly. Coordinator calls InvestigatorOrchestrator.run(coordinated=True) at runtime.py:125. `coordinator/manual.py:47,69,164` launch/get/cancel. |
| Coordinator | `coordinator/intents.py:20–60` Policy workspace modes and limits; `coordinator/runtime.py:300` start lanes → :288 loop → :227 process → readiness.observe/decide → :162 execute → :101 investigate; :136 checkpoint, :60 followup. Evaluator lane and executor lane independent. `queue.py:11` claim with leases, :50 admit, :75 release, :98 dispatch, :118 renew, :134 publish, :240 cancel, :260 append_activity. Tenant-scoped work, fenced writes, current binding/root/version checks before execution, bounded reassessment child. |
| Investigator | `investigator/orchestrator.py:164–200` StateGraph recon → siem_investigate → forensic → responder → report_writer, guarded progression. :103 timeout-safe node wrappers, :149 guard, :72 workspace slot; InvestigatorOrchestrator :202 run and stream :272/:417 invoke compiled graph, :555 run_investigation convenience. State and ledger remain SOC-owned. |
| Shadow plus evaluation | `runtime/catalog.py:179` eight agents → `runtime/registry.py` name/version lookup → `runtime/runtime.py:30` AgentRuntime.run → `runtime/orchestrator.py:65,100` state/ordered pipeline. `runtime/shadow_service.py:26,91,110` queue, idempotency, scoped comparison store; `runtime/shadow_consumer.py` optional Kafka entry. `runtime/evaluation/service.py:51–52` builds same registry for offline evaluation. Flags in runtime/flags.py default enabled=false, shadow=true, auto_response=false, concurrency 10, timeout 120s. |
| Contextual assistant / Copilot / Explain | API `agents_llm_proxy.py:171` authenticates and proxies, :86 injects digest context, :127 persists explanation; Agents `api/contextual.py:470,532`, `api/copilot.py:285,331`, `api/explain.py:558` and route entries listed in source index. API also has independent protected explain and NL routes. |
| Playbook, hunt and SIEM inventory | `api/playbooks.py`, `playbook/engine.py`, `playbook/approvals.py`, `playbook/resume.py`, `playbook/run_store.py`; actions remain approval-gated SOC side. `hunt/scheduler.py`, `hunt/engine.py` execute scheduled queries; `integrations/splunk/inventory_scheduler.py` refreshes structure. Model-assisted drafting is separate from deterministic executors. |

## Services and infrastructure

| Service or dependency | Current responsibility and future constraint |
| --- | --- |
| Web / API | Auth, product APIs, access control, workspace/tenant selection, evidence displays, case and alert ownership. Signed internal tenant/actor grants in `api/app/services/agents_tenant_auth.py`, `agents/app/privacy/tenant.py:166–211`. Inspect API proxy and run-owner checks before migration. |
| Agents | FastAPI runtime, worker consumers, contexts, stages, tooling, ledger writes and auxiliary inference. Existing Dockerfile and pyproject own Python worker dependencies. Future execution service has internal RPC and its own image, while orchestration and contracts stay here. |
| PostgreSQL / Redis / Kafka | Durable ledger, intent queues, alert/outbox/receipts, per-tenant memory and cost persistence; Redis active-run progress/cache; fused topic and realtime notifications. No direct storage ownership transferred to engine. |
| Enrichment / ThreatIntel / SIEM / Neo4j / Qdrant | Existing deterministic data and retrieval interfaces. `investigator/tools.py:19–21,30,73,130,143`, `tools/graph.py`, `context/bundle.py:449`. Splunk scoped inventory/search; Qdrant optional public ATT&CK embedding. |
| DLP and TKG | External networks `infra/compose/privacy-network.override.yml:10–21`, `infra/compose/tkg-network.override.yml:2–60`. API+Agents reader access and separate worker/reconcile roles at :61/:92. Preserve independent credentials and external networks. |
| Model gateway | `infra/litellm/config.yaml:28–66,117–132` example alias/provider map, timeout and retry/fallback. Actual host and effective roles were not queried. |
| Other services | Fusion, correlation, connectors, ingest, enrichment, response actions, UEBA, realtime, threat intelligence, MCP, chat integrations and packages were included in tracked-source candidate scanning. Their deterministic transport, detection, data, and response functions are not agent-loop targets. The separate aisoc-lite package has its own inference path (execution.md). Historical plans are retained references. |

The default source network/service map does not prove which containers are running. No Compose, Docker, environment, migrations or cross-repository changes are required for this audit.
