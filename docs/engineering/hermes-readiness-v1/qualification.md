# Proposed Hermes integration boundary and qualification matrix

**Status: research proposal.** Hermes source/API, version, native profile syntax, plugin capability, model transport hooks, concurrency settings and cancellation semantics have not been independently pinned or verified during this SOC audit. The profile names below are proposed SOC identifiers. The next sprint should inspect a pinned upstream revision, dependency/license and deployment/security model, then prototype against synthetic fixtures. A remote execution service is acceptable only if it preserves SOC's existing contracts.

```mermaid
flowchart LR
  API[SOC product API] --> Orch[SOC orchestration and policy]
  Orch --> Admit[SOC run identity, evidence, budget and prompt assembly]
  Admit --> E[Future internal Hermes execution service]
  E --> Bridge[SOC authorized tool gateway]
  Bridge --> Know[SOC knowledge and SIEM interfaces]
  E --> ModelProxy[SOC-governed DLP model transport]
  ModelProxy --> DLP[DLP]
  ModelProxy --> Provider[Approved provider]
  E --> Result[SOC schema, evidence and output validation]
  Result --> Durable[(SOC ledger, checkpoints and cost)]
  Durable --> API
```

SOC controls run lifecycle and definitive output. The engine is proposed to provide execution capacity and bounded inference/iteration for specific workload profiles. The tool bridge and provider boundary are conceptual, with the exact implementation to be decided after upstream verification.

| Proposed profile | First candidate | Admission, termination and parity evidence |
| --- | --- | --- |
| soc-single-pass | Specialist contextual/summaries | Exact input/output and role alias, temperature, output cap, deadline, one logical request, protected response, explicit fallback. Preserve prompt hash and output status. |
| soc-structured | Auto triage or registry triage, specialist output | Existing Pydantic/JSON validators, explicit structured result and repair policy, deterministic fallback, confidence semantics, no direct action, identical canonical verdict admission. |
| soc-tool-assisted | Registry structured investigation / SIEM planner | Allowlisted SOC tools, validated schema/args, recorded results and calls; SOC state machine owns tool result and evidence, no remote tool credentials. Shared per-run attempts/time/tokens and structured repair. |
| soc-recon | Existing TKG-aware Recon | Preserve session bindings, grants, preflight, candidate promotion, graph/current versus historical coverage, exact lookup and citation checks; standard/deep_case budgets, reserved final assessment, deterministic limits and cancellation. |
| soc-forensic | Forensic | Bounded evidence/state, forensic schema, causal claims verification and missing evidence handling. Preserve stage and workflow deadline/resource isolation. |
| soc-report | Report Writer (English/Persian) | Existing content/format, artifact hashes, references and fallback; translation separate protected operation with bounded cost; SOC renders and persists. |
| soc-copilot | conversational | Request owner, conversation context selected by SOC, bounded last history, cancellation and restored stream safety, no external memory writes; preserve explicit fallback status. |
| soc-shadow | isolated evaluation | Reuse existing AgentContext and sample store, side-effect dry-run and no operational writes, compare baseline and engine output with same synthetic input and budget. |

## Upstream capability gates

| Qualification gate | Required observable behavior | Initial negative/positive tests |
| --- | --- | --- |
| Pinned version and service API | Fixed source/dependency versions, licensed independent image, authenticated internal profile-scoped endpoints, readiness/startup/config validation | Unknown profile, invalid config, unsupported options, unavailable model |
| Admission/concurrency | Global and per-profile/per-workspace concurrency/backpressure plus SOC coordinator fences, deadline propagated as remaining time, reject resource exhaustion | Concurrent two-workspace requests; queue fairness/cancel; restart and duplicate request |
| Structured outputs | Exact existing JSON schema, handling malformed/missing/extra fields, no accepted fabricated evidence. Preserve SOC local parser and policy validation. | Every profile's golden outputs, invalid relation/identity/claim, repaired response and exhausted repair |
| Invocation budgets | Actual provider attempts (including gateway and SDK retry/fallback/repair), tool and transport counts, tokens, cost and wall clock reconciled; reserved final assessment | Exhaust each budget independently, retry attribution, cancellation between tool/model phases, unknown price |
| Privacy | Every chat/auxiliary embedding/tool-schema input validated and encoded, decoded only in same authorized context, no plaintext fallback or residual aliases | Denied tenant, gateway down, malformed/replayed binding, stream split alias, unsafe model option, fallback and cache hit |
| Tool authority | Only SOC named schema-approved tools, authenticated tool request bound to tenant/run/binding/lease, allowed agent/profile, no direct tool egress, result evidence registration | Cross-tenant/KB, unseen entity, invalid SQL/SPL, prohibited response, duplicate ID with different args, revoked grant |
| Context/memory | SOC projection and token-budget owner, caller controls retained history, no automatic shared engine memory, no leakage on recycle, no hidden summarization/provider requests | Two similar inputs under different tenants, mixed history, large inputs, worker restart |
| Stream/cancel/idempotency | Correlated events with sequence/attempt and exactly-once SOC terminal publication via fence, bounded protected buffering/restore, cancellable on TTL/deadline without late publication | Cancel request while in provider or tool; duplicate/chunk interruption; engine crash before/after result |
| Cost and audit | Actual provider usage where present, distinguish estimated vs reported, model role/concrete provider trace, redacted events, retry/cache/tool metrics, no secrets | Missing usage, fake usage, retry/fallback, per-tenant aggregate parity and error mapping |
| Infra boundaries | Internal service only, dependency and network review, no new public API or direct DB/Kafka ownership, restricted egress, resource caps and rollback to existing path | Denied direct provider/TKG/DB access outside approved path, unavailable service, failover without privacy downgrade |

## Prioritized verified findings and debt

| Priority | Finding and source evidence | Resolution / qualification |
| --- | --- | --- |
| P0, fixed locally | Older graph runner used a process-global active budget. Two overlapping graph executions observed another run's budget and cleared it during the other run. `graph/runner.py:90–166` baseline. Synthetic reproduction and ContextVar fix in validation. | Preserve task-local budget and return scope on finish; no broad budget rewiring this sprint. |
| P0, open | Legacy graph runner advertises tool/node/token caps; `record_tool_call`, `record_node_step`, `assert_tool_budget_allows` have no production callers found. Wall timeout wired, tests previously only exercised counter methods. | Inventory every tool dispatch and counter at admission before enforcing caps across this legacy flow; test exact stop and partial verdict. |
| P0, open | DLP has two service-specific wrappers and independent MITRE embeddings/lite CLI paths. `agents/llm/contract.py`, `api/services/privacy_llm.py`, `tools/mitre_full.py:408,474`, `packages/aisoc-lite/src/llm.ts:59,79`. Existing remote chat paths are protected by source/tests. | Treat auxiliary paths and future callbacks as explicit migrations; only approved data types can use embedding route. Verify no generic engine bypass. |
| P0, open | Existing layered budgets differ. Recon admission is one logical invocation ahead of the provider transport; session-bound Recon SDK retries are disabled, but gateway retries and other caller SDK retries exist; `factory.py:91–122`, `core/investigation_settings.py:33–40`, gateway :127–132 and ModelBudget :14–86. Actual remote retry/fallback count unavailable. | Unified per-attempt admission/usage and reconcile with gateway. Test retry inflation, reserved assessment and unknown usage. |
| P0, open | Tool permission surfaces differ between legacy registry and runtime registry, tool-enabled loop has no production caller found. `tools/registry.py:41–88`, `runtime/tools.py:132–194`, `agents/tool_loop.py:28–70`. | One SOC dispatch authorization contract and schema/limit enforcement, without moving privileges to engine. |
| P1, open | Role model/params distributed between factory, BYOK, raw HTTP and gateway pins, including output caps sometimes unset. `llm/factory.py`, `api/copilot.py:185–225`, API endpoints, `core/investigation_settings.py:18–20`. | Config manifest and per-profile versioned metadata, verify model option semantics and exact defaults against pinned upstream. |
| P1, open | Multi-generation workflow logic and two state schemas increase compatibility surface; registry/evaluation != coordinator/Investigator != legacy graph/router. | Use stage-level migration, dedicated adapters only in next implementation after qualification. Keep deterministic policy. |
| P1, open | Copilot conversation memory and governor/cache are process local. `api/copilot.py:77`, `core/cost_governor.py:230`, `llm/response_cache.py:39`. Multiple workers/restart semantics need explicit scope. | Maintain SOC authoritative context and design distributed admission/ownership before multi-replica execution. Cache key role/model/provider/schema and privacy scope parity. |
| P1, open | No provider wire token baseline for every agent; source caps are chars/bytes/estimated tokens and telemetry best effort. | Synthetic inputs with deterministic mock responses, then separate approved real-model eval measuring complete overhead. |
| P1, open | Older LangGraph has no durable graph checkpointer configured; coordinator has SQL checkpoint/lease, reports and events persisted separately. Some ledger writes best effort. | Crash/cancel/idempotency qualification per entry point, preserve authoritative storage. |
| P2, open | Potential stale documentation of active modes, generic tool loop, semantic embedding search and injectable judge. No production caller found for these helpers. | Maintain source index and add call-inventory checks so unused code does not become an accidental migration requirement. |

## Preliminary migration effort (engineering days)

Planning estimates for one engineer familiar with SOC, with existing synthetic tests and pinned upstream source available. Estimates exclude deployment release windows, external provider evaluation costs, upstream changes and new feature work.

| Work package | Days |
| --- | ---: |
| Pin Hermes and validate transport, profiles, concurrency, tooling and stream/cancel capabilities | 3–5 |
| SOC internal execution API, identity/deadline/idempotency, protected transport and usage accounting prototype | 5–9 |
| Single-pass/structured and report/forensic profile parity, tests/observability | 4–7 |
| SOC tool bridge, tool-assisted and Recon state/temporal/evidence parity | 7–12 |
| Copilot history, streaming/cancellation and shadow isolation | 4–7 |
| Synthetic full regression, load/restart and deployment/rollback qualification | 4–7 |
| **Total** | **27–47** |

Conditional on Hermes exposing the necessary protected transport and controlled tool interface. If the required interception, exact model usage, cancellation or output semantics cannot be provided, narrow the migration to qualified profiles or retain existing execution paths. Re-estimate after the upstream spike. SOC-owned workflow/data/auth/permissions retain existing interfaces, independent internal engine container and restricted network, no changes to public APIs or storage ownership. This estimate is a proposal, not measured development time.
