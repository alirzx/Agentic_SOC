# Privacy, tools, temporal knowledge and evidence invariants

## DLP contract

```mermaid
sequenceDiagram
    participant SOC as SOC workflow
    participant DLP as Privacy gateway
    participant P as Model transport
    SOC->>DLP: Create tenant/profile context
    DLP-->>SOC: Context and policy identity
    SOC->>DLP: Encode messages and model-visible options
    DLP-->>SOC: Protected structured request
    SOC->>SOC: Check binding, structure and input contract
    SOC->>P: Protected provider request
    P-->>SOC: Provider response or protected chunks
    SOC->>DLP: Decode complete model response
    DLP-->>SOC: Restored validated response
    SOC->>SOC: Validate schema, tool permission, evidence
    SOC->>DLP: Delete context
```

Source: Agents `privacy/context.py:66,92,120,178`; `privacy/remote.py:350,394,400,426,458,486,512,528,571`; `privacy/rest_client.py:107,130,162,190`; `llm/contract.py:356,433,453,487,572,715`. API independent `services/api/app/services/privacy_llm.py:105–257`. These paths enforce tenant/profile/context/format/stats response checks, structure preservation and residual alias checks. Remote context REST routes POST /v1/contexts, /v1/encode, /v1/decode and DELETE /v1/contexts/{id}. Do not expose context tokens or credentials to a provider. The API requires remote mode when enabled. Agents also have local privacy adapter for supported test/local configuration. Environment names include AISOC_LLM_PRIVACY_ENABLED, AISOC_LLM_PRIVACY_REQUIRED, AISOC_PRIVACY_BACKEND, AISOC_PRIVACY_REMOTE_URL/PROFILE/API_KEY, timeout and context TTL. Effective values may differ by deployment.

Canonical tenant resolution and signed request/workflow context are in `privacy/tenant.py:99,134,166,198,211`. BYOK context does not remove privacy: current_privacy_gateway rejects disabled protection in production or explicit-required mode and rejects missing bound context when enabled. Input contract rejects raw OCSF, log shapes and secret patterns; those are supplementary controls, not replacement for DLP. Provider model/temperature/schema structural checks preserve callable tool shape. Context-aware cache validation happens before lookup, remote mode caching disabled. Protected stream buffers to one complete decode (default max 1,000,000 chars), preventing split alias restoration. Telemetry and human trace redaction must keep internal, encoded and restored views in their authorized trust zones.

Future execution qualification must include every model request (normal, retry, fallback, repair, translation, summarization, query enhancement, embedding, streaming and cached response restoration). Engine cannot accept arbitrary provider credentials, raw evidence, unvalidated tool schema, or alternate external endpoints. Establish whether Hermes can run with a SOC-owned protected transport or a restricted DLP-aware proxy. A protected request is still sensitive, and egress/network and audit policy apply. If the future engine cannot make this contract enforceable, keep those operations on current SOC execution paths. Context close/cancel and error codes must remain observable. Test provider request count zero for denied/failed encode, no restored response when decode fails, no raw fallback, tenant mismatch, malformed tool arguments, aliases split across chunks and response cache isolation. Existing privacy tests cover mocked gateway/provider, not a live gateway policy audit.

## TKG integration

### Ingestion and durable readiness

Scope of this sprint was the SOC code. The local read-only TKG source at `e66f84677385525c49cb73161ff2ae2615961a97` was consulted for the exact IP retrieval contract. It was not rebuilt or changed.

- Canonical alert + outbox transaction is owned by SOC Fusion and DB migrations. `services/api/app/services/tkg/projection.py:163` freeze creates a curated source projection, :67 address normalization, :87 observation review, :118 role-aware alert fields. `worker.py:141,162,396` validates preview/binding/source and delivers with receipt identity. `derived.py:41,49` derived envelope identity/freeze. `reconcile.py:64,123,174` reconciles receipt state and scoped progress; `recovery.py:19,34,105` diagnoses/recovery with explicit apply. No change to existing ingestion or outbox.
- `services/agents/app/coordinator/readiness.py:26,92,117,167` reads current subjects, validates bound root/source/version and determines readiness/coverage. `queue.py:11,50,98,118,134` keeps admission, executor fence and result finalization distinct. Readiness can be graph-ready with partial semantic coverage. Never allow a retrieval score or a wakeup to replace current-version proof. Reassessment is a separate linked cited addendum, not an overwrite.
- `services/api/app/api/v1/endpoints/tkg_knowledge.py:168–191,278–288` permission, owner and coverage/run history. `services/api/app/services/tkg/binding.py:18,64` and Agents matching binding class, protected reader credential scoped to binding. `graph_gateway.py:34,50,72,95,157` approved operation enum, binding selection, validated response, cookie rejection. `endpoints/tkg_graph.py:59–93,112,159,186–251` query validation/read authorization, binding generation, graph/search/entity/history/evidence/derived/violation operations. Browser stays on SOC API bearer token. No reader/ingest/receipt credential sharing with engine.
- Graph Explorer retains time-scoped entity and edge IDs, same_name and current-only proof rules (docs/architecture/tkg-graph-explorer.md). TKG `crates/utopia-server/src/api/graph_routes.rs:193–224` IP detail chooses `ip_observation_peers` in store graph.rs:2024, not ordinary same-name merging. Valid time vs record time are separate; same-address observations remain distinct identities.

### Recon current tool interface

`services/agents/app/integrations/tkg/tools.py:120–205` defines Pydantic schemas with extra=forbid, active session ContextVar and registered read-only tools. `recon.py:33,46,777,849` grant binding/verified session creation and final assessment. All five tools are handled by Session.execute :475 → lookup :319 or verify_candidate :442. Budgets include tool calls, transport calls, context bytes, depth, entities, deadlines and scoped candidate retention.

| Tool | Inputs and source validation |
| --- | --- |
| tkg.resolve_entity | Exactly one authorized seed_id, candidate_id, case_root (default authorized primary seed). No arbitrary authority lookup; source system, instance, SOC Alert/Case UUID set from binding. /knowledge/resolve response schema soorin.identity-resolution.v1, KB and tenant verified; automatic resolved result must be single, conflict-free candidate. Case revision completeness checked. |
| tkg.get_entity_context | Known observed entity UUID, optional at/as_of, bounded limit. /knowledge/context validates soorin.knowledge-context.v2 scope and response. Current/historical data and provenance remain explicit. |
| tkg.search_history | q, top_k, optional as_of. /search returns bounded document/chunk candidate UUIDs, conflicting id/chunk_id rejected :370–392. Candidate handles admitted only under context budget, verified pivot required. |
| tkg.get_timeline | Known entity, since/until/as_of, predicate, limit via scoped MCP/HTTP lookup; temporal and reference validation. |
| tkg.get_neighbors | Known entity, at/as_of, predicate/object_type, bounded depth/limit. Repeated pivot dedup and entities retained in binding. |

Exact IP search is part of the TKG search contract, not a new SOC tool. TKG local `crates/utopia-server/src/retrieval.rs:45–82` parses standalone IP, retrieves scoped `soc_ip_value_chunks` (`crates/utopia-store/src/documents.rs:1715`) and bypasses dense/rerank only when exact authorized evidence fills the page. Otherwise hybrid retrieval continues with exact candidates; historical lexical path :89–109 uses versioned chunks with as_of, hybrid channel join :139, ranking/fallback metadata preserved. Exact value retrieval is not authority identity resolution. SOC search_history normalizes wire IDs :370–392, then creates handles only from eligible current observations :533–553. Historical candidates are not granted current pivot authority. No automatic merging of different IP occurrences.

`recon.py:94` prompt_evidence, :221 pack_context, :260 history_prompt, :286 references, :304 validate_historical_claims, :435 coverage, :517 reason. Recon planner proposes bounded schema-defined actions, preflight and candidate pivots register observations in local session, final assessment validates references. `analyst.py:7` history_for_ledger exports bounded evidence/claims, `investigator/claim_validation.py` and state log methods :208–337 preserve provenance. The future engine can request a named SOC tool with validated args, receive limited evidence and summarize it. SOC remains the source of authorization, tool implementation, retention, fact/claim identity and result validation.

### Other SOC tools

- `runtime/catalog.py:18–177` tool registry wraps TI, MITRE, IOC extraction, case/related event reads, SplunkSearchSocTool and simulated response actions. `runtime/tools.py:35,132,172` ToolContext and permission checks (agent allowlist, tenant, risk/dry-run/approval, budget), execution/audit. Timeout decoration and actual timeout enforcement must be tested at dispatch and transport. `tools/registry.py:41,62,88` separate simple tool registry used by optional bound-tool loop; do not assume same enforcement.
- Splunk `integrations/splunk/soc_tool.py:13`, `tool.py:27,59–127`, `spl_policy.py`, `inventory_policy.py`. Read-only, bounded window and event count, configured connector credentials, parser and query policy. Tool arguments are untrusted model output. `investigator/splunk_evidence.py` hashes and redacts bounded evidence samples. Response execution in SOC playbook engine requires approval and outbound SSRF guard, and responder/report recommendations must not acquire execution permissions.
- Reconcile, ingestion, evidence registration and control-plane tool calls are separate from engine inference. Future tool bridge must reject unknown name/schema, cross-workspace/binding IDs, exhausted limits, destructive actions in shadow, repeated dispatch with mismatched args, fabricated evidence IDs and invalid history. Use idempotent invocation ID plus SOC run/tenant and lease generation; cancellation does not resurrect authority.

## Qualification evidence

Agents mock TKG workspace Recon fixtures, coordinator tests (DB-dependent cases skipped), API TKG knowledge/graph fixtures, privacy boundary tests and Splunk regression were executed as recorded in validation.md. Independent native TKG/DLP test suites and deployment state were outside this source sprint. No credential or customer record was included in these reports.
