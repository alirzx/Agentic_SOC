# Invocation, context, memory and configuration baseline

## Provider boundary inventory

See [source-index.md](source-index.md) for all 44 Python service/package call-expression candidates, including direct provider calls inside wrappers, non-model graph invocations, a diagnostic script, and an injectable judge. The index includes factory and model-option sites plus HTTP entry decorators. Candidate counts are not counts of distinct live model paths.

| Mechanism | Actual boundary and activity |
| --- | --- |
| Agents LangChain | `services/agents/app/llm/contract.py:487` safe_ainvoke → :453 provider_invocation protects messages/options → :366 LLMInputContract.validate → optional cache → admission callback → :545 llm.ainvoke → cost record → decode. Direct invocation only inside boundary. `safe_astream:572` protected buffering/one decode :630–650; unprotected branch only allowed outside production/required privacy. `make_safe_chat_model:653` wrapper delegates to same functions. |
| Agents raw HTTP | `contract.py:715` safe_chat_completions_request → option restrictions, encode full body, validation, HTTP status/JSON, cost record and decode. Callers Copilot, Explain, NL translator. No evidence that raw HTTP shares all LangChain retry/BYOK logic. |
| API raw HTTP | `services/api/app/services/privacy_llm.py:105` safe_chat_post independently protects API-owned inference. Eight caller sites: phishing :109, translation :128, hunts :153, nl_detection :149, nl_query :247, detection_loop :117, knowledge_base :126, alert_explain :758. Endpoint source paths and symbols are in source index. |
| Structured agent steps | `runtime/llm_agents/structured_step.py:59` parse and validate response, :73 provider call, :106 repair call; tool runner and schema validation remain local. Dedicated Recon JSON planner and assessment distinct from this implementation. |
| Generic bound tool loop | `agents/tool_loop.py:28` protect registry schemas before bind_tools, safe_ainvoke each turn, tool messages capped 4,000 chars and trace previews 200 chars, default four rounds. No production caller found by symbol search. No aggregate per-round tool count in this helper. |
| Auxiliary report / NL / assistant | Persian report :135, playbook draft :637, contextual :403/:430, Copilot :220, Explain :619, NL translator :924 (no current production caller found for Agents translator). API NL path uses its own privacy boundary and grammar. Vendored API translator copy is a separate maintenance surface; search found internal helper invocation, not the live API NL enhancer's provider request. |
| TKG evaluation judge | `services/api/app/services/tkg_evaluation/judge.py:115,120` callback passed into runner :793, default None. A supplied callback would run model inference; no endpoint supplies callback in audited paths, deterministic scoring remains active. Require protected callback contract before enablement. |
| MITRE embeddings | `services/agents/app/tools/mitre_full.py:361,408` public ATT&CK text to configured embedding provider then Qdrant, optional startup call main.py:90; :450/:474 semantic_technique_search embeds query independently. No production caller found outside its definition. Neither is chat privacy boundary. Query text is sensitive if exposed to analyst inputs in future. |
| Standalone lite package | `packages/aisoc-lite/src/llm.ts:59,79,125` direct Anthropic/OpenAI fetch using configured model. Separate CLI/package workload outside service runtime, no shared DLP wrapper seen. Qualify or explicitly keep isolated from tenant data before any common execution rollout. |

Non-agent services were scanned along with packages, scripts and UI source. Connector LLM audit collection calls fetch usage/audit records rather than performing inference. QA scripts, SDK internals, eval live modes and arbitrary dynamically injected callbacks remain separate admission surfaces. No provider traffic was generated to validate these classifications.

## Model / configuration mapping

Agents `llm/model_pins.py:24–80` logical role pins and deterministic sentinel. `llm/factory.py:49–125` overrides per request, base URL precedence OPENAI_BASE_URL then LLM_BASE_URL, key resolution, default temperature 0, optional max_tokens, transport settings. `security/llm_resolver.py:276` resolves tenant BYOK vault credentials or platform baseline, checks airgap; API has independent `services/api/app/services/llm_resolver.py`. `llm/gateway_config.py` normalizes compatible endpoints. `routing/model_router.py:126,172` tier decision and governor, `routing/cascade.py:41` alternate cheap/strong deterministic decision helper; search callers before changing them.

| Logical role | Example configured provider in infra/litellm/config.yaml:28–66 | Model call classes |
| --- | --- | --- |
| aisoc-triage | openai/gpt-4o-mini | Auto triage 512 and registry triage 768 output |
| aisoc-recon | openai/gpt-4o-mini | planner and assessment, separate output caps |
| aisoc-investigation | openai/gpt-4o | specialists 768, SIEM 900, structured step 1024, forensic/responder optional caps |
| aisoc-copilot | openai/gpt-4o-mini | Copilot raw HTTP and contextual action/stream |
| aisoc-summary | openai/gpt-4o-mini | explanation summaries |
| aisoc-report | openai/gpt-4o | English/Persian report |
| aisoc-nl | openai/gpt-4o-mini | NL query/drafting helpers |

These are example mapping values, not verified deployed model choices. `AISOC_MODEL_PIN_<ROLE>` and tenant overrides select effective models. Gateway config :117/:127/:132 sets request_timeout 60s, two retries and fallbacks. Factory default transport retries 2; session-bound Recon planner and assessment explicitly set max_retries=0 and their stage-specific timeouts (recon.py:367–371, recon_agent.py:68–69). different direct HTTP caller timeouts and retry strategies can cause inconsistent multiplicative retries. Model presence does not prove availability. No standard evidence of a globally enforced context window or reasoning-effort cap across paths; map request-specific options, including model-visible schema/response_format, when qualifying Hermes.

## Execution limits by mechanism

| Source | Source defaults and semantics |
| --- | --- |
| `core/investigation_settings.py:9–49` | AISOC_INVESTIGATION_: workflow 900s, Recon 420s, SIEM 300s, forensic/responder/report 240s each, per workspace 4 concurrent runs, run TTL 86400s, Redis/realtime 2s; caps for forensic/responder/report optional. Whole deadline can truncate accumulated stages. AISOC_LLM_ transport connect/read/write/pool 5/240/30/5s, max retries 2. |
| `coordinator/intents.py:20–60` | coordinator off default, workspace modes explicit, evaluators 2 global / 1 tenant, executors 2 global / 1 tenant, lease 60s heartbeat 15s scan 5s, knowledge 120s readiness 8s, queue 600s attempts 2 per intent, tenant backlog 500, reassessment 180s. Readiness is distinct from execution budget. |
| `integrations/tkg/tools.py:33–100` Limits | AISOC_TKG_RECON_ standard: enabled/loop/derived off, preflight on 2 seeds, 8 iterations, 9 logical model admissions, 12 tool calls, 32 transport requests, 120s, 100000 modeled tokens, $0.05 estimated cost, 1024 planner and 2048 final output, 1 repair; 3 hops/32 entities/5 results, 131072 bytes/8000 history token estimate, excerpt 360 chars, case seeds 5/bindings 8. Deep case defaults 11/12/15/48, 240s, output 3072, 4 hops/64 entities/8 results, 262144 bytes/16000 history tokens. Overrides bounded by Pydantic. Tool/resolve/search deadlines 15/10/30s (deep profile 20/15/45s). Planner/final 60/30s. |
| `runtime/contracts.py:95–101` | max_iterations 8, max_tool_calls 16, timeout_ms 120000. AgentRuntime.run enforces iteration check and deadline; per-agent behavior varies. |
| `runtime/llm_agents/limits.py:22–43` | AGENTIC_MAX_INVESTIGATION_ITERATIONS 12, MAX_TOOL_CALLS 20, MAX_LLM_CALLS 15, MAX_INVESTIGATION_SECONDS 90, optional MAX_COST_PER_INCIDENT. Local loop/repair must share actual counters, not reset on engine retries. |
| `graph/runner.py:39–108` | 120s/20000 tokens/8 tool calls/24 steps are configured; wall timeout wired, tool/node increment and guard methods have no production callers found. Do not claim all caps enforced. ContextVar isolation patch only. |
| `core/cost_governor.py:45–76,111–230` | process-local tenant spend window/verdict cache, soft/hard USD thresholds 50/100 over 86400s, token ceiling 20k; worker governs verdict reuse and spend before inference. No proof of distributed cap. |
| `integrations/splunk/config.py:68–75` | HTTP timeout 30s, query max 2000 chars, window 1440 minutes, 100 events, poll 30s, 5 tool calls per investigation. `soc_tool.py:38` timeout 45s. |

## Prompt and memory ownership

- Prompt registry `llm/prompt_registry.py:47,116,128`, lock `llm/prompts.lock.json`, inline specialist system prompts, Recon markdown files under investigator/prompts/recon. Registry and prompt hash are part of reproducibility. Lock coverage of every inline/template invocation needs a manifest check. No template changes in this audit.
- Auto triage `context/auto_triage.py:12,84,114,155` prefers curated first-class model payload, 48,000-character cap, essential field selection, drops raw_event/llm_payload in fallback. `prompting/envelope.py:54,74,205` nonce and injection guard, `prompt_serialization.py` structure summarization, `investigator/prompt_sanitizer.py` untrusted-data markers. Character limits are not model token limits.
- Shared ContextBundle `context/bundle.py:267,449,766` entity extraction :117, graph neighborhood (30 nodes), historical case limit 5, TI concurrency 8, per-source timeout 3.5s, best-effort errors tracked. Local UEBA/TI/graph reads are separate sources. Recon additionally packs retrieved historical evidence :221/:260, selected observations and references. Forensic/response/report consume compacted stage state and historical evidence, rather than delegating retrieval to the provider.
- Working memory `memory/working.py:49–84` Redis keys include tenant/run/key, TTL; session `memory/session.py:19–66` in-process run ID cache; `memory/manager.py:25–166` precedence and writes; institutional `memory/institutional.py:76–151` tenant SQL, metadata/trust; `memory/outcomes.py:45–117` prior outcomes and feedback; `memory/override_priors.py:18–43` human suppression. API memory poisoning defense `services/api/app/services/memory_poisoning.py`. Session/cache IDs and ownership must remain explicit when moving across processes.
- Copilot `api/copilot.py:77,124–144,185–225` owner-bound process dictionary; messages retained locally and sends last 10. Page 120 chars, digest 12k, funnel 6k. No durable conversational checkpoint or general token-aware compaction established. Agent execution state and report artifacts are separate from Copilot history.
- `api/investigation_run_store.py:37,74–101,213–291` Redis and process cache plus launch idempotency; `investigator/ledger.py:163,225,317,370,426,536` durable run/event/artifact, ownership and verdict; coordinator checkpoint/lease separate. Compiled LangGraphs have no persistent checkpointer configured in inspected builders. Replaying a ledger event is not proof of exactly-once tool effects.
- `llm/response_cache.py:22–82` in-process LRU (1024 entries default). `contract.py:487–571` cache after protected validation, disabled for remote gateway, includes namespace for local privacy, only plain calls; tool turns excluded by content shape. Verify provider/base URL, model options/schema, workspace and request identity as part of cache admission. Do not share decoded historical results across remote contexts.

## Token / overhead evidence

Measured on synthetic existing fixtures using the installed Agents Python environment. The curated and fallback Auto Triage payloads use the fixed nonce from tests/test_auto_triage_llm_payload.py. Recon uses the actual prompt registry and five generated Pydantic tool schemas with titles stripped as choose() does. These are pre-DLP UTF-8 bytes, not provider tokens or a latency benchmark.

| Assembly | System bytes | User bytes | Total bytes |
| --- | ---: | ---: | ---: |
| Auto triage curated fixture | 4485 | 1427 | 5912 |
| Auto triage compact fallback (severity, risk, MITRE) | 4485 | 341 | 4826 |
| Recon planner guidance with tool schema | 14017 | dynamic | dynamic |

The tool schemas account for 2484 bytes of Recon planner guidance. Repeated planner calls rebuild and resend guidance, so profile optimization should measure repeated overhead before proposing changes. The validation document includes reproduction code. No provider or DLP service was invoked for these measurements.



Static source prompt sizes are tabulated in source-index.md (21 literals/files, actual Unicode characters and UTF-8 bytes). This is a reproducible source overhead estimate; the provider wire messages include dynamic fields, system policy, schemas and alias encoding. There is no comparable provider token measurement for every agent at this baseline. Use the same synthetic context and protected wire shape for future comparison.

`integrations/tkg/budget.py:14–86` estimates input as 128 + sum(16 + serialized message content UTF-8 bytes), reserves planner+final output and input, checks logical call/token/USD before call, reconciles valid provider usage once. `tests/test_runtime_hardening.py:109–122` synthetic provider usage fixture reconciles to 11 total tokens and one admission/reported call. This is measured accounting behavior on a synthetic fixed response, not measured inference token consumption. Gateway retry/fallback may incur additional attempts even with session-bound Recon SDK retries disabled. Other callers can also retry within the SDK.

`core/cost_telemetry.py:103,223,334,358` CostTracker context and usage extraction, model prices/estimates :75–93, DB flush :162. Tracks visible provider usage, best-effort telemetry. Actual billing, tokenization per concrete model, reasoning tokens across provider dialects and hidden retries unavailable. Future qualification must capture protected request bytes, provider token usage when present, attempt IDs, reported versus estimated charge, cache hits, tool/LLM calls, context/truncation reason, concurrency, wall time and peak memory. Do not extrapolate throughput or paid cost from these mocks.
