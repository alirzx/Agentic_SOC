# Knowledge-aware investigation V1

## WP00 • baseline and decisions

SOC 40df2427 includes 8c8dbe69. TKG 2d59823d includes 2556f7f.
All four fetched main references matched. Graphify indexes predate V5.
The source and executable contracts below take precedence. Baseline Agents
worker, run store, historical Recon and Alert boundary selection passed 59,
one broker skip.

| Boundary | Ownership and failure window | Decision |
|---|---|---|
| fusion/app/workers/consumer.py → alert_sink → Kafka | SOC alerts and occurrences commit before publish. Canonical first-occurrence replay and send_and_wait precede offset commit. | Keep that path and existing dedup modes. No second publisher. |
| agents/app/workers/fused_alert_consumer.py → investigator/ledger.py | Verdict seq 1, Alert update and derived trigger are transactional. Inline escalation can be lost after commit or block the partition. | Add intent in that transaction. Never infer eligibility from a later replay. |
| api/app/api/v1/endpoints/{agents,cases}.py → agents/app/api/{alert_investigate,investigate}.py | Authorized tenant and signed resource grants precede process-local tasks. Redis launch ownership cannot restart Python tasks. | Persist subject metadata and rehydrate from tenant-scoped SOC rows. |
| api/app/services/tkg/{worker,reconcile}.py | Both update receipt state. Notifications alone miss the claim-to-wait race. | Durable generation counter plus bounded due scan. |
| TKG soc_ingestion.rs → soc_knowledge.rs | Bound status can outlive a document revision. Detailed diagnostics require Admin. | Reuse current_bound_version and exact resolve with a graph reader. No PAT expansion. |
| integrations/tkg/{recon,tools}.py | ContextVars disappear on restart. | Reconstruct verified scope after fresh ownership checks. Recheck binding before each read. |
| investigator/orchestrator.py → ledger.py | Ordinary best-effort writes and cache completion cannot fence a delayed owner. | Commit coordinated results with the live claim in one short transaction. |

## WP01 • analytical profiles

| Capability | Existing inline escalation | Coordinated Investigator |
|---|---|---|
| Alert and enrichment | Fused state and enrichment agent | Owned Alert, existing context bundle and linked Case |
| History and SIEM | Legacy findings and attack path | Signed authority Recon, SIEM, forensic findings |
| Attack path | Dedicated graph node | No parity claim. Retain legacy route when disabled |
| Results | Triage ledger and stage events | Separate run, events, bilingual artifacts and poll ID |
| Response | Copilot | Recommendations only, approval preserved |

The incident-only compatibility API in agents/app/api/router.py owns a different
task schema without an authorized Alert or Case. Copilot chat and evaluation
adapters are outside this launch contract. Correlation owns membership.
Use one route per launch. Do not copy raw requests, PATs or provider inputs
into scheduler state. Production acceptance and all large benchmarks deferred.
