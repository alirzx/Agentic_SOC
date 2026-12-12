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

## Runtime and ownership

```text
Fusion → canonical Alert + occurrences → Kafka → triage → committed verdict + eligible intent
             ↓                                                      ↑
             TKG outbox → Sync / Reconciler → delivery changes      signed Alert or Case request
                                               ↓                    ↓
                                        wake + due scan → check authority and reader
                                                           ↓           ↓
                                                        waiting    dispatch → Investigator
                                                                       ↓
                                                     fenced Ledger commit + optional child
```

SOC owns work and committed results. TKG owns graph truth. The request ID
is the eventual ledger ID. A verdict event and an explicit analyst request
are separate profiles. An analyst nonce is scoped to the tenant, subject,
actor and authorization digest. Without a nonce, each authorized request
is new. A repeated automatic event returns its original handoff. A reviewed
repair may call `from_verdict` for one tenant, run and Alert in a transaction.
It checks the completed immutable event and current disposition. No scan
of prior verdicts runs at startup. Capacity pressure rejects manual intake
with 429 and aborts automatic handoff for the existing retry/DLQ path.

Execution moves from requested to checking. A check can wait, fail closed,
dispatch or cancel. Transient errors enter retry_pending. Completed, failed
and cancelled are terminal. Workers claim one row per short transaction.
An advisory lock serializes admission across replicas. One live lease per
tenant, oldest eligible time first with a 20 s critical or 10 s high head
start. The owner UUID, tenant, generation and unexpired database lease
guard mutations. Heartbeats recheck authority. On shutdown a cancelled
worker leaves an expiring lease. Retry restarts analysis within the first
execution deadline. A lost provider acknowledgement can cost an extra
inference. Fencing guarantees a single committed result. No external
exactly-once or stage checkpoint guarantee.

The delivery triggers increment a durable wake counter and advance eligible
times, including during the check-to-wait race. Cases register up to two
authorized parent roots before reading deliveries. A periodic scan also
covers pre-existing receipts, missed signals, native revisions without a
local status change and restarts. Waiting consumes no model slot or open
transaction. The coordinator uses the existing Agents lifespan. Workers
share execution and readiness checks, so slow inference can delay other
checks. There is no independent scheduling service or push notification bus.

### Readiness and scope

The paired TKG reader POST under `/api/v1/kbs/{kb}/knowledge/readiness`
checks tenant, source, instance, Alert row, receipt, current rendered checksum,
document version, completed graph and unambiguous exact identity. Only
ready returns the root ID. Receipt credentials remain status-only. This
read does not enqueue jobs. The optional semantic indicator describes
current chunks. Typed facts are unknown. Hybrid search still depends on
actual semantic coverage. A root says nothing about arbitrary text entities.
SOC verifies the echoed scope, graph flag, version, observation format and
root. It compares a binding/receipt/version/root digest at execution.
These are live reads. No cross-request snapshot is promised.

* Ready permits existing authorized Recon tools within their original caps.
  A disabled gate records not_required. This does not certify history.
* Pending, incomplete and recoverable materialization or temporary transport
  failures wait with jitter. High severity halves the knowledge wait.
  Critical or signed immediate requests have no knowledge wait.
* At expiry, or for an unrouted or quarantined Alert, analyze without a graph
  grant. Both report languages disclose incomplete history before hashing.
  A completed run can therefore have pending or unavailable knowledge.
* Ambiguity, supersession, authority failure and changed grants block work.
  Active workspace, actor membership, roles, permissions, subject, connector
  and enabled binding set are checked again. A change to an unrelated
  enabled binding can also invalidate a request. Revocation can stop new
  work and result commits. It cannot retract a call already sent.
* A Case uses a bounded selection of mapped, non-excluded member Alerts.
  Other roots, derived Case revisions and TriageDecision history are optional.
  Preserve existing Case coverage limits and partial counts. An earlier
  verdict is analyst context, never independent incident evidence.
* A partial pending/unavailable result can create one linked child. Its
  original minimum profile had no verified root. Only a new ready fingerprint
  permits the child to run. The child expires if it cannot obtain coverage.
  It performs historical Recon and records cited findings for review. It
  cannot launch response, run the other stages or create another child.
  This version does not reassess every subsequent revision or semantic change.

### API and presentation

Existing Alert Detail and Case POSTs keep their IDs and polling contracts.
The selected mode requires an explicit user workspace and a signed resource
grant. API keys cannot delegate long-running manual work in this mode.
`X-Idempotency-Key` takes a UUID. `X-Investigation-Immediate: true` requests
early analysis. The API signs a 90-second delegation for the approved actor,
tenant, resource, mode and nonce. It never queues the signature. The API
POST at `/api/v1/agents/investigations/{run_id}/cancel` requires both Alert
and Case write permissions. A terminal or foreign run cannot be cancelled.
Redis holds only attempt-specific activity. Polling and the Case stream read
durable state first. Alert recommendations stay proposals. Automatic work
uses the current owned Case if already associated. A later correlation
association does not rewrite a committed run. Custom caller summaries and
arbitrary raw fields are excluded from restart input. Coordinated runs
rebuild input from owned rows, with a 64 KiB limit on each LLM projection.

### Operational settings and release order

All new names use the `AISOC_INVESTIGATION_` prefix. The three flags
`COORDINATOR_ENABLED`, `KNOWLEDGE_GATE_ENABLED` and `REASSESSMENT_ENABLED`
default to false. The last requires the second, which requires the first.
Keep the first consistent across API and Agents. The alternative router
and unsigned tenant compatibility mode must be off. Enforce privacy and
configure a shared signing key of at least 32 bytes. Enable the existing
Recon reader before gating. Keep the existing escalation switch, budgets,
DLP network, TKG network, credential mounts, model caches and volumes.

| Suffix | Default | Range |
|---|---:|---|
| WORKERS | 2 | 1–4, one claim each |
| LEASE_SECONDS | 60 | 15–300 |
| HEARTBEAT_SECONDS | 15 | 2–60, below half a lease |
| SCAN_SECONDS | 5 | 1–60 |
| READINESS_SECONDS | 8 | 1–15, below a lease |
| KNOWLEDGE_SECONDS | 120 | 1–900 |
| QUEUE_SECONDS | 600 | 30–3600, longer than knowledge wait |
| ATTEMPT_LIMIT | 2 | 1–4 |
| TENANT_LIMIT | 500 | 1–5000 active intents |
| REASSESSMENT_SECONDS | 180 | 15–360, capped by execution deadline |

1. In a future release, build the paired TKG app, SOC API and Agents images.
   Deploy the compatible TKG app first. No model rebuild is needed.
2. Apply SOC 106 (intents, audit and signals), 107 (restricted due-tenant
   function and retry accounting), then 108 (Case root wake). As schema
   owner, set `aisoc.coordinator_role` for the session and run
   `services/api/scripts/provision_investigation_coordinator.sql`.
   Use a dedicated existing Agents writer without owner, superuser or
   BYPASSRLS powers. Keep delivery roles separate. The script grants only
   queue access and execution of the metadata function. Verify existing
   read access for tenant, membership, RBAC, Alert, Case, exclusion,
   binding and receipt metadata plus normal ledger, cost and triage rights
   under both tenant GUCs. No grants to the Reconciler are needed.
3. Recreate API and Agents selectively with all flags off. Use the private
   runtime override for the dedicated Agents database identity. Test the
   actual deployed role and reader before activation. In a Demo-only
   environment stop mixed consumers, enable coordination on both services,
   then gating and finally reassessment. These flags are process-wide.
   Do not use a shared production process for a tenant-only pilot.
4. Roll back by pausing intake and draining or cancelling active work.
   Disable reassessment, gating and coordination together on all replicas,
   restore the previous API and Agents if necessary, retain the additive
   schema and ledger. Unfinished rows remain dormant until re-enabled.
   Preserve the compatible TKG reader until all consumers have rolled back.

### Telemetry and follow-up

Count admission duplicates and pressure with `aisoc_intent_admission`,
coverage decisions with `aisoc_intent_readiness` and check duration with
`aisoc_intent_check_seconds`. Derive workspace depth, retry, partial and
child rates from scoped intents and transitions. Use ledger events, stage
activity, call IDs and costs for attribution. Local observed_at is the
dispatch observation, distinct from a native receipt timestamp. Queue time
includes knowledge wait. Never add those overlapping durations. The JSON
latency script accepts synchronized synthetic timestamps and reports UNKNOWN
for incomplete phases. Source, collection, fusion and remote stage clocks
are not interchangeable.

SOC retains individual occurrences while the frozen Alert projection cannot
encode every later timestamp. A future version can append bounded source
and time records keyed by occurrence ID and the existing Alert root, with
paged windows and retention. It requires a reviewed protocol and fresh
events only. No duplicate Alert roots or replay in this change.

### Deferred acceptance checklist

- [ ] In Demo, ingest fresh synthetic Projection V3 data. Verify equivalent
  dedup, distinct events, occurrences, TriageDecision, CaseRecord creation
  and revision, graph scope and actual native readiness.
- [ ] Verify paired images, migrations, restricted roles, default-off flags,
  signed manual polling, frontend progress, report download and cancellation.
- [ ] Exercise both event orders, restart waiting and executing workers,
  late knowledge, real protected inference, approval boundaries and graceful
  shutdown over a long run.
- [ ] Measure queue fairness, throughput, native binding and reconciliation
  latency and model capacity separately. Keep CAO and all 165 historical
  quarantines outside this procedure. No bulk repair or destructive rollback.

## Implementation and evidence matrix

Paths below are relative to the indicated service. Each test is synthetic.

| WP | Implemented | Tested | Deferred | Files | Commits |
|---|---|---|---|---|---|
| 00–01 | Baseline, parity, profiles | Legacy and proxy tests | Attack-path parity | This document, Agents API | 54a11f82, 1a7700ac |
| 02–03 | Atomic handoff and scoped repair | Rollback, replay, Kafka DLQ, leases | Full crash campaign | API 106, ledger, fused worker | 76064eb4 |
| 04 | Reader contract | Native HTTP with PostgreSQL | Full model pipeline | TKG soc_ingestion, soc_runtime_tests | 92ba8bd |
| 05–06 | Due scan, wake, fencing and fairness | Two sessions, deadlines, lost wake | Sustained load | coordinator/queue, runtime, API 107–108 | cc061640, 0711deae |
| 07–08 | Live recheck, bounded child | Stubbed reader and assessment, report hashes | Real provider | readiness, runtime, report_writer_agent | cc061640, 1a7700ac |
| 09 | Preserved derived paths, Case dependencies | Outbox, dedup and Case wake | Occurrence protocol | API 108, coordinator/readiness | 0711deae |
| 10–11 | Authorized intake, cancellation and scoped grants | HMAC, revocation, restricted role | Restored production roles | manual, both API adapters, provision SQL | 1a7700ac, 0711deae |
| 12–14 | Metrics, flags, CI and fixtures | Local selections below | Production latency | compose, release workflow, latency script | 0711deae |
| 15 | Handoff and rollback | Source review | Server acceptance | This document | Final runbook commit |

### Local reproduction

Use the Agents and API virtualenv interpreters as `ag` and `api`, an
isolated migrated PostgreSQL 16 DSN in `TKG_TEST_CHAIN_DSN` and
`TKG_TEST_POSTGRES_DSN`, its SQLAlchemy asyncpg form in
`QA_SQLALCHEMY_DSN`, and the TKG checkout as `t`, `TKG_TEST_CHECKOUT`
and `TKG_DERIVED_TEST_CHECKOUT`. Set DEBUG=false. Run in zsh from SOC.
No production environment file is needed.

```sh
(cd services/api; DATABASE_URL=$TKG_TEST_CHAIN_DSN AISOC_MIGRATIONS_REQUIRED=1 AISOC_MIGRATIONS_STRICT=1 $api -m app.scripts.run_migrations)
(cd services/agents; AISOC_TEST_KAFKA_BOOTSTRAP=127.0.0.1:55947 $ag -m pytest -q $(grep 'tests: tests/test_tkg_workspace' ../../.github/workflows/tkg-release-checks.yml | cut -d: -f2-) tests/test_persian_report.py tests/test_llm_boundary_audit.py tests/test_siem_agent.py tests/test_ledger*.py tests/test_triage_lease.py tests/test_coordinator.py tests/test_audit_helpers.py tests/test_alert_reduction.py tests/test_investigation_completeness.py tests/test_response_quality.py tests/test_mitre_accuracy.py tests/test_alert_investigate.py tests/test_investigate_router_flag.py tests/test_structured_investigation.py tests/test_case_promoter.py tests/test_campaign_case.py -rs)
(cd services/api; DATABASE_URL=$QA_SQLALCHEMY_DSN $api -m pytest -q tests/test_case_auto_close*.py tests/test_copilot_digest_context.py tests/api/v1/test_tkg*.py tests/test_investigation_run_summary.py tests/test_cases_tenant_isolation.py tests/test_investigation_cost_scope.py tests/test_agents_investigation_proxy_contract.py tests/test_run_migrations_retry.py tests/test_case_investigation_brief.py tests/test_case_investigation_report_proxy_contract.py tests/test_investigation_explain_report_resolve.py -rs)
(cd services/fusion; $ag -m pytest -q tests/test_content_identity.py tests/test_consumer_dlq.py tests/test_alert_sink.py tests/test_deduplicator.py tests/test_alert_model.py -o addopts= -rs)
(cd services/correlation; CORRELATION_TEST_DSN=$TKG_TEST_CHAIN_DSN $api -m pytest -q tests/test_engine_db.py tests/test_rule_registry.py tests/test_rule_registry_db_rows.py tests/test_diagnostics.py -o addopts= -rs)
(SOORIN_TKG_CHECKOUT=$t $api -m pytest -q tests/test_server55_production_arguments.py tests/test_tkg_receipt_latency.py -o addopts= -rs)
```

119 migrations through 108. In command order after migrations, 284 Agents
(including local Kafka, PostgreSQL, synthetic evaluation and stubbed model),
176 API (database and unit), 56 Fusion, 20 correlation and 7 static Compose
and trace tests passed. Zero failures or skips in final selections. These
are regression counts. No production model accuracy or throughput measured.

In TKG with an existing build cache, set UTOPIA_DATABASE_URL to its own
empty test database, UTOPIA_TEST_REQUIRE_DB=1, UTOPIA_MODEL_TEST_MODE=1
and both Cargo test and dev debug overrides to 0.

```sh
cargo run -p utopia-store --example migrate --locked --offline -j2
cargo test --locked --offline -p utopia-server -j2 receipt_replay_materialization_binding_and_tenant_isolation
cargo fmt --all --check
cargo clippy --locked --offline -p utopia-server --tests -j2 -- -D warnings
```

One native database and HTTP test passed, 646 filtered. Formatting and
Clippy passed. Full native and restored production acceptance remain open.
