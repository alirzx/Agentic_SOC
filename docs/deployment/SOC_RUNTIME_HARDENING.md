# SOC runtime qualification

Baseline `8326a2c9` includes the Workflow SOC changes. The supplied server observations describe the prior deployment. Synthetic checks below establish source behavior. The exported five-file server patch was unavailable in the searched local patch files. Compare the server checkout to the release before cutover.

| Issues | Observation and classification | Affected path and reproduction | Change or acceptance gate |
|---|---|---|---|
| DB-01 | Confirmed missing UUID function | Agents ledger review task and suppression inserts | Exercise both SQL writers under a mocked PG16 contract |
| DB-02 | Confirmed schema drift | API ORM, migration 022 and raw Agents upsert disagree on generated IDs | Add a forward migration, qualify on restored database |
| DB-03–06 | Confirmed summary key and propagation defects. Repeated flush can add the same records twice | CostTracker → orchestrator → ledger and cost aggregates | Check multiple calls, missing usage, replay and tenant predicates |
| DB-07, AG-10 | Stale runs and duplicate launches observed. Ownership at process death unresolved | Alert/Case launch → background task → Redis/ledger | Verify terminal writes and identify orphaned runs without time-only reclamation |
| AG-08/09/11/14 | Confirmed settings can fail at first use. Slow provider stages observed | Agents startup, graph stages and Recon Limits | Validate enabled config and retain bounded stage settings |
| AG-01–03 | Planner exhausted 512 completion tokens. Cause of each invalid action unverified | Protected planner → schema validation → one repair | Qualify larger bounded output, sanitized failure categories |
| AG-04–07 | Conservative byte admission and actual provider usage are different measurements | ModelBudget → DLP → provider → telemetry | Test reservations, qualified estimated rates and missing metadata |
| AG-12/13 | Bounded multi-root evidence is expected | Recon seeds, tool authority and assessment | Exercise scoped multi-root fixtures. Semantic correctness needs live review |
| KG-01 | Two 422 quarantines. Exact rejected fields unknown | Frozen delivery → preview/ingest → quarantine | Classify safely. No speculative payload changes or replays |
| KG-02–08 | 32 bound deliveries previously observed. Deferred jobs can succeed | Fusion → outbox → sync → receipt reconciler | Mock worker and fencing contracts. Defer service-level replay |
| RP-01–08 | Unverified narrative claims and incomplete action presentation reported | Forensic/Responder → ReportWriter → API → Alert view | Trace original artifacts and distinguish advisory text from executable actions |
| UI-01–04 | Confirmed five-minute refresh cutoff and invalid projection silently collapsed | Alert and Case polling → historical result | Continue refreshing active scoped runs and distinguish unavailable data |
| UI-05–13 | Coverage aggregates include unrelated historical bindings. Evidence UX enhancement | Scoped coverage SQL, shared alert/case history views | Match current eligible pairs and show bounded evidence, temporal provenance and budgets |
| Ops, realtime, privacy | Connection failures observed. Optional stores may be absent by design | Agents emitter → realtime listener, DLP encode/decode, scoped public APIs | Verify network contract, auth denial and fail-closed fixtures |

## Phase II traceability

| Area | Source and result | Evidence and remaining gate |
|---|---|---|
| UUID and memory | Migration 096 repairs the default on existing memory tables. Agents generate UUIDs on the write path and report whether feedback persisted durably. | Mocked SQL and feedback tests pass. Verify manual review and feedback on the restored PG16 schema. |
| Run usage | Migration 097 adds tenant and run-scoped call IDs and widens ledger cost precision to eight decimals. A single statement accepts new IDs and adds their model totals. Terminal updates log success only after one row changes. | Deterministic rate fixture, zero versus missing usage and replay identity pass. Verify transaction replay and grants on the target database. |
| Lifecycle | Scoped retry keys atomically create the launch record in Redis. Status polling can recover a same-tenant terminal ledger record when the run store still says running. Workspace-scoped capacity and deadlines bound the primary Investigator. | In-process concurrency, expiry of graph work, failure and cache recovery are tested. Redis failover and crash recovery need a live rehearsal. The alternate Router requires separate deadline qualification. |
| Recon | Planner repair, assessment overhead and stage deadlines are settings. Provider usage reconciles admission for reliable input and output totals. The configured planner and assessment limits reach the existing protected clients. | Mocked history and privacy tests cover reservation and usage. The production provider's reported completion count and output-limit semantics need verification. |
| Coverage and 422 | Only current auto-ingest alert and binding pairs contribute to coverage. Missing rows appear explicitly. The bounded delivery sample records allowlisted codes. Preview and ingest 422 responses have distinct codes. | Mock HTTP tests cover stage classification and frozen request reuse. Neither of the two earlier quarantine payloads was available for diagnosis. |
| History and UI | Alert pivots can show pending history before the event arrives and recover their original alert identity from the ledger. Invalid projections have their own state. The Case and Alert views retain run selection, directed relations, temporal provenance and Recon budgets. | Scope and corruption regressions are covered by API and component tests. Browser customer-journey testing remains a separate gate. |
| Report and actions | UAC-specific stage checks require source context. Evidence checks distinguish observed indicators from unverified execution. A provider completion-limit response produces an evidence-derived report and a diagnostic event. Actions remain advisory. | Claim regression tests use synthetic evidence. Review full report artifacts and verdict alignment on available production cases. |
| Realtime | Agents publish on the container port 4000 with the existing internal token. Failed HTTP delivery has a sanitized diagnostic. Case WebSocket messages are run-scoped and polling supplies terminal status. | Source and Compose contracts are qualified locally. Server 55 realtime delivery and reconnect remain pending. |

## Runtime operation

The [configuration reference](SOC_INVESTIGATION_CONFIGURATION.md) separates defaults, profile overrides and deployed settings. Startup logs include the effective Agents limits and transport settings. Browser polling reads an authenticated API endpoint at runtime. It falls back to the documented browser defaults if the endpoint is unavailable.

A repeated UUID in `X-Idempotency-Key` returns the original launch for that workspace and resource during run retention. Use a new UUID for a deliberate rerun. Redis-backed launches share a key across processes. Without Redis, the fallback deduplicates within a process. Workspace capacity is per Agents process. If a keyed Redis launch is unavailable, the API returns 503 so the same key can be retried safely. A process crash between launch registration and scheduling can leave a pending record. Inspect the process and durable ledger before retrying with a new key.

For a stale record, first inspect the workspace, run ID, ledger status and last event, the owning Agents process, and the run-store document. Compare stage timestamps with the effective workflow deadline and check whether Redis or the ledger was unavailable. Retrieve any committed artifact using the existing scoped read endpoints. Escalate an unresolved running row for an operator decision when evidence shows the original task is gone. Elapsed time alone cannot establish that ownership expired. The sprint did not add a distributed execution lease or a production repair job.

For quarantine diagnostics, group the scoped delivery rows by sanitized error code and verify whether the failure came from preview or ingest. Existing `http_422` rows predate phase-specific codes. Use the documented frozen checksum, version and binding identity against the approved contract. Keep raw responses and payloads in the authorized incident environment. Replay only after proving the cause and confirming the current delivery fence and receipt.

## Source-only release gate

The preserved baseline is `8326a2c9fac8ae05d739a3d404713fe47c12b0a7`. The Phase I commits are `c943c2e2`, `1bbf206d` and `3221e23e`. Phase II adds focused commits on the same feature branch. Git protection and organizational review still govern main.

### Server 55 qualification sequence

1. Export the five-file Server 55 patch locally, normalize line endings, and compare all overlaps with the approved feature revision. Review Alert Detail, the browser API client, Agents alert launch and orchestrator, and the API Agents proxy. Preserve the original patch and record the chosen resolution of each hunk.
2. Review the private runtime override and effective Compose environment in a credential-safe session. Confirm DLP tenant signing, scoped TKG credentials, PostgreSQL roles, internal realtime address and the full configuration inventory. Record currently running image digests and tested rollback revisions.
3. Take database backups and rehearse a restore. On the restored schema apply 096 and 097 in order using the migration role. Check the UUID default, numeric precision, grants for the Agents writer, a replayed usage flush and compatibility with existing rows. Rollback the release by restoring previous service images while retaining the additive schema. Reversing the numeric type would discard precision and requires its own review.
4. Rebuild and recreate only Agents, API and Web once the change is approved under the existing Server 55 release procedure. The sync and reconcile containers share the API image. Recreate them when updating that shared image, maintaining scoped role mounts and keeping ingestion claims fenced. Recreate Realtime only if its effective environment changes. Preserve database, Redis, Kafka, Fusion, TKG, DLP and data volumes.
5. Verify authenticated health and effective settings. Run a sequential Demo investigation and a sequential CAO investigation. Confirm current binding coverage, all five tool contracts, multi-root evidence, privacy encode and decode, final assessment, observed usage, report artifact and run-specific polling and realtime delivery. Confirm workspace denial across API, UI, ledger and graph.
6. Investigate the two known 422 rows before any replay. Measure ingestion and reconciliation latency from reliable timestamps using a separately approved scale exercise. Validate partial recovery, idempotent submissions and the ability to read stored history after a process restart.

No service execution, production build, migration, backfill or production data access was part of source qualification.

## Phase II test results

| Gate | Result |
|---|---|
| Agents unit, mock runtime, protected provider and workspace tests | 131 passed. The 34 warnings are dependency and UTC deprecations. |
| API, worker mock transport, in-process TKG adapter, tenant and realtime contracts | 77 passed. The 12 warnings include fixture-only signing defaults. |
| Vitest evidence, polling and Workflow SOC regressions | 12 passed. |
| TypeScript | Passed with no diagnostics. |
| Compose Server 55 render tests | 4 passed, including the adjacent TKG checkout and runtime setting propagation. |
| Focused Web lint | Zero errors. Remaining warnings concern pre-existing React hooks. |
| PostgreSQL syntax | SQLGlot parsed migrations 096 and 097 and the cost flush CTE. PostgreSQL execution remains deferred. |
| Graphify | Local AST update on a tracked-source export found 7,089 nodes and 14,881 edges. SQL coverage was unavailable in Graphify due to the missing optional parser. |
| Original production evidence | The Server 55 patch and the two old quarantine payloads were unavailable. |
| Live production and integration | Restored database migration and grants, Redis failover, real-time WebSocket delivery, live provider calibration and browser E2E are deferred. |

The earlier checkpoint logs contained 52 successful Agents tests and 12 successful API tests with one adapter skip. Phase II ran the adapter with the adjacent TKG checkout at `323b4df2`. The current suite results above supersede those logs.

Run the Python commands from the respective service using its existing Poetry environment. The TKG adapter and Compose tests use an adjacent clean checkout.

```bash
# services/agents
python -m pytest -q tests/test_runtime_hardening.py tests/test_tkg_workspace_recon.py \
  tests/test_orchestrator_router_privacy.py tests/test_orchestrator_router_stream.py \
  tests/test_alert_investigation_tenant_boundary.py tests/test_claim_validation.py \
  tests/test_alert_investigate.py tests/test_llm_gateway.py tests/test_llm_hot_path.py \
  tests/test_structured_investigation.py tests/test_privacy_gateway.py \
  tests/test_privacy_remote_rest_contract.py tests/test_privacy_remote_tool_calls.py \
  tests/test_privacy_final_ownership.py tests/test_runtime_llm_privacy.py

# services/api
DEBUG=false TKG_TEST_CHECKOUT=/mnt/X/Soorin/soorin_bi_TKG/utopia python -m pytest -q \
  tests/api/v1/test_tkg_knowledge.py tests/api/v1/test_tkg_polishing.py \
  tests/api/v1/test_tkg_outbox.py::test_quarantine_reasons \
  tests/api/v1/test_tkg_outbox.py::test_frozen_record_against_real_tkg_adapter \
  tests/api/v1/test_tkg_outbox.py::test_normalizer_overload_is_distinct_from_conflict \
  tests/test_cases_tenant_isolation.py tests/test_investigation_run_summary.py \
  tests/api/v1/endpoints/test_realtime_ticket.py tests/test_agents_tenant_auth.py \
  tests/test_agents_investigation_proxy_contract.py tests/test_run_migrations_retry.py

# apps/web
./node_modules/.bin/vitest run src/components/cases/TkgHistoryView.test.tsx \
  src/components/workflow/WorkflowSocView.test.tsx src/lib/investigationPolling.test.ts
./node_modules/.bin/tsc --noEmit --incremental false

# repository root
SOORIN_TKG_CHECKOUT=/mnt/X/Soorin/soorin_bi_TKG/utopia .venv/bin/python -m pytest -q tests/test_server55_production_arguments.py
git diff --check main...HEAD
```

### Remaining source qualification

Automatic reconciliation of distributed orphaned runs, whole-gateway provider concurrency and full structured report verification are incomplete. The alternate Router lacks the new primary Investigator deadlines. Other legacy paths can still use their existing transport settings. Detailed per-stage queue, DLP and gateway latencies require instrumentation and a live qualification run. The graph explores the saved fact subset and provenance. It does not establish completeness of the source knowledge base.

## Semantic merge with investigation stage tracking

The merge combined organization main `0f0699c5` and its stage-tracking change `c1fb0eb2` with hardening tip `8ecb001c`. The stage-tracking diff affects the same five files and has the same line counts as the historical Server 55 patch report. The actual patch still requires a server-side comparison before release.

| Conflict | Resolution |
|---|---|
| Alert Detail | One polling lifecycle resumes the saved run for the active workspace and alert. It uses the configured fast and slow intervals, aborts on unmount or workspace change, and discards mismatched responses. Progress and recommendations remain visible. Backend run status determines termination and any report save. |
| Agents alert investigation | The launch still uses the tenant-scoped retry key and publishes the queued stage. Terminal writes retain the original Alert, Case pivot and related alerts. Ledger recovery preserves terminal stage and original alert identity. Proposed actions remain advisory. |
| Primary Investigator | Both execution modes use the same run ID from launch through the graph, ledger and usage tracker. Each node publishes one ordered stage before running under its configured limits. A conditional Redis patch fences out terminal, stale and foreign-workspace updates. Closing the stream after its done event leaves terminal finalization untouched. |

The automatically merged browser and API contracts retain the optional stage field, signed tenant forwarding, scoped retry keys and the existing run response. The ledger remains the source for investigation usage and estimated costs.

### Merged-tree verification

| Gate | Result |
|---|---|
| Agents | 139 passed. Added eight tests covering the primary graph, monotonic progress, failure, stage and workflow timeout, cancellation, Redis fencing and terminal ledger usage. |
| API | 77 passed, including signed tenant forwarding, TKG projection, delivery, tenant isolation and realtime tickets. |
| Web | 14 passed, including restored Alert runs past five minutes, terminal polling and late-response isolation when switching workspaces. |
| TypeScript | Passed with no diagnostics. |
| Compose | Four static render tests passed against the adjacent TKG source. |
| SQL | Migrations 096 and 097 and the cost flush CTE parsed as PostgreSQL. |

The commands in [Phase II test results](#phase-ii-test-results) were rerun with `tests/test_investigator_stage_tracking.py` added to the Agents command and `src/components/alerts/AlertInvestigation.test.tsx` added to the Vitest command. Only synthetic data, local code and mock dependencies were used. Server 55 acceptance still requires the five-file patch comparison, a restored-database rehearsal, the two historical 422 investigations and authenticated live DLP, TKG and realtime checks.

### Merge revision and remote status

The local two-parent merge is `9fd13a53c271afdbba8f9485b5baf4dd68c54f65`. The commits on both branches are reachable from it. Local backup refs retain both original tips.

The merge and follow-up fixes subsequently reached both remote `main` branches at `9a26e4cf3cdfcfdc77801ef03dc53d2feb7594cb`. All ten jobs in release workflow run `46397115960` passed for that baseline. The new source revision needs its own released workflow result. Server 55 acceptance remains separate.

## Pre-release micro-hardening

- The API bootstrap orders migration 020 before 097. Migration 020 creates `aisoc_run_costs` with its composite key and tenant/run lookup index. Migration 097 preserves existing aggregates and adds the call receipt keys plus ledger precision. The 096 UUID and memory fixes remain intact. A restored-database rehearsal must verify the effective migration and service roles.
- Dashboard, Insights, and investigation readers match the workspace and run IDs. The primary Investigator tags costs with the canonical tenant returned by its ledger writer. Legacy rows whose tenant tag cannot be matched remain stored for review and are excluded from scoped totals. Retrying the same call IDs leaves the aggregate unchanged. The telemetry summary records whether the aggregate write was acknowledged independently of measured usage and ledger totals.
- Both Recon profiles default to 1,024 planner output tokens. Explicit zero provider usage reconciles only when both split counts are present and the total is consistent. Missing or ambiguous metadata retains its admission charge.
- The local run cache now expires entries using the configured TTL. Publishing a stage preserves expiry. The alternate Router was outside this patch. Verify the active route from Server 55's resolved configuration.
- Current TKG coverage counts eligible alert and binding pairs. The new `last_bound_delivery_updated_at` field describes the most recent row update among currently bound eligible deliveries. The legacy `last_materialized` field remains a compatibility alias. Neither field records first materialization. Historical evidence remains independently tied to its original run and workspace.
- The release workflow now includes the hardening, progress, polling, and Workflow SOC regressions plus hermetic cost, proxy and migration tests. All existing jobs and release-gate dependencies remain. The checkout warning for `.baseline-check` comes from a mode-160000 Gitlink introduced in `abe16015`, with no submodule mapping. Its ownership and purpose are unverified, so it remains in the tree.

### Pending Server 55 evidence

Collect sanitized diagnostics for each old 422 using the authorized workspace, binding, source identity, delivery state, worker attempt, preview or ingest phase, HTTP status, timestamp and request correlation ID, frozen record hash, and the TKG/API image revisions. Retain any diagnostic field codes only if allowlisted. Keep raw alerts, request and response bodies, credentials, and tenant signing material in the authorized environment. Confirm receipt state and fencing before any proposed retry.

The five-file patch comparison with `c1fb0eb2`, database restore, role checks, and authenticated live acceptance remain mandatory. See [Server 55 selective release guidance](SERVER55_SOC_BUILD.md).


### Local micro-hardening qualification

The established suites and the newly selected release-workflow contracts passed locally. Agents recorded 184 passes and one integration skip for the disposable Kafka broker. API recorded 79 passes, including SQLite-backed tenant isolation and the adjacent TKG adapter. The six Web suites recorded 54 passes. TypeScript showed no diagnostics. Four static Compose tests passed. The existing release gate and dependencies are unchanged. These checks used local code, synthetic data and mock dependencies.
