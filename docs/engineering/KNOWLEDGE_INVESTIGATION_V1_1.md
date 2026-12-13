# Knowledge-aware investigation V1.1

This supplement supersedes the rollout and role instructions in [V1](KNOWLEDGE_INVESTIGATION_V1.md).
It covers source qualification. Server 55 still needs a separate release and functional acceptance.

## Rollout and rollback

1. Build SOC API, Agents and Web from the same release. If the server predates V1, first build and recreate the compatible V1 TKG application with readiness support (schema 113). V1.1 requires no TKG change. Keep existing private networks, privacy service, reader mounts, release overlays, volumes and model caches.
2. Keep coordinator, gating and reassessment disabled. Apply the SOC migration runner in strict order including 106–108, 109 (independent lane timestamps, tenant turn indexes, scheduling function, wake checkpoint and bounded activity), 110 (scoped Case, membership, cost and coverage views/functions) and 111 (guarded triage capture and checkpoint digest). Do not edit deployed migrations.
3. Provision a dedicated non-owner as below. Supply its secret DSN through Agents-only `AISOC_INVESTIGATION_DATABASE_URL` pointing to the same database, address and port as `DATABASE_URL`. The latter remains available to the ordinary Agents integrations including SIEM and model resolution. A missing override uses the existing pool only if startup privilege checks pass. An invalid configured connection fails startup. Never grant the coordinator connector auth, provider keys or delivery payloads.
4. Recreate API, Agents and Web selectively. Require `AISOC_LLM_PRIVACY_ENABLED`, `AISOC_LLM_PRIVACY_REQUIRED`, valid DLP configuration, a shared `AISOC_AGENTS_TENANT_SIGNING_KEY` of at least 32 bytes, unsigned tenant headers disabled and the alternate investigation router off. Keep the correlation writer authoritative. Verify real reader permissions and costs in the release environment.
5. On API and Agents set `AISOC_INVESTIGATION_WORKSPACES` to a JSON object containing only the verified Demo workspace UUID as key, initially with value `coordinate`. Set `AISOC_INVESTIGATION_COORDINATOR_ENABLED=true` on both. Use the same settings on every replica. Quiesce mixed consumers and recreate both together for configuration changes. Verify signed manual Alert and Case launches and a fresh automatic handoff with `AISOC_AGENT_ESCALATE_TO_GRAPH=1`. Observe that another synthetic workspace stays on the legacy path.
6. Enable `AISOC_TKG_RECON_ENABLED` and `AISOC_INVESTIGATION_KNOWLEDGE_GATE_ENABLED` on Agents before moving Demo to `gate`. Enable `AISOC_INVESTIGATION_REASSESSMENT_ENABLED` only with gating and move Demo to `reassess` last. Do not change provider concurrency. Validate receipt latency, retries, cost, DLP, analyst reports, isolation and real connector flow separately before expanding access.
7. For planned rollback set Demo to `drain` with capabilities intact. New intake uses legacy, existing intents remain eligible and no further children are created. Check outstanding rows and leases until drained. Remove the key and turn reassessment, gating and coordination off together. Restore compatible images if needed. Retain the schema and ledger. Emergency disable pauses claims, as does removing a key without draining. Re-enable or drain to reconcile remaining work. Original deadlines still apply and expired work can fail. Never replay a historical wave automatically.

The workspace map defaults to empty. Global flags default off and bound each mode. Coordinate skips waiting, gate enables waiting and reassess permits one follow-up. Invalid settings prevent startup or reject delegation. A mismatched signed approval cannot select legacy. Configuration is read at service start for the worker loops.

## Future provisioning and read-only checks

Use a fresh dedicated login created by the database administrator with no inherited memberships or object ownership. Use private libpq service definitions. From the repository root as the schema owner, run the idempotent file twice during qualification.

```sh
psql "service=soc_owner" -X -v ON_ERROR_STOP=1 -v worker=aisoc_investigator <<'SQL'
SELECT set_config('aisoc.coordinator_role', :'worker', false);
\i services/api/scripts/provision_investigation_coordinator.sql
\i services/api/scripts/provision_investigation_coordinator.sql
SQL
```

As the worker, expect all power, ownership, membership, write and sensitive-read checks below to be false, the picker privilege true and unscoped counts zero. Confirm the definer functions have pinned paths.

```sh
psql "service=soc_investigator" -X -v ON_ERROR_STOP=1 <<'SQL'
BEGIN READ ONLY;
SELECT rolsuper,rolbypassrls,rolcreaterole,rolcreatedb,rolreplication
FROM pg_roles WHERE rolname=current_user;
SELECT EXISTS(SELECT FROM pg_auth_members WHERE member=current_user::regrole) AS memberships,
 EXISTS(SELECT FROM pg_database WHERE datname=current_database() AND datdba=current_user::regrole) AS owns_db,
 EXISTS(SELECT FROM pg_class WHERE relnamespace='public'::regnamespace AND relowner=current_user::regrole) AS owns_object,
 has_table_privilege('investigation_events','UPDATE,DELETE,TRUNCATE') AS mutable_events,
 has_column_privilege('tkg_alert_deliveries','payload','SELECT') AS frozen,
 has_column_privilege('tkg_knowledge_deliveries','snapshot','SELECT,INSERT') AS derived,
 has_column_privilege('connectors','auth_config','SELECT') AS connector_auth,
 has_column_privilege('tenant_llm_credentials','api_key_vault','SELECT') AS model_key,
 has_function_privilege('investigation_pick(uuid[],boolean,integer,integer)','EXECUTE') AS picker;
SELECT (SELECT count(*) FROM investigation_intents), (SELECT count(*) FROM investigation_cases);
SELECT proname,prosecdef,proconfig FROM pg_proc WHERE pronamespace='public'::regnamespace
 AND proname IN ('investigation_pick','investigation_case_coverage','tkg_capture_triage');
ROLLBACK;
SQL
```

The scheduler returns only workspace and intent IDs. The writer sets transaction-local tenant context from authenticated application scope. A multi-workspace service account is trusted to set that context. Never distribute it to clients. Validate two synthetic tenants and verify the deployed role separately before any rollout.

## Execution and evidence

All settings below use the `AISOC_INVESTIGATION_` prefix. EVALUATORS defaults to 2, WORKERS to 2, TENANT_EVALUATORS and TENANT_EXECUTORS to 1 each. Other bounds follow V1. Claims serialize briefly with a transaction advisory lock, count unexpired leases across replicas and prioritize the least recently served tenant per lane. Severity advances eligible time by 20 seconds for critical or 10 for high. The previous shared clock lost evaluator history when the executor took ownership.

Requested → checking → waiting → admitted waiting → executor checking → running → terminal. Admission stores ready_at and admitted_wake. A receipt change forces reevaluation. The executor verifies current authorization, inputs, knowledge and deadlines before dispatch. The readiness checkpoint binds tenant, subject, run, revision, workflow, stage, profile, generation, wake and coverage. It can survive a restart between lanes. Expired running work may repeat external calls within existing limits. Reuse of intermediate model outputs is deferred because the ledger lacks a complete, protected resume contract.

A pending Alert at deadline may make one candidate-only Search using an observed IOC or rule and the matching enabled binding. This requires preflight and protected access. No pending-root pivot or candidate citation is allowed. Partial Cases and ambiguous, revoked or incompatible identities receive no such exception. The six locked Recon sections cover exact resolution, occurrence identity, source direction, conflicting dates, Case omissions, citation requirements and stopping. Budgets stay unchanged.

The legacy escalation graph retains enrichment and its optional Neo4j analysis. The coordinated Investigator keeps IOC enrichment, evidence-linked Recon, SIEM, forensic review, advisory recommendations, Case linkage and report artifacts. Existing graph tabs remain available. No equivalent new Neo4j computation or full analytical parity is claimed. Alert and Case share bounded activity, including tool outcomes and counts. Session storage keeps only a scoped run identifier. Up to 64 sanitized events per coordinated attempt persist behind lease fencing. Writes are best effort. A child compares current verified citations against prior cited findings and offers a linked addendum for review. It cannot change confidence, overwrite the original or run response stages. Semantic adjudication of contradictory conclusions stays with the analyst.

## Timing and occurrence follow-up

Use `python scripts/tkg_receipt_latency.py TRACE --expected N` on scoped synthetic rows with synchronized Unix seconds. Record requested_at, evaluated_at, ready_at, picked_at, observed_at, dispatched_at and finished_at. Readiness measures the final evaluation, knowledge_to_ready includes retries, executor_wait ends at executor claim and revalidation ends at observation. The V1 queue and knowledge_wait aggregates overlap these phases. Record child_dispatched_at and child_finished_at separately. Use single-attempt traces for active execution or report wall time including retries. Incomplete waves yield UNKNOWN per missing phase.

Keep migration 104 occurrence identity and the frozen projection V3. A future `soc.alert-occurrence.v1` would append observation records keyed by workspace, binding, canonical Alert ID and occurrence_key with connector, source instance, UTC observation time and capture time. Require the existing bound root, deduplicate on that key, cap delivery batches and retention per workspace, and reject mismatched source or root versions. This needs a negotiated receiver schema and bounded retention policy. No new roots, retrospective mutation, backfill or quarantine replay.

## Local qualification

Synthetic fixtures only. Use V1's focused commands with a fresh migrated PostgreSQL database, disposable Kafka broker and cached dependencies. Include the coordinator, triage lease and fused worker tests together. Run the nine analyst UI suites from the release workflow, TypeScript without emit and targeted ESLint. The local run passed 296 Agents, 176 API, 56 Fusion, 20 correlation, 8 configuration/timing and 85 UI tests. This is component and contract evidence. A live connector-to-report journey, real model quality and production throughput remain unmeasured.
