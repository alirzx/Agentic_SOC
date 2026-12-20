# SOC derived knowledge in Soorin TKG

The paired feature branches add durable Auto-triage decisions and committed Case membership to the existing curated Splunk integration. Existing Alert ingestion, workspace bindings, credentials, ontology, and native receipt lifecycle continue to apply. Live graph materialization and historical acceptance are separate release gates.

## Source of truth and delivery

| Record | Authoritative source | Identity and lifecycle |
| --- | --- | --- |
| Alert | Committed SOC Alert row | Existing `agentic-soc.splunk-curated.v1` profile and `tkg_alert_deliveries` |
| Auto-triage decision | Committed `triage_verdict` event associated with a durable run and its Alert | The ledger event UUID is the decision identity. Retries use the same frozen bytes. A later durable decision has its own ID. |
| Case | Committed `aisoc_cases` state and tenant-owned `alerts.case_id` links | The Case UUID is the entity identity. A revision UUID and observation time identify a snapshot. Stable per-source part IDs permit replacement of membership. |

`098_tkg_derived_knowledge.sql` installs invoker triggers for case creation and updates from the API, case promoter, correlation-related linkers and incident campaign paths that write the canonical rows. The Case trigger reads the final state of each committed transaction. It uses `aisoc_cases.alert_ids` only where the Alert has no canonical `case_id`. Evaluation or signed investigation scope never contributes members. The owning connector binding receives its members. An unbound connector or disabled binding leaves that portion outside TKG coverage. Cases with no eligible member have no initial TKG route.

The projection includes the triage taxonomy `true_positive`, `benign_true_positive`, `false_positive`, `needs_review`, and `benign`, plus the source-reported 0–1 score and the decision source. The ledger preserves the original verdict and records the result of the shared normalization layer for projection. Labels outside these five after normalization fall outside the V1 profile. The ledger records a model version when the LLM tier reports a single actual model. Case titles are bounded and screened for credential indicators and token shapes. Rationale, findings, Case descriptions, raw telemetry, prompts, proposed actions and cost ledger details stay in SOC. Review, supersession and explicit evidence links can be represented by the TKG profile when authoritatively supplied. The current producer does not infer them from a later automated run. The Case writer projects canonical metadata and membership. Optional campaign, correlation, incident and evidence metadata remain outside this projection.

Case records use up to 64 Alert identifiers per part and 4,096 per binding. Shrinkage emits empty tail parts to retire old memberships. A revision above the limit records `case_member_limit_exceeded` and stays visible as incomplete coverage. Submission waits for existing bound Alert receipts and previous bound revisions of the same Case and binding. Part submissions are independent. Native timestamp and evidence fields make stored observations attributable. Legacy-array-only Alert deletion refreshes affected Case snapshots. Deleted Cases are excluded from SOC coverage and signed Case-root resolution. Previously materialized graph history is retained because the curated protocol has no Case retraction. Atomic graph visibility and merged history across connector bindings require live qualification.

```mermaid
flowchart LR
  subgraph Authorities
    A[Existing Alert writer] --> AP[Alert outbox]
    T[Auto-triage ledger event] --> TP[Same transaction decision]
    C[Case writers and canonical links] --> CP[Deferred Case capture]
  end
  subgraph Outbox and admission
    TP --> D[Derived delivery rows]
    CP --> D
    AP --> S[Bounded shared sync]
    D --> S
    S --> V[Curated preview]
    V --> I[Native submission]
    I --> M[Materialization]
    I --> R[Dedicated receipt poller]
    M --> R
  end
  subgraph Retrieval
    R --> Q[Scoped bound coverage]
    Q --> X[Signed Alert or Case root]
    X --> G[Bounded identity and graph retrieval]
    G --> E[Typed attributed context]
    E --> P[DLP protected assessment]
  end
```

```mermaid
flowchart LR
  Splunk[Splunk connector] --> Ingest[OCSF ingest and fusion]
  Ingest --> A[Committed Alert]
  A --> AO[Existing Alert outbox]
  A --> F[Fused Alert consumer]
  F --> L[Durable run and triage event]
  L --> TD[Same transaction decision intent]
  C[API Case writer or automatic linker] --> P[Committed Case and Alert ownership]
  P --> CR[Deferred per-binding Case snapshot]
  AO --> B[Owning workspace binding]
  TD --> B
  CR --> B
  B --> KB[Scoped Statements KB and source]
  KB --> I[Native validator and receipt]
  I --> G[Identity registration and Statements graph]
```

```mermaid
flowchart LR
  Alert[SecurityAlert] -- HAS_DECISION --> D1[TriageDecision]
  Alert -- HAS_DECISION --> D2[Later TriageDecision]
  Alert -- PART_OF_CASE --> Case[SOCCase]
  D1 -- SUPPORTED_BY --> E[Attributed evidence reference]
  Case --> R1[Revision at T1]
  Case --> R2[Revision at T2]
  R1 --> P1[Source part and signed-time facts]
  R2 --> P2[Same source part with a new revision ID]
```

Use the Case TKG tab or `GET /api/v1/cases/{case_id}/tkg-coverage` to inspect Alert coverage and optional derived counts. Decision counts are bounded to Case membership and Case counts apply to the latest known revision for each binding. The API and Recon use the same complete-part predicate. It requires one revision identity, one expected part count, every distinct part and a bound receipt for each. Case diagnostics separately report uncaptured, missing, partial, quarantined, oversized and disabled revisions. Unrouted Alert counts remain visible. A previously bound Case revision reports `revision_before_activation` after its binding is re-enabled. A committed Case refresh must capture a new observation before that binding can qualify again. A submitted receipt may still await materialization. The existing metrics remain compatible. `aisoc_tkg_record_transitions_total` adds the fixed record kinds `alert`, `triage_decision` and `case_record` with phase and bounded outcome labels. Do not replay existing HTTP 422 quarantines without separately confirming their causes.

## Recon

The existing read-only tools keep their workspace signing, source restrictions and transport budgets. The approved `resolve_entity` Case root comes from the signed Case scope and resolves only in bindings where every part of the latest Case revision is bound. Recon repeats the Case revision check before exact resolution. Alert roots retain their existing lookup behavior. Neighbor traversal and graph query can surface decisions and memberships under the existing entity and time bounds. The typed projection exposes allowlisted verdicts, sources, Case creation methods, counts, scores and UUID-shaped revision identifiers in protected context. Model and arbitrary prose literals stay outside that projection. Stored free text remains untrusted and the existing privacy boundary applies to remote LLM egress. Standard and Deep Case planner output default to 1,024 tokens.

```mermaid
flowchart LR
  Scope[Verified workspace and scope] --> Tool[Resolve, traverse, query or search]
  Tool --> Fence[Transport and tool limits]
  Fence --> Pack[Deduplicate and trim typed evidence]
  Pack --> Budget[Reserve assessment budget]
  Budget --> DLP[Protect remote LLM input]
  DLP --> Assessment[Attributed historical assessment]
  Assessment --> Validate[Validate cited evidence]
  Validate --> Output[Authorized output]
```

Pending or quarantined parts limit coverage. Neighbor, context, and search observations can cross parts that materialized at different times. Recon marks observed membership as an unverified graph slice even when all delivery receipts are bound. A prior verdict remains an attributed claim. Historical query filters reuse the native time and evidence APIs. Exact point-in-time Case deletion, multipart convergence and end-to-end as-of retrieval against persisted derived records remain acceptance checks. No model was invoked for this qualification.

## Activation and roles

Apply SOC migration 098 in rehearsal before replacing the API because the coverage query reads the additive table. This migration makes no historical deliveries. Refresh the API, Agents and Web images. Recreate sync and reconcile using the new API image and update the TKG application from the paired revision. TKG adds no migration or ontology entries. Preserve the existing broker, storage, ingest, fusion, correlation, connectors, privacy, realtime and TKG model services and existing mounts. Use the established `aisoc-demo` overlay chain and private runtime overlay. The three new settings are interpolated by `infra/compose/tkg-network.override.yml`.

| Control | Default | Owner and behavior |
| --- | --- | --- |
| `workspace_tkg_bindings.derived_knowledge` | `false` | Database administrator enables capture for an approved source binding. Submission also requires it. |
| `AISOC_TKG_WORKER_DERIVED_ENABLED` | `false` | TKG sync adds derived records to its existing rate and attempt limits. |
| `AISOC_TKG_RECONCILE_DERIVED_ENABLED` | `false` | TKG reconcile uses its existing bounded batches and can finish previously admitted work while capture is paused if the binding remains enabled. |
| `AISOC_TKG_RECON_DERIVED_CONTEXT_ENABLED` | `false` | Agents admit typed derived context and signed Case-root resolution inside existing Recon and privacy controls. |

Existing worker names are `AISOC_TKG_WORKER_RATE`, `AISOC_TKG_WORKER_MAX_ATTEMPTS`, `AISOC_TKG_WORKER_LEASE_SECONDS`, `AISOC_TKG_RECONCILE_INTERVAL_SECONDS`, `AISOC_TKG_RECONCILE_BATCH_SIZE`, and `AISOC_TKG_RECONCILE_CONCURRENCY`. Preserve unrelated settings in the [existing operator guide](SERVER55_TKG_QUALIFICATION.md). No extra credential or source is needed for a compatible active binding that already maps a durable Splunk connector into a Statements KB with separate scoped ingest, reader and receipt credentials. Enable Alert delivery for member dependencies and verify the prior Alert receipts for the pilot.

Check role access under actual writer logins during rehearsal. The [idempotent role script](../../services/api/scripts/provision_tkg_derived_roles.sql) runs as the schema owner after migrations 094, 095 and 098. It supports existing `aisoc_tkg_worker` and `aisoc_tkg_sync` logins and rejects ownership, application-role inheritance and RLS bypass. The reconciler defaults to `aisoc_tkg_reconcile`. If both conventional sync names exist, an explicit selection is required. Apply it twice on an isolated restored database to verify repeatability. It grants no credential access and updates no data.

Resolve the actual login names from the approved connection configuration without printing passwords or DSNs. After restore, connect with each configured login and check `SELECT current_user, session_user;`. Compare these names to the deployment inventory before granting access. Run the role script as the schema owner from the repository root. The command below uses the legacy worker name as an example.

```sh
psql -X -v ON_ERROR_STOP=1 \
  -c "SET aisoc.tkg_sync_role = 'aisoc_tkg_worker'; SET aisoc.tkg_reconcile_role = 'aisoc_tkg_reconcile';" \
  -f services/api/scripts/provision_tkg_derived_roles.sql
```

Use the same discovered role names on repeated runs. A planned identity migration requires a separate review of grants on the previously authorized role.

| Identity | Rehearsal permissions and exercises |
| --- | --- |
| API and Case writers | Use `aisoc_app` or an equivalent writer role. Check existing source-table reads, binding SELECT with RLS, and migration 098 column grants for derived INSERT and SELECT. Create and extend a synthetic Case and transfer an Alert. Commit and roll back separate transactions. |
| Agents ledger and promoter | Confirm the actual production login's reads of `investigation_runs`, `alerts` and `aisoc_cases` and the same outbox grants. Persist a legacy verdict and zero confidence. Capture with the feature off and confirm a normal commit with no new delivery. |
| API and Recon readers | Set `app.current_tenant_id` with `set_config(..., true)` inside the transaction. Query the owned Case and derive coverage. Attempt a second tenant's Case and verify no data. Check that the connection pool clears local tenant state after commit and rollback. |
| Sync | Run a bounded claim, lease, fenced acknowledgement and failure cycle for each kind. Its role reads frozen delivery content. It uses the existing scoped ingest token. |
| Reconcile | Run a fenced poll with the existing receipt PAT. Confirm access to status columns and deny SELECT on snapshots, frozen payloads and the source Alert table. |
| Dependency repair operator | Grant EXECUTE on `tkg_repair_derived_alert(uuid,uuid,uuid)` only to the authorized operator for the rehearsal. The invoker needs scoped binding, derived and Alert reads and existing Alert-outbox INSERT rights. |

Rehearse simultaneous extension and transfer in two real PostgreSQL sessions using READ COMMITTED. Check final membership, exact part counts, one revision for duplicate callbacks, rollback and original tenant context restoration. The workspace advisory lock serializes derived Case snapshots for that workspace. It does not serialize upstream Case writes or resolve pre-existing row-lock conflicts. Measure lock waits during the pilot. The in-memory test uses a single connection and does not establish concurrent locking behavior.

## Dependency and revision recovery

The coverage API shows delivery state and blocker counts by kind. Inspect a single owned record with `tkg_derived_delivery_blockers(workspace, delivery)` inside its tenant transaction. A bound Alert satisfies the dependency. Pending Alerts wait for normal delivery or reconciliation. A missing, still-authorized Alert can be repaired one at a time by the operator under an explicitly scoped transaction.

```sql
BEGIN;
SELECT set_config('app.current_tenant_id', :'workspace_id', true);
SELECT reason FROM tkg_derived_delivery_blockers(:'workspace_id', :'delivery_id');
SELECT tkg_repair_derived_alert(:'workspace_id', :'delivery_id', :'alert_id');
COMMIT;
```

The repair uses the existing Alert enqueue function, requires active Alert and derived binding policy, verifies the Alert's workspace and connector, and leaves any existing Alert delivery in place. Confirm the new receipt binds before expecting derived submission. For a disabled or unavailable source, correct the configuration or scoped credential first. For a terminal Alert dependency, review the original receipt and keep the quarantined row intact.

For a blocked Case revision, first inspect the earliest unresolved predecessor and its receipt. Poll pending receipts normally. For a recoverable TKG job, an authorized KB administrator can repair the underlying dependency and use the existing receipt retry endpoint. Poll the original receipt afterward. A locally quarantined record with a proven recoverable or bound remote receipt can be returned to the reconcile lane by an approved administrator using the matching tenant, delivery and receipt IDs and an incremented fence. A pre-admission failure is eligible for controlled replay only after confirming there is no accepted receipt, stopping and draining sync leases, correcting the environmental cause, and verifying the original frozen hash. Use the original payload and source identity. Terminal remote quarantines require separate adjudication. Later revisions remain blocked. Only the local oversize sentinel with no receipt is excluded from predecessor ordering.

## Rollout and rollback

```mermaid
flowchart TD
  A[Review paired SHAs and audit Server 55] --> B[Back up private configuration and data]
  B --> C[Rehearse additive migration and permission checks]
  C --> D[Release TKG and verify existing Statements source]
  D --> E[Apply SOC 098 and roll API Agents and Web]
  E --> F[Recreate sync and reconcile from the shared image]
  F --> G[Verify effective flags and enable one binding]
  G --> H[Qualify decision and Case receipts and graph history]
  H --> I[Enable signed derived Recon context]
  G --> R[Pause capture and submission if pilot fails]
  H --> R
  I --> R
  R --> S[Disable derived Recon and allow authorized pending receipts to drain]
  S --> T[Restore reviewed prior images while retaining additive tables and receipts]
```

Rehearse concurrency and rollback under the actual PostgreSQL roles, verify per-part history and evidence in the Statements graph, run an authorized protected Recon assessment, and monitor queue latency and failure counts before expanding scope. Keep operational volumes and secrets in place. Schedule any historical backfill separately with explicit authorization, a manifest, scope caps and idempotency proof.

## Local evidence

The focused tests exercise SOC runtime, frozen replay, real in-process profile normalization, browser accessibility, TypeScript and static Compose. The release workflow also runs `tests/test_tkg_derived_postgres.mjs` against in-memory PostgreSQL WASM with synthetic tables. It applies the real 094, 095 and 098 migrations and checks effective worker boundaries, recovery, deferred capture, rollback and multipart coverage. The rehearsal also runs the actual Case and Alert coverage queries, Recon seed and revision reads, and the worker claims under restricted roles. The restored production schema and roles, multi-session locking, persisted graph visibility, mixed-version rollout and model-backed Recon remain separate deployment acceptance work.
