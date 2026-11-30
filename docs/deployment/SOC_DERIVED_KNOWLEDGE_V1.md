# SOC derived knowledge in Soorin TKG

The paired feature branches add durable Auto-triage decisions and committed Case membership to the existing curated Splunk integration. Existing Alert ingestion, workspace bindings, credentials, ontology, and native receipt lifecycle continue to apply. Live graph materialization and historical acceptance are separate release gates.

## Source of truth and delivery

| Record | Authoritative source | Identity and lifecycle |
| --- | --- | --- |
| Alert | Committed SOC Alert row | Existing `agentic-soc.splunk-curated.v1` profile and `tkg_alert_deliveries` |
| Auto-triage decision | Committed `triage_verdict` event associated with a durable run and its Alert | The ledger event UUID is the decision identity. Retries use the same frozen bytes. A later durable decision has its own ID. |
| Case | Committed `aisoc_cases` state and tenant-owned `alerts.case_id` links | The Case UUID is the entity identity. A revision UUID and observation time identify a snapshot. Stable per-source part IDs permit replacement of membership. |

`098_tkg_derived_knowledge.sql` installs invoker triggers for case creation and updates from the API, case promoter, correlation-related linkers and incident campaign paths that write the canonical rows. The Case trigger reads the final state of each committed transaction. It uses `aisoc_cases.alert_ids` only where the Alert has no canonical `case_id`. Evaluation or signed investigation scope never contributes members. The owning connector binding receives its members. An unbound connector or disabled binding leaves that portion outside TKG coverage. Cases with no eligible member have no initial TKG route.

The projection includes the triage taxonomy `true_positive`, `benign_true_positive`, `false_positive`, `needs_review`, and `benign`, plus the source-reported 0–1 score and the decision source. The ledger preserves the original verdict and records the result of the shared normalization layer for projection. Labels outside these five after normalization fall outside the V1 profile. The ledger records a model version when the LLM tier reports a single actual model. Rationale, findings and Case text are bounded and filtered. Raw telemetry, prompts, proposed actions and cost ledger details stay in SOC. Review, supersession and explicit evidence links can be represented by the TKG profile when authoritatively supplied. The current producer does not infer them from a later automated run. The Case writer projects canonical metadata and membership. Optional campaign, correlation, incident and evidence metadata remain outside this projection.

Case records use up to 64 Alert identifiers per part and 4,096 per binding. Shrinkage emits empty tail parts to retire old memberships. A revision above the limit records `case_member_limit_exceeded` and stays visible as incomplete coverage. Submission waits for existing bound Alert receipts and previous bound revisions of the same Case and binding. Part submissions are independent. Native timestamp and evidence fields make stored observations attributable. Atomic graph visibility across parts, merged history across connector bindings, removal of a deleted Case root and deletion of legacy-array-only links require further qualification or support.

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

Use the Case TKG tab or `GET /api/v1/cases/{case_id}/tkg-coverage` to inspect Alert coverage and optional derived counts. Decision counts are bounded to Case membership and Case counts apply to the latest known revision for each binding. A submitted receipt may still await materialization. The existing metrics remain compatible. `aisoc_tkg_record_transitions_total` adds the fixed record kinds `alert`, `triage_decision` and `case_record` with phase and bounded outcome labels. Do not replay existing HTTP 422 quarantines without separately confirming their causes.

## Recon

The existing read-only tools keep their workspace signing, source restrictions and transport budgets. The approved `resolve_entity` Case root comes from the signed Case scope and resolves only in bindings where every part of the latest Case revision is bound. Alert roots retain their existing lookup behavior. Neighbor traversal and graph query can surface decisions and memberships under the existing entity and time bounds. The typed projection exposes allowlisted verdicts, counts and scores in protected context. Stored free text remains untrusted and the existing privacy boundary applies to remote LLM egress. Standard and Deep Case planner output default to 1,024 tokens.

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

Pending or quarantined parts limit coverage. A resolved root alone establishes neither complete Case membership nor a verified classification. Historical query filters reuse the native time and evidence APIs. Exact point-in-time Case deletion, multipart convergence and end-to-end as-of retrieval against persisted derived records remain acceptance checks. No model was invoked for this qualification.

## Activation and roles

Apply SOC migration 098 in rehearsal before replacing the API because the coverage query reads the additive table. This migration makes no historical deliveries. Refresh the API, Agents and Web images. Recreate sync and reconcile using the new API image and update the TKG application from the paired revision. TKG adds no migration or ontology entries. Preserve the existing broker, storage, ingest, fusion, correlation, connectors, privacy, realtime and TKG model services and existing mounts. Use the established `aisoc-demo` overlay chain and private runtime overlay. The three new settings are interpolated by `infra/compose/tkg-network.override.yml`.

| Control | Default | Owner and behavior |
| --- | --- | --- |
| `workspace_tkg_bindings.derived_knowledge` | `false` | Database administrator enables capture for an approved source binding. Submission also requires it. |
| `AISOC_TKG_WORKER_DERIVED_ENABLED` | `false` | TKG sync adds derived records to its existing rate and attempt limits. |
| `AISOC_TKG_RECONCILE_DERIVED_ENABLED` | `false` | TKG reconcile uses its existing bounded batches and can finish previously admitted work while capture is paused if the binding remains enabled. |
| `AISOC_TKG_RECON_DERIVED_CONTEXT_ENABLED` | `false` | Agents admit typed derived context and signed Case-root resolution inside existing Recon and privacy controls. |

Existing worker names are `AISOC_TKG_WORKER_RATE`, `AISOC_TKG_WORKER_MAX_ATTEMPTS`, `AISOC_TKG_WORKER_LEASE_SECONDS`, `AISOC_TKG_RECONCILE_INTERVAL_SECONDS`, `AISOC_TKG_RECONCILE_BATCH_SIZE`, and `AISOC_TKG_RECONCILE_CONCURRENCY`. Preserve unrelated settings in the [existing operator guide](SERVER55_TKG_QUALIFICATION.md). No extra credential or source is needed for a compatible active binding that already maps a durable Splunk connector into a Statements KB with separate scoped ingest, reader and receipt credentials. Enable Alert delivery for member dependencies and verify the prior Alert receipts for the pilot.

Check role access under actual writer logins during rehearsal. Migration 098 grants scoped SELECT and INSERT to `aisoc_app`. Any separately provisioned writer needs equivalent scoped permissions on the derived table and reads of the canonical source tables. The existing sync role requires a policy for selecting, locking and updating the derived rows, plus read access to the binding flag and Alert dependencies. Agents and API use tenant-scoped reads for coverage. Extend the existing [dedicated reconciler grants](SERVER55_TKG_QUALIFICATION.md#reconciler-database-role) with the following example for an existing dedicated login.

```sql
GRANT SELECT (id, tenant_id, binding_id, record_kind, state, receipt_id, receipt_status,
              receipt_delivery_state, receipt_accepted_at, created_at,
              reconcile_after, reconcile_fence, reconcile_failures)
  ON tkg_knowledge_deliveries TO aisoc_tkg_reconcile;
GRANT UPDATE (state, receipt_status, receipt_delivery_state, updated_at,
              error_code, reconcile_after, reconcile_fence, reconcile_failures)
  ON tkg_knowledge_deliveries TO aisoc_tkg_reconcile;
CREATE POLICY tkg_reconcile_derived ON tkg_knowledge_deliveries
  FOR ALL TO aisoc_tkg_reconcile
  USING (receipt_id IS NOT NULL AND state IN ('pending_materialization','bound','quarantined'))
  WITH CHECK (receipt_id IS NOT NULL AND state IN ('pending_materialization','bound','quarantined'));
```

Verify that the receipt login cannot read snapshots or frozen payloads. Keep all three credential classes separate. Validate both successful access and cross-tenant denial before enabling remote delivery.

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

The focused tests exercise SOC runtime, frozen request replay, both real in-process Python profile normalizers, browser accessibility, TypeScript and synthetic Compose configuration. PostgreSQL syntax parsing covers the DDL and PL/pgSQL bodies. Database triggers, real receipt materialization, mixed-version rollout and model-backed Recon remain deployment acceptance work.
