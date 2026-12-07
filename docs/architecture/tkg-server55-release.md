# Coordinated Server 55 TKG release procedure

Use this procedure only after a separate production build and deployment authorization. Record the approved exact Main revisions, image IDs and digests before touching the deployment. Compare the deployed revisions and migration ledgers with the approved pair. Verify the actual service topology and volumes on the server.

## A. Inventory and preflight

Inventory the Docker context, projects, image labels, PostgreSQL versions and extensions, pending migrations, volume IDs, pinned model artifacts, network membership, roles and reader expiry. Keep `aisoc-tkg` and `aisoc-privacy` separate. Record feature flag states and mapping counts without recording reader contents, origin credentials or serialized security records. Compare connector bindings, outbox states and Case/Triage coverage before and after the change.

Run the aggregate SQL below in `psql` using a separately approved read-only SOC connection. Set its database name and credentials through the normal protected operator configuration. The preflight covers a deployment with migrations 094–098 applied. If a listed table is absent, record its absence and inspect the actual migration ledger before repeating the dependent query. The statements emit counts and metadata only.

```sql
\set ON_ERROR_STOP 1
BEGIN READ ONLY;
SET LOCAL statement_timeout = '10s';
SHOW server_version;
SELECT extname, extversion FROM pg_extension ORDER BY extname;
SELECT name FROM aisoc_schema_migrations
  WHERE name BETWEEN '077_' AND '101_' ORDER BY name;
SELECT data_type FROM information_schema.columns
  WHERE table_schema = 'public' AND table_name = 'investigation_runs' AND column_name = 'case_id';
SELECT count(*) FILTER (WHERE case_id IS NULL) AS null_case_ids,
       count(*) FILTER (WHERE case_id IS NOT NULL AND case_id::text !~*
         '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') AS legacy_case_ids
  FROM investigation_runs;
SELECT count(*) FILTER (WHERE a.case_id IS NOT NULL) AS linked_alerts,
       count(*) FILTER (WHERE a.case_id IS NOT NULL AND c.id IS NULL) AS unresolved_case_links
  FROM alerts a LEFT JOIN aisoc_cases c ON c.id = a.case_id AND c.tenant_id = a.tenant_id;
SELECT enabled, auto_ingest, derived_knowledge, count(*) FROM workspace_tkg_bindings GROUP BY 1, 2, 3;
SELECT rolname, rolbypassrls FROM pg_roles WHERE rolname IN
  ('aisoc_app', 'aisoc_tkg_sync', 'aisoc_tkg_worker', 'aisoc_tkg_reconcile') ORDER BY rolname;
SELECT lane, state, receipt_status, count(*) AS deliveries,
       max(now() - created_at) FILTER (WHERE state NOT IN ('bound','quarantined')) AS oldest_pending,
       count(*) FILTER (WHERE state = 'submitting' AND next_attempt < now()) AS expired_leases,
       count(*) FILTER (WHERE state = 'quarantined' OR error_code = 'attempts_exhausted') AS quarantined_or_exhausted
  FROM (
    SELECT 'Alert' AS lane, state, receipt_status, created_at, next_attempt, error_code FROM tkg_alert_deliveries
    UNION ALL
    SELECT record_kind, state, receipt_status, created_at, next_attempt, error_code FROM tkg_knowledge_deliveries
  ) AS outbox GROUP BY 1, 2, 3 ORDER BY 1, 2, 3;
COMMIT;
```

On the TKG database, compare the SQLx ledger and its checksums and verify the migration and runtime roles. Use protected inventories and aggregate comparisons for KBs, identity registries, documents, preserved facts and receipts. Check source and binding ownership separately for CAO and Demo. Keep backup verification and isolated restore results with the release record.

## B. Recovery preparation

Pause SOC and TKG writers in the approved window. Allow active outbox leases to settle and inventory pending work. Back up both PostgreSQL databases, the TKG app data, resource manifests, configuration and matching encryption/signing keys. Verify backup digests and rehearse a restore in separate infrastructure. Preserve the existing PostgreSQL volumes, TKG app data, model caches, Redis, Kafka and ZooKeeper. Do not remove pending deliveries or re-enqueue historical Alerts as part of this release.

## C. Upgrade TKG first

Use the canonical TKG change procedure with `SOORIN_VOLUME_MODE=preserve` and explicit inventoried volumes. The polish change adds no native TKG schema or core change. Qualify or rebuild the pinned TKG app as required by the deployed revision gap. Reuse matching model image and cache digests. Check API and worker health, current and historical graphs, exact names and scope isolation, scoped reader behavior, and representative bound receipts and document versions before changing SOC.

## D. Upgrade SOC

Build the approved SOC API and web revisions and recreate only the compatible workers that share the changed API artifact. Keep writers paused until all participating images understand the migration. Apply missing SOC migrations through 101 via the established runner with `AISOC_MIGRATIONS_REQUIRED=1` and `AISOC_MIGRATIONS_STRICT=1`. After migration 101 and before restarting either delivery worker, the schema owner must re-run `services/api/scripts/provision_tkg_derived_roles.sql` using the existing explicitly selected runtime roles. Verify sync has column-level UPDATE on `workspace_tkg_bindings.normalizer_retry_after` and both delivery tables’ `normalizer_deferrals`, but not on binding identity or enablement; verify the reconciler does not receive these grants. Do not start workers if provisioning or these checks fail. Recovery remains an explicit separately authorized operator action; do not apply historical recovery until its receipt lookup and operator permissions have been qualified. Migration 099 supports both VARCHAR and UUID `investigation_runs.case_id` with no historical backfill. Migration 100 marks new automatic snapshots only. Ledger entries, stored bytes, receipt identities and previous snapshots are retained. Run the aggregate preflight again after migrations and validate the expected delivery role grants.

## E. Activate controlled scopes

Use the existing TKG network overlay and the private reader mounts. Verify selected binding IDs, their current KBs and separate CAO/Demo credentials. Enable `AISOC_TKG_GRAPH_ENABLED` for the release configuration with proofs disabled first. Check authorized workspace selection and cross-workspace rejection. Enable `AISOC_TKG_GRAPH_PROOFS_ENABLED` only after successful cross-KB evidence and proof tests. Activate ingestion, derived delivery and reconciliation with their existing separately scoped flags and credentials. Confirm the graph browser has no TKG origin or credential.

## F. Product acceptance

Exercise SOC sign-in and workspace switching, binding rotation or revocation in approved synthetic fixtures, date-based search and graph navigation, live update, both time axes, light and dark themes, keyboard controls, ordered evidence and Case/Triage revision delivery. Check historical Recon, DLP network separation, preserved data counts, exact receipt reconciliation and a controlled replay. A receipt must refer to the approved materialized document version. Observe queue age and failures through the agreed monitoring window before broad activation.

## G. Rollback

If an acceptance gate fails, disable affected feature flags and pause writers. Keep receipts, queued snapshots and frozen payloads intact. Check prior image compatibility with migrations 099 and 100 before reverting any worker. For example, an older worker would apply the legacy projection to a versioned pending snapshot that has no frozen payload yet. A compatible runtime must drain those rows, or the coordinated restore procedure must account for them. Reconciliation must keep polling existing accepted receipts. Restore matched backups only under the approved recovery plan and verify the recovery point, both KBs and all selected scopes before reopening ingestion.

### Projection V3 upgrade

Migration 103 selects V3 for newly enqueued automatic alerts. V3 retains the original reviewed source fields ahead of the curated mirror and keeps observed, source and destination host roles separate. Generic host and risk object columns do not establish an endpoint role. Explicit backfill retains its historical behavior. Previously frozen bytes, receipt identities and checksums are preserved.

Pause submission while migrating and replacing workers. A retained worker understands versions 1 and 2 only. Before rolling a worker back, stop the new producer and drain or hold every unfrozen V3 row. Preserve the migration ledger and data.

### Historical 500 and 422 delivery diagnostics

Run the existing recovery CLI with explicit workspace, binding and delivery IDs. Add `--diagnose` for read-only correlation. The report records SOC delivery state, projection version, frozen hash and allowlisted TKG receipt status. It checks the receipt with the diagnostics credential. When there is no local receipt, the immutable bytes are sent to the authenticated read-only Preview with receipt lookup. The response is scoped to the bound source. An absent receipt only describes the current receiver. For a confirmed receipt, the TKG administrator can use the existing receipt diagnostics endpoint to check document version, readiness and job failure code.

```bash
python -m app.services.tkg.recovery --diagnose --workspace "$WORKSPACE_ID" \
  --binding "$BINDING_ID" --delivery "$DELIVERY_ID"
```

Retain the diagnosis per delivery. For confirmed historical Preview outages, use the existing dry-run and then explicitly approved apply workflow. For an existing accepted receipt, confirm reconciliation. For 422, inspect the sanitized class and route and reproduce with a fixture before considering a corrected, separately versioned revision. Preserve the original frozen bytes and exclude 422 from the HTTP 500 recovery selection. Preserve 382 historical bound deliveries. The 49 reported failures are a historical inventory and each cause still needs evidence.

### Content identity rollout

Migration 104 adds prospective observation metadata. Apply it before enabling `AISOC_ALERT_CONTENT_DEDUP_MODE` on Fusion. The default `off` retains legacy behavior. In `shadow`, new eligible legacy alert rows keep a candidate digest. Run `scripts/ops/audit_alert_content_shadow.sql` with an explicitly authorized workspace and connector, then examine representative duplicate and false-merge candidates. The audit covers the last 30 days of captured candidate rows and does not infer a fingerprint for older rows.

`enforce` applies to eligible connector-normalized Splunk observations with an authoritative connector, schema, detection rule, attributable evidence and a source event identifier or source clock. The versioned digest retains directional entities, content, schema and nested evidence timestamps and hashes. Known transport fields are ignored at their explicit paths. A different digest creates a separate alert. Independent observations of the same digest are kept as occurrences in the canonical row's transaction. Replays of the same occurrence do not increment its count. The first occurrence is eligible for Auto-triage publication again after interrupted Kafka delivery. Agents serializes the run and checks the existing durable verdict before any repeat model invocation. The TKG alert insert trigger runs once per canonical row. The TKG source receipt preserves its pending, bound or quarantined state on exact replay.

Roll out Fusion and Agents together once 104 has been applied. Observe the legacy comparison in shadow before separately approving enforce mode. The fused topic is keyed by canonical alert ID. Fusion waits for the broker acknowledgement and commits only the successful source partition offset. In enforce mode this path leaves legacy inline correlation to the downstream correlation service. Provider outcomes lost before verdict persistence remain ambiguous. The Case handoff after completed verdict persistence and TKG propagation of later occurrence detail still require separate qualification.

Return Fusion to shadow or off to disable enforcement. Preserve rows, occurrences and frozen deliveries already emitted. During a mixed-mode rollback, the historical fingerprint may differ from the enforced content fingerprint. Avoid replaying an unverified historical Kafka range across that boundary.
