# Graph Explorer V1

Intelligence → Graph Explorer uses the existing SOC login and signed workspace selection. The browser sends read requests to the SOC origin. The SOC API validates the current membership, requires `alerts:read` and resolves the graph binding server-side. The TKG origin, KB and reader credentials come from deployment and database configuration. Direct TKG Graph access still supports the native TKG user session.

```mermaid
flowchart LR
    Browser[Graph Explorer] --> SOC[SOC API]
    SOC --> Membership[Workspace membership and RBAC]
    SOC --> Binding[Trusted graph binding]
    SOC --> TKG[TKG scoped Graph REST]
    TKG --> Store[(TKG PostgreSQL)]
```

```mermaid
sequenceDiagram
    Browser->>SOC: Sign in and select workspace
    SOC-->>Browser: Workspace-scoped SOC session
    Browser->>SOC: GET graph overview
    SOC->>TKG: GET bound KB overview with read PAT
    TKG-->>SOC: Authorized overview
    SOC-->>Browser: Graph response
```

## Workspace graph binding

Enable the gateway with `AISOC_TKG_GRAPH_ENABLED=true`. The current workspace comes from the signed session and active membership. A supplied workspace header must match that session. An enabled binding can be chosen automatically when every enabled row has the same TKG instance and KB. Otherwise set `AISOC_TKG_GRAPH_BINDINGS` to a JSON object mapping the SOC workspace UUID to the approved existing binding UUID. Disabled explicit selections and missing rows fail closed. These rules reuse `workspace_tkg_bindings` and add no database migration.

```mermaid
flowchart TD
    Workspace[Authorized workspace] --> Rows[Read this workspace's binding rows]
    Rows --> Selected{Explicit selection?}
    Selected -->|Yes| Exact[Require selected row and enabled state]
    Selected -->|No| Unique[Require one unique enabled instance and KB]
    Exact --> Reader[Read credential for selected row]
    Unique --> Reader
```

```mermaid
sequenceDiagram
    Browser->>SOC: Select Demo workspace
    SOC-->>Browser: Demo session after membership check
    Note over Browser: Abort old reads and remount the graph cache
    Browser->>SOC: Request Demo graph binding
    SOC-->>Browser: Demo graph metadata
```

## API contract V2

Use the application's same-origin `/api/v1/tkg` prefix. Send the existing SOC bearer session and optionally `X-Tenant-Id` for the signed selected workspace. Browser requests have a workspace header for stale-request detection. All operations below use GET and return `Cache-Control: private, no-store`. Successful graph responses preserve the upstream keys and fields. `binding` reports the status independently of the data routes.

| Gateway suffix | Query parameters | Response |
| --- | --- | --- |
| `/binding` | None | `enabled`, `state`, `workspace_id`, optional `knowledge_base` with `id` and `name`, `access`, `refresh_seconds` |
| `/kb` | None | TKG KB metadata including `id`, `name`, and `my_role` |
| `/ontology` | None | `entity_types`, `relation_types` |
| `/graph/overview` | `limit` 10–1000, default 150. Optional `at`, `as_of` | `nodes`, `edges`, `total_nodes`, `total_edges` |
| `/graph/neighborhood` | Required entity UUID in `entity`. `hops` 1–2, default 2. Optional `at`, `as_of` | `nodes`, `edges`. At most 300 nodes |
| `/entities` | `q` up to 512 characters, `limit` 1–100 with default 10, `offset` 0–1,000,000 with default 0, optional `as_of` | `entities`, `total` |
| `/entities/{entity_id}` | Optional `as_of` | `entity`, `facts`, `names`, `derived`, `blocked`, `same_name` |
| `/entities/{entity_id}/history` | `page` 0–1,000,000 with default 0, `per` 1–200 with default 30 | `events`, `total` |
| `/facts/{fact_id}/evidence` | None | `evidence`, including document version and stale markers |
| `/derived/{derived_id}/proof` | None | `proof` with a derived fact and ordered premises, or null |
| `/violations/{violation_id}/proof` | None | `steps` or null |

Entity and fact identifiers are UUIDs. Graph nodes have a label, category, color, shape and degree. Edges have source and target UUIDs, directed predicate, optional label, derived and contested markers, and effective bounds. A valid-time `at` query selects the world state. Knowledge-time `as_of` selects the record snapshot. Date-only ISO values and RFC3339 timestamps with an offset are supported. Offset pages assume the data within that snapshot stays stable.

A SOC session error remains HTTP 401. Invalid or unauthorized workspace access returns 403. A stale browser workspace header is rejected before resolving a binding. Invalid queries return 422 and binding ambiguity returns 409. TKG credential failures return a safe 503 code to keep the valid SOC session usable. Service failures return 502 or 504. Pool or upstream pressure may return 429. Evidence and proof require `AISOC_TKG_GRAPH_PROOFS_ENABLED=true`. Enable after successful isolation qualification.

## Browser behavior

Cytoscape renders bounded directed graphs with stable UUIDs. The inspector shows selected entities, links, facts and recorded history. Entity search spans the whole KB, preserves exact names and provides offset paging. The overview keeps server totals separate from rendered counts. Colors and shapes follow the ontology. An accessible entity list provides an alternative to selecting from the canvas.

The current graph polls at `AISOC_TKG_GRAPH_REFRESH_SECONDS`, normally 20 seconds. Polling pauses while hidden or pinned to a historical snapshot. Manual refresh and retry remain available. Within the same view, revalidation updates graph elements while holding zoom, pan and current selection. The browser clears its graph state when switching workspaces. Live evidence, proof and the full history are available in the current knowledge view.

```mermaid
flowchart LR
    Alert[Alert or derived record] --> Queue[Scoped ingestion queue]
    Queue --> Materialize[TKG materialization]
    Materialize --> Bound[Bound receipt]
    Materialize --> Poll[Next visible graph refresh]
    Poll --> Browser[Updated graph]
```

## Transport and credentials

The bounded gateway client reads only a fixed set of GET routes. It reuses connections, checks the upstream identity, blocks redirects, enforces an overall request deadline and discards upstream cookies. Each read reloads the reader secret at `reader/<workspace UUID>/<binding UUID>`. Reader, ingestion and diagnostics files remain independent. Rotate a reader by replacing that file atomically and revoking the old TKG PAT after verification.

```mermaid
flowchart LR
    SOCSession[SOC browser session] --> Gateway[Graph Gateway]
    Reader[KB-scoped reader file] --> Gateway
    ReconReader[Approved history reader] --> Recon[Historical Recon]
    IngestCred[Source ingestion credential] --> Writer[Alert and derived workers]
    ReceiptCred[Receipt credential] --> Reconcile[Reconciliation]
    Gateway --> Graph[TKG Graph reads]
    Writer --> Intake[TKG ingestion]
    Reconcile --> Receipts[TKG receipt status]
```

## Quick reference for synthetic QA

Enter the SOC origin and the workspace UUID in a private shell. Login and workspace selection require only SOC credentials. The example uses request bodies from stdin so the password stays out of the curl argument list. Run these commands on a trusted host over HTTPS. Local loopback tests may use HTTP.

```bash
read -r SOC_BASE
read -r SOC_EMAIL
read -rs SOC_PASSWORD
printf '\n'
SOC_LOGIN=$(printf '%s' "$SOC_PASSWORD" | jq -Rs --arg email "$SOC_EMAIL" '{email:$email,password:.}' |
  curl -fsS "$SOC_BASE/api/v1/auth/login" -H 'Content-Type: application/json' --data-binary @- | jq -r .access_token)
unset SOC_PASSWORD

select_workspace() {
  SOC_ACCESS=$(jq -n --arg workspace "$WORKSPACE" '{tenant_id:$workspace}' |
    curl -fsS "$SOC_BASE/api/v1/auth/select-workspace" --header @<(printf "Authorization: Bearer %s\n" "$SOC_LOGIN") \
      -H 'Content-Type: application/json' --data-binary @- | jq -r .access_token)
}
graph() {
  curl -fsS "$SOC_BASE/api/v1/tkg$1" --header @<(printf "Authorization: Bearer %s\n" "$SOC_ACCESS") -H "X-Tenant-Id: $WORKSPACE"
}
read -r WORKSPACE
select_workspace
graph '/binding'
graph '/kb'
graph '/ontology'
graph '/graph/overview?limit=150'
graph '/entities?q=synthetic&limit=20&offset=0'
read -r ENTITY
graph "/graph/neighborhood?entity=$ENTITY&hops=1"
graph "/entities/$ENTITY"
graph "/entities/$ENTITY/history?page=0&per=30"
graph '/graph/overview?at=2026-11-30&as_of=2026-12-01'
read -r FACT
graph "/facts/$FACT/evidence"
read -r DERIVED
graph "/derived/$DERIVED/proof"
read -r VIOLATION
graph "/violations/$VIOLATION/proof"
read -r WORKSPACE
select_workspace
graph '/binding'
unset SOC_LOGIN SOC_ACCESS
```

## Future Server 55 rollout

Qualify the pinned TKG candidate first. Verify matched PostgreSQL and application backups and restore them in an isolated rehearsal. Retain the previous images and environment for rollback. Rebuild TKG app, SOC API and SOC web for their exact source revisions. Reuse compatible CPU model images and read-only caches. Keep both stores’ existing volumes and the TKG service alias on `aisoc-tkg`. Leave `aisoc-privacy` with the privacy gateway. Verify the migration ledgers and use `SOORIN_VOLUME_MODE=preserve`. Enable the SOC Graph Gateway once scoped reads succeed in both KBs. Rerun existing coverage, receipt reconciliation and Historical Recon before enabling evidence and proof. Reverting the app images and feature flags uses the retained state.

```mermaid
flowchart LR
    Web[SOC Web] --> API[SOC API]
    API -->|aisoc-tkg| TKG[TKG app]
    API --> SOCDB[(SOC database)]
    TKG --> TKGDB[(TKG database)]
    TKG --> Models[Private model workers]
    API -->|aisoc-privacy| Privacy[Privacy gateway]
```
