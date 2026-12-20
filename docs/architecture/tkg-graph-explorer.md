# Graph Explorer V1

Intelligence → Graph Explorer uses the existing SOC login and signed workspace selection. The browser sends read requests to the SOC origin. The SOC API validates the current membership, requires `alerts:read` and resolves the graph binding server-side. The TKG origin, KB and reader credentials come from deployment and database configuration. Direct TKG Graph access still supports the native TKG user session.

See the [frontend handoff](tkg-graph-frontend-handoff.md), [curl quick reference](tkg-graph-curl.md), and [contract change summary](tkg-graph-contract-changes.md).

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

With `SOC_TKG_OVERLAY=on` or `private-ca`, the Compose overlay forwards all four Graph Gateway settings to the API service. Keep the gateway and proofs disabled until each activation check passes. The web service uses the existing same-origin SOC API configuration.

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

Use the application's same-origin `/api/v1/tkg` prefix. Send the existing SOC bearer session and optionally `X-Tenant-Id` for the signed selected workspace. Browser requests have a workspace header for stale-request detection. All operations below use GET and return `Cache-Control: private, no-store`. Validated responses project the documented public fields. The [nested models](../../services/api/app/services/tkg/graph_contract.py) are authoritative; nonproduction environments also expose `/api/openapi.json`. The optional `X-Graph-Binding` header binds reads to the current opaque generation and returns `409 binding_changed` on mismatch. `binding` reports the status independently of the data routes.

| Gateway suffix | Query parameters | Response |
| --- | --- | --- |
| `/binding` | None | `enabled`, `state`, `workspace_id`, optional `knowledge_base` with `id` and `name`, `access`, `refresh_seconds`, nullable `binding_generation` |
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

Cytoscape renders bounded directed graphs with stable UUIDs. The inspector shows selected entities, links, effective intervals and recorded history. Entity search spans the whole KB, preserves exact names and provides offset paging. Entity and relation filters apply to the loaded view. The overview keeps server totals separate from rendered counts. TKG defines circle and square ontology nodes. Line patterns distinguish ontology, open, derived and contested relations. A T-shaped ending marks a blocked claim. The entity and relationship lists support keyboard exploration.

The current graph polls at `AISOC_TKG_GRAPH_REFRESH_SECONDS`, normally 20 seconds. Polling pauses while hidden or pinned to a historical snapshot. Manual refresh and retry remain available. Within the same view, revalidation updates graph elements while holding zoom, pan and current selection. The browser clears its graph state when switching workspaces, switching SOC sessions or encountering a binding change or confirmed access loss. The binding status refreshes separately every 20 seconds in visible tabs. A missing individual entity or disabled proof stays local to the inspector. Evidence, proof and the full recorded history are available in the current graph. The evidence endpoints have no snapshot parameters.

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

Alerts, attributed Auto-Triage verdicts and versioned Cases enter through the existing durable outbox. TKG admission returns a receipt before graph materialization finishes. The reconcile worker polls receipt status independently of interactive SOC sessions. For new automatic snapshots marked by Migration 100, the projection uses reviewed raw source and destination IP and Host fields, explicit observed device fields and explicit shared or per-field scopes. The original event clock wins over reported occurrence time. The stored projection version, original identity fields, receipts and serialized retry bytes are preserved. Missing scope and unsupported enrichment remain unclassified.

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

## Future Server 55 rollout

Follow the [coordinated rollout and aggregate preflight](tkg-server55-release.md).

Qualify the pinned TKG candidate first. Verify matched PostgreSQL and application backups and restore them in an isolated rehearsal. Retain the previous images and environment for rollback. Rebuild TKG app, SOC API and SOC web for their exact source revisions. Reuse compatible CPU model images and read-only caches. Keep both stores’ existing volumes and the TKG service alias on `aisoc-tkg`. Leave `aisoc-privacy` with the privacy gateway. Verify the migration ledgers and use `SOORIN_VOLUME_MODE=preserve`. Enable the SOC Graph Gateway once scoped reads succeed in both KBs. Rerun existing coverage, receipt reconciliation and Historical Recon before enabling evidence and proof. Reverting the app images and feature flags uses the retained state.

Before changing services, record the image IDs, database versions and extensions, role names, binding UUIDs, volume mounts, migration ledgers and pending delivery counts. Record reader expiry and scope without copying credential values. Drain active submission leases and retain pending outbox work. Apply SOC migrations through 100 with `AISOC_MIGRATIONS_REQUIRED=1` before restarting the SOC API and Web. Migration 099 replaces the Auto-Triage capture function and preserves both UUID and legacy text Case IDs without rewriting stored data. Keep the forward migration during an app-image rollback so the UUID trigger repair remains installed. Recreate delivery or reconciliation workers when they share the rebuilt API image. Recheck bound receipts, Case revisions, scope, model health and the privacy network before activating the proof flag.

```mermaid
flowchart LR
    Web[SOC Web] --> API[SOC API]
    API -->|aisoc-tkg| TKG[TKG app]
    API --> SOCDB[(SOC database)]
    TKG --> TKGDB[(TKG database)]
    TKG --> Models[Private model workers]
    API -->|aisoc-privacy| Privacy[Privacy gateway]
```

## Reading the workspace graph

The collapsible legend uses the workspace ontology and visible counts. Selecting a type
uses the existing local filter. The selected entity stays in view. Loaded counts and
KB totals are separate. Circle and rounded-square markers share the legend palette.
MITRE techniques use rose to identify the type, independent of severity.
Custom types retain suitable ontology colors.

| Entity family | Fallback | Relationship family | Stroke |
| --- | --- | --- | --- |
| Infrastructure | Blue | Observation | Blue |
| Identity | Violet | Detection | Indigo |
| Security activity | Slate | Correlation | Purple |
| Detection and intelligence | Indigo | Evidence | Slate |
| Investigation | Emerald | Investigation | Teal |
| Evidence and artifacts | Warm gray | Identity and time | Blue violet |

Force starts from a stable spiral and runs a bounded COSE layout. Circular orders
nodes by ID. Grouped arranges each type together. Radial uses shortest hop distance
in either direction from the selected entity or a high-degree anchor. A separate
outer ring holds unreachable nodes. Layout changes use only loaded relationships.

Refresh preserves dragged positions and places new nodes near known neighbors.
Reset layout recomputes the current arrangement. Fit graph adjusts the camera.
Focus selected centers the selection. Clear visual focus keeps the inspector open.

Overview offers 50, 150 (default), 300, 500, 750 or 1,000 nodes. Neighborhood
remains limited to 300 nodes and two hops. Smart labels prioritize a few entities
at fit scale, then show compact names and fuller details as you zoom. All enables
every label. Minimal keeps focus and immediate context. Hover for names and IDs.
Dense views can take longer to lay out and labels may overlap in All mode.

Unknown types and predicates use a neutral fallback. Activity markers use a smaller
size range than other entities. Within each range marker size reflects degree,
without implying severity. Zoom in for labels or open Visible entities for full
names. Arrows run from subject to object. Ontology edges are solid, open predicates
dotted and derived edges dashed. Contested edges override these with amber dash-dot
lines. Blocked edges take priority with red dots and a T end. Selection highlights
only existing immediate connections. Clear visual focus restores contrast without
changing the inspector. Use Fit graph to recenter or Reset layout to reposition.

**Related IP Observations** lists up to ten independent same-name IP candidates
returned by entity detail. Matching IP values do not necessarily represent the same
network identity. Each button opens its own UUID through the normal neighborhood
request. The returned count applies only to this list. No links or merges are created.
Knowledge time preserves `as_of` when navigating. Valid time (`at`) hides the list
because entity detail cannot filter these candidates by valid time. Historical
views pause graph polling and withhold current-only history and proof.

The two focused web suites use synthetic responses and headless Cytoscape, including
50, 150 and 300 nodes, workspace/session changes, filtering and temporal navigation.
Local Chromium previews use isolated fixtures. Dense graph labels can overlap at
intermediate zoom. Live authenticated validation and a formal accessibility audit
remain separate release checks. Automatic expansion and identity resolution are
outside this presentation change.
