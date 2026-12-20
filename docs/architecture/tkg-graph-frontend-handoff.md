# Graph Explorer frontend handoff

```mermaid
sequenceDiagram
    participant UI as SOC browser
    participant SOC as SOC API
    participant TKG as TKG API
    UI->>SOC: SOC login and signed workspace selection
    UI->>SOC: GET /api/v1/tkg/binding
    SOC->>SOC: Check membership and alerts:read, resolve approved binding
    SOC->>TKG: Read bound KB using its scoped PAT
    TKG-->>SOC: Authorized graph response
    SOC-->>UI: Same-origin response with private, no-store
```

Use the existing SOC session. Send `Authorization: Bearer <SOC workspace access token>` and `X-Tenant-Id` equal to the selected workspace UUID. The workspace header is recommended and optional in the HTTP contract. Use the `binding_generation` from `/binding` in the optional `X-Graph-Binding` header on graph reads. A `409 binding_changed` means the current binding must be loaded again. After a workspace change, replace the signed workspace session, abort old reads, and start with `/binding` in a new cache. Remove any browser configuration that previously pointed directly at TKG. Reader credentials and TKG service addresses belong in SOC backend configuration.

The [V2 endpoint and query table](tkg-graph-explorer.md#api-contract-v2) lists all 11 GETs. The same paths map to `/api/v1/kbs/{bound_kb_id}` in TKG, except `/binding` is handled by SOC and `/kb` maps to the KB root. Query parameters carry pagination or time selection. Requests have no body. Read the typed [HTTP models](../../services/api/app/services/tkg/graph_gateway.py) and [router](../../services/api/app/api/v1/endpoints/tkg_graph.py) for the complete schema, or GET `/api/openapi.json` from an authorized nonproduction SOC API. The models validate the response envelope and nested graph fields. Only allowlisted fields are returned. See the [contract change summary](tkg-graph-contract-changes.md) for compatibility details. Never reuse IDs across workspaces.

Example binding and an empty graph page for a synthetic knowledge base:

```json
{
  "enabled": true,
  "state": "available",
  "workspace_id": "00000000-0000-4000-8000-000000000001",
  "knowledge_base": {"id":"00000000-0000-4000-8000-000000000002","name":"Synthetic QA"},
  "access": "read",
  "refresh_seconds": 20,
  "binding_generation": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

```json
{"nodes":[],"edges":[],"total_nodes":0,"total_edges":0}
```

Search uses `q`, `limit` and `offset`. Use `total` to advance pages. Entity history uses zero-based `page` and `per`. Hold `as_of` fixed while paging a recorded snapshot. Preserve `at` as effective time on overview and neighborhood, and preserve `as_of` on those routes plus search and entity detail. Search, detail, history and proof do not accept `at`. Evidence, proof and the unfiltered recorded timeline are available in the current graph. Use `facts/{id}/evidence` for asserted edges, `derived/{id}/proof` for derived edges, and `violations/{id}/proof` for blocked edges. Empty evidence arrays and null proofs are valid results.

Read `detail.code` on errors. Recover a `401` through SOC sign-in. Clear scoped cached data on authorization or binding failures. A `422` requires a query correction. Delay before retry on `429`, honoring `Retry-After` when supplied. For `502`, `503` or `504`, present a bounded retry for transient failures. Ask the administrator to address `reader_rejected` or `reader_unavailable`. Poll only for current graphs in visible tabs. Manual refresh and retry use the same authorized view.

The contract and synthetic QA are tied to the exact candidate revisions in the release evidence. Production deployment, the paired production browser walkthrough and standalone OIDC federation are separate qualification work. Use the [curl reference](tkg-graph-curl.md) to check a synthetic nonproduction workspace.
