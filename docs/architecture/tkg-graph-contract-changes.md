# Graph Gateway V2 contract changes

| Classification | Change | Consumer impact |
| --- | --- | --- |
| Unchanged | Eleven SOC GET routes, workspace authentication, temporal axes, pagination, status envelope, documented TKG fields and native TKG routes | Existing clients can keep their routes and SOC sessions |
| Additive | `/binding` returns `binding_generation` when available. Bound reads accept `X-Graph-Binding` | Reset graph state on generation changes. On `409 binding_changed`, repeat `/binding` before requesting graph data |
| Internal hardening | All nested Graph DTOs project the validated response. Undocumented keys are dropped at each modeled boundary | Avoid reading undocumented fields. Known optional data is preserved, including explicit nulls |
| Clarified | `inferred` identifies an open predicate; `derived` identifies a rule-derived fact. `blocked` identifies an unmaterialized violation | Use the violation proof route for a blocked edge. Historical views disable proof and evidence |
| Clarified | Transport, malformed response and resource-scope errors are separate from SOC session and per-resource errors | Retry transient failures judiciously and clear scoped data on access loss |
| Deprecated integration pattern | A browser holds a TKG credential or connects to a directly configured TKG origin | Use the same-origin workspace gateway |

Endpoint parameters and response envelopes are in the [canonical API contract](tkg-graph-explorer.md#api-contract-v2). The [public schema source](../../services/api/app/services/tkg/graph_contract.py) identifies every typed field. The [TypeScript representations](../../apps/web/src/lib/tkgGraph.ts) mirror the allowlist. Structured fact values, authored rule definitions, data questions, and document anchors are deliberate JSON-valued fields. Unknown siblings are internal. Fields declared without a default are required, `null` types allow explicit nulls, and omitted optional values remain omitted.
