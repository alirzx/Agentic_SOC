# Investigation runtime configuration

Set overrides in the operator environment and recreate the service that owns the setting. Empty values use application defaults. Agents and API values pass through the base root and demo Compose files. Workspace Recon settings pass through the TKG network overlay. The private runtime override is applied last. Keep credential values out of rendered configuration captured for review.

For Recon, explicit constructor values take precedence over environment overrides, which take precedence over the selected profile defaults. Standard uses the table defaults. Deep Case overrides iterations to 6, LLM calls to 7, tool calls to 12, transport requests to 24, admission tokens to 64,000, estimated cost ceiling to $0.09, assessment fallback to 3,072, history context to 8,000, case seeds to 10, bindings unchanged, hops to 4, entities to 64, results to 8, context bytes to 262,144, wall time to 240 seconds, request time to 20 seconds, search to 45 seconds, resolve to 15 seconds and MCP setup to 15 seconds.

Both profiles inherit a 768-token planner output default. `AISOC_TKG_RECON_MAX_PLANNER_OUTPUT_TOKENS` overrides either profile within 128–2,048 tokens. Increasing the planner allowance consumes admission capacity; keep the final assessment reservation intact rather than relaxing the budget guard.

An explicit assessment output setting wins over the profile's general output cap. Admission reserves the history allowance plus assessment overhead for the local schema, framing and alert evidence, then reserves assessment output, one provider call and the corresponding estimated charge. Planner calls, including repairs, remain inside the remaining budget. Rates for unmapped models require both estimates when configured. A provider report with reliable split counts replaces that call's reservation. Unsplit totals enter whole-run token counts and are excluded from cost estimates. Provider billing and internal gateway retries are outside this accounting.

Workflow and per-stage deadlines cover primary graph execution. Prefetch, result persistence and API delivery have their own paths and settings. Recon enforces its own deadline inside the longer investigator stage. The shared ChatOpenAI factory applies the transport fields below. Explicit caller overrides still win. Recon uses zero SDK retries because it manages admitted attempts. This factory does not configure legacy raw HTTP callers or the upstream gateway's internal retry policy.

Only browser polling fields are exposed through the workspace-authorized settings endpoint. Server startup logs carry the typed Agents and Recon effective values. Scope, privacy, response approval, delivery fencing, and maximum response sizes remain enforced independently of operator tuning.

Keep the parent token ceiling unset until a protected replay shows sufficient headroom for English and Persian finalization. A Recon child reserves locally and the parent charges each dispatched turn once. Projected bytes plus output caps form the conservative reservation. Provider totals replace reservations when reliable. Missing usage keeps the reservation. Cached and reasoning counts are subsets. The ledger records estimated charges, not actual billing.

### Agents workflow

| Environment suffix | Type | Default | Bounds |
|---|---|---|---|
| `DEADLINE_SECONDS` | `float` | `900` | ge 30, le 1800 |
| `WORKFLOW_TOKENS` | optional integer | unset | 16000–500000 |
| `WORKFLOW_CALLS` | integer | 14 | 6–50 |
| `FINALIZATION_TOKENS` | integer | 12000 | 2048–50000, below the parent ceiling when configured |
| `SIEM_SECONDS` | float | 300 | 5–600 |
| `RECON_SECONDS` | `float` | `420` | ge 5, le 900 |
| `FORENSIC_SECONDS` | `float` | `240` | ge 5, le 600 |
| `RESPONDER_SECONDS` | `float` | `240` | ge 5, le 600 |
| `REPORT_WRITER_SECONDS` | `float` | `240` | ge 5, le 600 |
| `FORENSIC_OUTPUT_TOKENS` | `int / None` | `None` | ge 128, le 8192 |
| `RESPONDER_OUTPUT_TOKENS` | `int / None` | `None` | ge 128, le 8192 |
| `REPORT_OUTPUT_TOKENS` | `int / None` | `None` | ge 128, le 16384 |
| `RUN_TTL_SECONDS` | `int` | `86400` | ge 1800, le 604800 |
| `REALTIME_TIMEOUT_SECONDS` | `float` | `2` | gt 0, le 15 |
| `REDIS_TIMEOUT_SECONDS` | `float` | `2` | gt 0, le 15 |
| `CONCURRENT_RUNS_PER_WORKSPACE` | `int` | `4` | ge 1, le 32 |

Prefix `AISOC_INVESTIGATION_`.

### Shared ChatOpenAI transport

| Environment suffix | Type | Default | Bounds |
|---|---|---|---|
| `CONNECT_TIMEOUT_SECONDS` | `float` | `5` | gt 0, le 60 |
| `READ_TIMEOUT_SECONDS` | `float` | `240` | gt 0, le 600 |
| `WRITE_TIMEOUT_SECONDS` | `float` | `30` | gt 0, le 180 |
| `POOL_TIMEOUT_SECONDS` | `float` | `5` | gt 0, le 60 |
| `MAX_RETRIES` | `int` | `2` | ge 0, le 4 |

Prefix `AISOC_LLM_`.

### Workspace Recon

| Environment suffix | Type | Default | Bounds |
|---|---|---|---|
| `ENABLED` | `bool` | `False` | — |
| `PREFLIGHT_ENABLED` | `bool` | `True` | — |
| `PREFLIGHT_SEEDS` | `int` | `2` | ge 0, le 3 |
| `LOOP_ENABLED` | `bool` | `False` | — |
| `PROFILE` | `Literal[standard, deep_case]` | `'standard'` | — |
| `MAX_ITERATIONS` | `int` | `4` | ge 1, le 20 |
| `MAX_LLM_CALLS` | `int` | `5` | ge 1, le 21 |
| `MAX_OUTPUT_TOKENS` | `int` | `1536` | ge 128, le 4096 |
| `MAX_PLANNER_OUTPUT_TOKENS` | `int` | `768` | ge 128, le 2048 |
| `MAX_ASSESSMENT_OUTPUT_TOKENS` | `int / None` | `None` | ge 128, le 4096 |
| `ASSESSMENT_INPUT_OVERHEAD_TOKENS` | `int` | `5000` | ge 1000, le 16000 |
| `PLANNER_REPAIR_ATTEMPTS` | `int` | `1` | ge 0, le 2 |
| `MAX_MODEL_TOKENS` | `int` | `52000` | ge 4096, le 500000 |
| `MAX_COST_USD` | `float` | `0.05` | gt 0, le 1 |
| `UNKNOWN_INPUT_USD_PER_1K` | `float / None` | `None` | gt 0, le 1 |
| `UNKNOWN_OUTPUT_USD_PER_1K` | `float / None` | `None` | gt 0, le 1 |
| `MAX_TOOL_CALLS` | `int` | `8` | ge 1, le 25 |
| `MAX_TRANSPORT_REQUESTS` | `int` | `18` | ge 1, le 80 |
| `TIMEOUT_SECONDS` | `float` | `120` | ge 1, le 360 |
| `TOOL_TIMEOUT_SECONDS` | `float` | `15` | gt 0, le 60 |
| `RESOLVE_TIMEOUT_SECONDS` | `float` | `10` | gt 0, le 60 |
| `MCP_SETUP_TIMEOUT_SECONDS` | `float` | `10` | gt 0, le 60 |
| `SEARCH_TIMEOUT_SECONDS` | `float` | `30` | gt 0, le 90 |
| `PLANNER_TIMEOUT_SECONDS` | `float` | `60` | ge 1, le 120 |
| `ASSESSMENT_TIMEOUT_SECONDS` | `float` | `30` | ge 1, le 120 |
| `MAX_HOPS` | `int` | `3` | ge 1, le 5 |
| `MAX_ENTITIES` | `int` | `32` | ge 1, le 100 |
| `MAX_RESULTS` | `int` | `5` | ge 1, le 10 |
| `CONTEXT_BYTES` | `int` | `131072` | ge 1024, le 524288 |
| `HISTORY_CONTEXT_TOKENS` | `int` | `4000` | ge 512, le 24000 |
| `SEMANTIC_EXCERPT_CHARS` | `int` | `360` | ge 64, le 1000 |
| `MAX_CASE_SEEDS` | `int` | `5` | ge 1, le 12 |
| `MAX_BINDINGS` | `int` | `8` | ge 1, le 16 |

Prefix `AISOC_TKG_RECON_`.

### Outbox submission

| Environment suffix | Type | Default | Bounds |
|---|---|---|---|
| `MAX_ATTEMPTS` | `int` | `6` | ge 1, le 12 |
| `LEASE_SECONDS` | `float` | `60` | ge 30, le 300 |
| `REQUEST_TIMEOUT_SECONDS` | `float` | `15` | ge 1, le 60 |
| `DB_TIMEOUT_SECONDS` | `float` | `10` | ge 1, le 30 |
| `DB_COMMAND_SECONDS` | `float` | `15` | ge 1, le 45 |
| `IDLE_SECONDS` | `float` | `5` | ge 1, le 60 |
| `RATE` | `int` | `1` | ge 1, le 5 |
| `RETRY_BASE_SECONDS` | `float` | `3` | ge 1, le 30 |
| `RETRY_MAX_SECONDS` | `float` | `300` | ge 30, le 3600 |
| `RECONNECT_MAX_SECONDS` | `float` | `30` | ge 5, le 120 |
| `METRICS_INTERVAL_SECONDS` | `float` | `30` | ge 15, le 300 |

Prefix `AISOC_TKG_WORKER_`.

### Receipt reconciliation

| Environment suffix | Type | Default | Bounds |
|---|---|---|---|
| `ENABLED` | `bool` | `False` | — |
| `INTERVAL_SECONDS` | `int` | `30` | ge 1, le 300 |
| `BATCH_SIZE` | `int` | `30` | ge 20, le 50 |
| `CONCURRENCY` | `int` | `1` | ge 1, le 2 |
| `REQUEST_TIMEOUT_SECONDS` | `float` | `10` | ge 1, le 20 |
| `PENDING_WARN_SECONDS` | `int` | `300` | ge 30, le 86400 |
| `PENDING_ALERT_SECONDS` | `int` | `1800` | ge 60, le 604800 |
| `LEASE_SECONDS` | `float` | `40` | ge 15, le 180 |
| `BACKOFF_MAX_SECONDS` | `float` | `900` | ge 30, le 3600 |
| `DB_TIMEOUT_SECONDS` | `float` | `10` | ge 1, le 30 |

Prefix `AISOC_TKG_RECONCILE_`.

### Browser polling via API

| Environment suffix | Type | Default | Bounds |
|---|---|---|---|
| `INTERVAL_MS` | `int` | `4000` | ge 1000, le 30000 |
| `SLOW_INTERVAL_MS` | `int` | `15000` | ge 5000, le 120000 |
| `SLOW_AFTER_MS` | `int` | `300000` | ge 30000, le 1800000 |

Prefix `AISOC_INVESTIGATION_POLL_`.

### Server 55 qualification values

The previously observed Standard profile used a 360-second Recon deadline, 90 seconds for the planner, 120 seconds for assessment, 100,000 model tokens and an estimated $0.25 cap. Its unmapped model rates were $0.001 input and $0.002 output per thousand tokens. These values are historical operator settings. Verify the actual deployment configuration before promoting it.

Use `REALTIME_URL` for the Agents-to-Realtime address. The internal Compose default is `http://realtime:4000`. `REALTIME_INTERNAL_TOKEN` feeds the trusted callers and the demo listener through Compose. Browser clients use their normal workspace-scoped realtime ticket.


### Applying a setting or releasing source

Environment-only changes require recreation of the owning service after checking the resolved Compose configuration with the private override applied last. Agents reads workflow, transport, Recon and run TTL settings. API serves the browser polling settings to the console, so changing an interval requires API recreation. Each TKG worker reads its own settings. Source changes require rebuilding the affected service images. Sync and Reconcile reuse the API image and should be recreated when it changes.

The in-process run cache uses `AISOC_INVESTIGATION_RUN_TTL_SECONDS` for writes and Redis hydration. A stage update keeps the existing expiry. An expired cache entry can be read through Redis or the tenant-scoped ledger when a durable record exists. Cache expiry does not decide whether an agent is still executing.

The Server 55 route defaults to the primary four-stage Investigator. Alert launches use it directly and the Case route selects the alternate Router only when `AISOC_INVESTIGATE_USE_ROUTER` is explicitly enabled. Verify the private override before accepting the release. The alternate Router retains a separate runtime configuration.
