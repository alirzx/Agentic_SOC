---
sidebar_position: 4
---

# Environment Variables

This page is the source of truth for every environment variable AiSOC reads at runtime. Each section maps to a single service, mirroring the layout of [`services/`](https://github.com/SoorinSecurity/Agentic_SOC/tree/main/services) in the repo.

If you spot drift between this page and the code, please open a PR — the matching config files are linked at the top of every section.

---

## API service (`services/api`)

Source: [`services/api/app/core/config.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/core/config.py)

The API uses bare environment variable names (no prefix). Booleans accept `true` / `false`; lists accept comma-separated strings.

### Application

| Variable | Default | Description |
|----------|---------|-------------|
| `APP_NAME` | `AiSOC API` | Display name in OpenAPI docs |
| `APP_VERSION` | `0.1.0` | Reported in `/healthz` |
| `ENV` / `ENVIRONMENT` | `development` | One of `development`, `staging`, `production` |
| `DEBUG` | `false` | Enables verbose error responses — never enable in production |
| `API_PREFIX` | `/api/v1` | Mount point for the versioned API |
| `LOG_LEVEL` | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR` |

### Security and tokens

| Variable | Default | Description |
|----------|---------|-------------|
| `SECRET_KEY` | `change-me-in-production-at-least-32-chars` | **Required in production.** Signs primary access/refresh JWTs. Generate with `openssl rand -hex 32`. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `1440` | Lifetime of an access token (default 1 day). Refresh cannot extend past the original login. |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `1` | Lifetime of a refresh token. The console session always ends one day after login. |
| `ALGORITHM` | `HS256` | JWT signing algorithm |

### Migration runner

Source: [`services/api/app/scripts/run_migrations.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/scripts/run_migrations.py)

The migration runner is invoked by deploy orchestrators (Fly's `release_command`, Render's `preDeployCommand`, the Kubernetes `Job` in the Helm chart) the moment a new API VM boots. It races against Postgres becoming reachable — these knobs control how that race is handled.

| Variable | Default | Description |
|----------|---------|-------------|
| `AISOC_MIGRATIONS_REQUIRED` | `1` (required) | **Default is safe — leave it alone for production.** When set to `0` / `false` / `no` / `off`, the runner exits `0` instead of `1` if it cannot reach Postgres after exhausting its retry budget (6 attempts, exponential back-off, ~31 s total). This is for *demo* environments where the API code deploy must not be held hostage by a Postgres outage — the running app keeps serving the last-good schema and dataset, and the deploy log carries a loud `MIGRATION SKIPPED` line for an operator to chase. A *hard* migration failure (Postgres reachable, SQL statement failed) still aborts the deploy regardless of this flag — a schema-change PR with a bad migration must always get human attention. |

The Fly demo (`infra/fly/api/fly.toml`) sets `AISOC_MIGRATIONS_REQUIRED = "0"` and pairs it with a shell wrapper in `release_command` that uses a `/tmp/aisoc-migrations-ok` sentinel to decide whether to also run `seed_demo` — a soft-failed migration run skips the seeder (which would just hit the same connect failure through SQLAlchemy and crash the deploy anyway).

### Audit log

Source: [`services/api/app/services/audit.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/services/audit.py), [`services/api/app/core/trusted_proxy.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/core/trusted_proxy.py), [`services/api/app/services/audit_redaction.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/services/audit_redaction.py). Background: [Security operations → Audit logging](../operations/security#audit-logging).

| Variable | Default | Description |
|----------|---------|-------------|
| `AISOC_TRUSTED_PROXIES` | _empty_ | Comma-separated list of CIDRs (e.g. `10.0.0.0/8,192.168.0.0/16`) for trusted ingress / load balancer hops. When empty, `X-Forwarded-For` is **ignored** and `actor_ip` is the direct TCP peer — set this in production so the audit log records the real client IP without being spoofable from the public side. |
| `AISOC_AUDIT_MAX_CHANGES_BYTES` | `65536` | Hard cap on the serialized `changes` payload stored per audit row. Over-sized values are replaced with a `{ "_truncated": true, "_size": <bytes> }` marker. Set higher only if you genuinely need richer diffs and have provisioned the storage. |

### Passkeys (WebAuthn)

| Variable | Default | Description |
|----------|---------|-------------|
| `PASSKEY_RP_ID` | `localhost` | Relying-party ID — must match the eTLD+1 of the PWA origin (no scheme, no port) |
| `PASSKEY_RP_NAME` | `AiSOC` | Display name shown in the OS passkey prompt |
| `PASSKEY_RP_ORIGINS` | `http://localhost:3000,http://localhost:3001` | Comma-separated list of allowed origins |
| `PASSKEY_CHALLENGE_TTL_SECONDS` | `300` | Lifetime of a single ceremony challenge |

### SSO — OIDC

Source: [`services/api/app/auth/oidc.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/auth/oidc.py)

| Variable | Default | Description |
|----------|---------|-------------|
| `OIDC_ISSUER` | — | OIDC issuer URL (used for `.well-known/openid-configuration` discovery) |
| `OIDC_CLIENT_ID` | — | OAuth client ID |
| `OIDC_CLIENT_SECRET` | — | OAuth client secret (omit if PKCE-only) |
| `OIDC_REDIRECT_URI` | — | Redirect URI registered with the IdP |
| `OIDC_SCOPES` | `openid profile email` | Space-separated scope list |
| `OIDC_PKCE` | `true` | Enable PKCE for the authorization code flow |
| `JWT_SECRET` | `changeme-insecure-default` | **Required in production.** Signs SSO-issued session JWTs. |
| `JWT_ALGORITHM` | `HS256` | SSO JWT signing algorithm |
| `JWT_EXPIRE_MINUTES` | `480` | SSO JWT lifetime |

### SSO — SAML 2.0

Source: [`services/api/app/auth/saml.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/auth/saml.py)

| Variable | Default | Description |
|----------|---------|-------------|
| `SAML_SP_ACS_URL` | `http://localhost:8000/auth/saml/acs` | SP Assertion Consumer Service URL |
| `SAML_SP_ENTITY_ID` | — | Service provider entity ID |
| `SAML_SP_PRIVATE_KEY` | — | PEM-encoded SP signing key |
| `SAML_SP_CERT` | — | PEM-encoded SP certificate |
| `SAML_IDP_ENTITY_ID` | — | IdP entity ID |
| `SAML_IDP_SSO_URL` | — | IdP single sign-on URL |
| `SAML_IDP_SLO_URL` | — | IdP single logout URL |
| `SAML_IDP_CERT` | — | PEM-encoded IdP certificate |
| `SAML_DEBUG` | `false` | Verbose SAML logging — disable in production |

### Database, cache, queue

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | `postgresql+asyncpg://aisoc:aisoc@localhost:5432/aisoc` | Async Postgres DSN |
| `DATABASE_POOL_SIZE` | `20` | SQLAlchemy pool size |
| `DATABASE_MAX_OVERFLOW` | `10` | SQLAlchemy max overflow |
| `REDIS_URL` | `redis://localhost:6379/0` | Redis DSN |
| `REDIS_POOL_SIZE` | `20` | Redis connection pool size |
| `KAFKA_BOOTSTRAP_SERVERS` | `localhost:9092` | Comma-separated broker list (canonical name; `KAFKA_BROKERS` is honored as a back-compat alias) |
| `KAFKA_TOPIC_EVENTS` | `aisoc.normalized_events` | Topic for normalized events |
| `KAFKA_TOPIC_ALERTS` | `aisoc.alerts` | Topic for emitted alerts |

### Search and graph

| Variable | Default | Description |
|----------|---------|-------------|
| `OPENSEARCH_URL` | `http://localhost:9200` | OpenSearch base URL |
| `NEO4J_URI` | `bolt://localhost:7687` | Neo4j Bolt URI |
| `NEO4J_USER` | `neo4j` | Neo4j user |
| `NEO4J_PASSWORD` | — | Neo4j password |
| `QDRANT_URL` | `http://localhost:6333` | Qdrant base URL |
| `CLICKHOUSE_HOST` / `CLICKHOUSE_PORT` / `CLICKHOUSE_DATABASE` / `CLICKHOUSE_USER` / `CLICKHOUSE_PASSWORD` | `localhost` / `9000` / `aisoc` / `default` / — | ClickHouse connection details |

### Realtime, demo, and feature toggles

| Variable | Default | Description |
|----------|---------|-------------|
| `REALTIME_BASE_URL` | `http://realtime:8086` | Internal URL the API uses to fan out push events |
| `REALTIME_INTERNAL_TOKEN` | — | Shared secret with the realtime service for internal RPC |
| `AISOC_CORS_ORIGINS` | _(uses service default)_ | Canonical, repo-wide, comma-separated CORS allow-list. Applies to every API, agent, ingest, enrichment, realtime, UEBA, honeytoken, purple-team, and connectors process. See [CORS configuration](#cors-configuration) below for the full rules. |
| `CORS_ORIGINS` | `http://localhost:3000,http://localhost:3001` | Legacy alias kept for backwards compatibility. `AISOC_CORS_ORIGINS` takes precedence when both are set. |
| `OTEL_ENDPOINT` | — | OTLP collector endpoint |
| `MAX_TENANTS` | `1000` | Hard cap for multi-tenant deployments |
| `DEFAULT_TENANT_PLAN` | `starter` | Default plan for newly provisioned tenants |
| `AISOC_PLUGINS_DIR` | `/opt/aisoc/plugins` | Filesystem path the plugin loader scans |
| `PLUGIN_TRUST_MODE` | `warn` | `disabled` skips signature checks, `warn` records `signature_status` but loads anyway, `strict` rejects unsigned/invalid plugins (including OCI installs). See [Operations → Security → OCI install hardening](../operations/security#oci-install-hardening-h-3). |
| `PLUGIN_TRUSTED_KEYS_DIR` | `/etc/aisoc/plugin-keys` | Directory of Ed25519 public keys (`*.pem`/`*.pub`) that are allowed to sign plugins. |
| `AISOC_DEMO_MODE` | `false` | When `true`, mutating requests outside the demo tenant return 403 |
| `AISOC_DEMO_TENANT` | `demo` | Tenant slug allowed to write in demo mode |
| `AISOC_DEMO_BANNER` | `Demo data resets daily at 00:00 UTC. All write actions are disabled.` | Banner text rendered by the web app |
| `AISOC_DISABLE_KAFKA` / `AISOC_DISABLE_CLICKHOUSE` / `AISOC_DISABLE_OPENSEARCH` / `AISOC_DISABLE_NEO4J` / `AISOC_DISABLE_QDRANT` | `false` | Skip the corresponding subsystem at boot — endpoints that need it return 503 |

### Runbook

Source: [`services/api/app/core/config.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/core/config.py)

| Variable | Default | Description |
|----------|---------|-------------|
| `AISOC_RUNBOOK_ENABLED` | _unset_ | Unset means "decide from the environment": ON in dev-class environments, OFF elsewhere. The ledger writes on hot paths (triage, funnel, ITSM), so shipping dark outside development is deliberate. An explicit `true`/`false` wins in both directions; an empty value is treated as unset. |
| `CALIBRATION_MONITOR_ENABLED` | `true` | Starts the confidence-calibration worker ([`app/workers/calibration_monitor.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/workers/calibration_monitor.py)). It never starts in a dev-class `ENV`, whatever this is set to. |
| `CALIBRATION_MONITOR_INTERVAL_SECONDS` | `1800` | How often the worker recalculates ECE from analyst feedback on Runbook tasks. |
| `CALIBRATION_MONITOR_ECE_THRESHOLD` | `0.15` | Expected Calibration Error above which a warning is logged (`status: "warn"`). Nothing is disabled automatically — an operator decides. |
| `CALIBRATION_MONITOR_MIN_SAMPLE_SIZE` | `20` | Graded tasks required before ECE is computed at all. Below this the worker reports `insufficient_data`. |
| `AISOC_RULE_EVALUATOR_ENABLED` | `true` | Starts the creation-time automation-rule evaluator ([`app/workers/rule_evaluator.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/workers/rule_evaluator.py)). It claims every new alert once (`alerts.automation_rules_evaluated_at`), which is what makes rules fire for connector-ingested alerts that fusion writes straight to Postgres. Inert when `AISOC_RUNBOOK_ENABLED` is off or when `DATABASE_URL` is unset. |
| `AISOC_RULE_EVALUATOR_INTERVAL_SECONDS` | `5` | Claim cadence. This is the rule-latency floor for a connector alert: ingest → fusion insert → at most this long before `alert.created` rules run. |
| `AISOC_RULE_EVALUATOR_BATCH_SIZE` | `50` | Alerts claimed per pass. Raise it for a tenant whose alert rate exceeds `batch / interval` per second during bursts. |

All four `CALIBRATION_MONITOR_*` values are read straight from the process environment at import time by the worker (they are not `Settings` fields), so they must be present in the API container's environment rather than in a `.env` file the app loads later. The three `AISOC_RULE_EVALUATOR_*` values *are* `Settings` fields (with unprefixed aliases), so they follow the normal precedence rules for the API service.

---

## Agents service (`services/agents`)

Source: [`services/agents/app/`](https://github.com/SoorinSecurity/Agentic_SOC/tree/main/services/agents/app)

| Variable | Default | Description |
|----------|---------|-------------|
| `OPENAI_API_KEY` | — | **Required.** OpenAI key used by the investigator and copilot agents |
| `OPENAI_MODEL` | `gpt-4o` | LLM identifier — set per agent if you need different models |
| `DATABASE_URL` | `postgresql+asyncpg://aisoc:aisoc@localhost:5432/aisoc` | Postgres DSN for the Investigation Ledger |
| `QDRANT_URL` | `http://localhost:6333` | Vector store for case memory and RAG |
| `ENRICHMENT_SERVICE_URL` | `http://enrichment:8011` | URL of the enrichment service (Go) |
| `API_SERVICE_URL` / `API_URL` | `http://api:8000` | URL of the FastAPI service |
| `REALTIME_URL` | `http://realtime:8086` | Realtime service URL for streaming agent traces |
| `REALTIME_INTERNAL_TOKEN` / `INTERNAL_TOKEN` | — | Shared secret matching the API/realtime services |
| `PLAYBOOK_STORE_DIR` | `/data/playbooks` | Filesystem path for executable playbook DSL files |
| `PLAYBOOK_PACK_ROOT` | `/data/playbook-packs` | Root directory for community playbook packs |
| `AISOC_PLAYBOOK_RESUME` | `false` | Enables resumable playbook approvals: a run parked at an `approval` step creates a Runbook gate task, and `POST /api/v1/playbooks/runs/{id}/resume` accepts a decision. When off, parked runs create no task and the endpoint answers 503 — the pre-resume behaviour, which is honest but useless. Gates both halves, so they cannot disagree. |
| `AISOC_AGENTS_TENANT_SIGNING_KEY` | — | HMAC key (≥32 bytes) the API signs its internal agents calls with. **Set the same value on the API and the agents service.** Without it on the API, analyst feedback and playbook resumes are not sent and `/api/v1/contextual/*` (the Ambient Copilot) answers `503 Agents tenant authentication is not configured`; without it on agents, signed calls are rejected. The local dev bootstrap (`docs/ahmadi/start-dev-local.ps1`) sets a dev-only value for both. |
| `ATTCK_DATA_PATH` | — | Path to a local MITRE ATT&CK STIX bundle (falls back to the bundled snapshot) |
| `OTEL_SERVICE_NAME` | `aisoc-agents` | Service name in OTel traces |
| `AISOC_VERSION` | `0.1.0` | Reported in OTel resource attributes |
| `JAEGER_HOST` / `JAEGER_PORT` | `localhost` / `6831` | Jaeger agent endpoint (used when `OTEL_EXPORTER=jaeger`) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | — | OTLP collector endpoint |
| `OTEL_EXPORTER` | `otlp` | One of `otlp`, `jaeger`, `console` |
| `AISOC_SSRF_ALLOWED_SCHEMES` | `http,https` | Comma-separated list of URL schemes allowed for outbound `http_request` and `notify` playbook steps. Anything else is rejected. |
| `AISOC_SSRF_ALLOW_PRIVATE` | `false` | When `true`, lets playbook steps reach loopback / RFC1918 / link-local destinations. Leave off in production; enable only for self-hosted webhooks on a private network. |
| `AISOC_SSRF_EXTRA_BLOCKED_HOSTS` | — | Comma-separated extra hosts or IPs to deny in addition to the built-in cloud-metadata block list (`169.254.169.254`, `metadata.google.internal`, …). |
| `AGENTIC_SOC_ENABLED` | `false` | Master switch for the Phase 7 Agentic SOC shadow consumer. `false` = completely inactive; existing fused-alert triage is unchanged. |
| `AGENTIC_SOC_SHADOW_MODE` | `true` | When enabled together with `AGENTIC_SOC_ENABLED`, run the agentic orchestrator in parallel. Destructive tools always dry-run. |
| `AGENTIC_SOC_AUTO_RESPONSE` | `false` | Ignored while shadow mode is on (tool layer still dry-runs). Do not enable in production. |
| `AGENTIC_SOC_MAX_CONCURRENT_RUNS` | `10` | Semaphore + queue for in-flight shadow investigations. Excess work waits; it is never silently dropped. |
| `AGENTIC_SOC_TIMEOUT_SECONDS` | `120` | Wall-clock timeout around `SocOrchestrator.run`. Expiry stores status `timeout`. |
| `AISOC_SPLUNK_INVENTORY_CRON` | `15 3 * * 0` | Weekly cron (UTC) for Splunk SIEM structure discovery (`tstats` / `fieldsummary` / `sai_asset_lookup`). |
| `AISOC_SPLUNK_INVENTORY_DISABLE` | off | Set `1` to skip the inventory scheduler. |
| `AISOC_SIEM_MAX_SPL_PER_RUN` | `3` | Max LLM-proposed Splunk searches per Case Investigate. |
| `AISOC_INVESTIGATION_SIEM_SECONDS` | `300` | Stage timeout for the `siem_investigate` graph node. |
| `SPLUNK_MAX_QUERY_WINDOW_MINUTES` | `1440` | Max relative `earliest` window for live `splunk_search` (24h). |
| `SPLUNK_ENABLED` | `false` | Enable env-credential Splunk client used by runtime `splunk_search` (Case path prefers connector vault creds via inventory / evidence tooling). |

---

## Correlation service (`services/correlation`)

Source: [`services/correlation/app/core/config.py`](https://github.com/SoorinSecurity/Agentic_SOC/tree/main/services/correlation/app/core)

The graph correlation engine is the **only** automatic case creator. It reads
`alerts.llm_payload`, resolves identity fields through the rule identity
registry, and writes cases through `POST /api/v1/cases/from-correlation`.

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | `postgresql+asyncpg://aisoc:aisoc_secret@localhost:5432/aisoc` | Postgres DSN; the `+asyncpg` driver suffix is stripped for the asyncpg pool |
| `API_SERVICE_URL` | `http://localhost:8888` | Base URL of the FastAPI service that owns case writes |
| `AISOC_INTERNAL_TOKEN` | — | Shared service credential for internal HTTP calls, including correlation case writes. The tenant is identified separately by `X-Tenant-Id`; do not use a tenant-bound API key here. **Required when `ENVIRONMENT=production`**. |
| `AISOC_CORRELATION_OWNER` | `graph_engine` | Owner label recorded on the atomic alert claim |
| `AISOC_CORRELATION_THETA` | `3` | Score threshold above which alerts are folded into one component |
| `AISOC_CORRELATION_MIN_CASE_ALERTS` | `2` | Distinct canonical alerts required before a case is opened |
| `AISOC_CORRELATION_LOCAL_HUB_ABSOLUTE` | `50` | Minimum host degree before the host-only pair gate applies |
| `AISOC_CORRELATION_LOCAL_HUB_RATIO` | `0.25` | Minimum share of the scored window for host-hub classification |
| `AISOC_CORRELATION_LOCAL_HUB_MIN_OBSERVATIONS` | `20` | Minimum sample before ratio-based host-hub classification |
| `AISOC_CORRELATION_LOOKBACK_HOURS` | `72` | Window of uncased alerts the engine considers |
| `AISOC_CORRELATION_POLL_SECONDS` | `60` | Idle cycle cadence |
| `AISOC_CORRELATION_BUSY_POLL_SECONDS` | `5` | Busy cycle cadence while queued correlation work remains |
| `AISOC_CORRELATION_TRIAGE_GRACE_SECONDS` | `1800` | Minimum alert age before an alert without a persisted disposition is eligible for correlation; persisted triage dispositions bypass the wait |
| `AISOC_CORRELATION_CLAIM_TTL_MINUTES` | `15` | How long a crashed cycle's alert claim is honoured |
| `AISOC_CORRELATION_WORKER_ENABLED` | `true` | `false` serves the HTTP API without running the background loop |
| `AISOC_INGEST_NEO4J_GRAPH_ENABLED`, `AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED`, `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD` | `false`, `false`, `bolt://localhost:7687`, `neo4j`, `neo4j` | Neo4j graph projection controls for ingest and correlation; PostgreSQL and in-memory graph behavior remain independent |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MODE` | `off` | `off` = local only, `shadow` = read/report only, `enforce` = validated cross-cycle L3 evidence |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_TIMEOUT_SECONDS` | `5.0` | Read timeout; timeout falls back to local scoring |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_RESULTS` | `5000` | Deterministic bounded candidate-read cap |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_HUB_DEGREE` | `50` | Degree ceiling for weak host/user/domain path arms |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_PATH_SPAN_SECONDS` | `259200` | Maximum endpoint/pivot first-seen span for typed paths |
| `AISOC_CORRELATION_NEO4J_CROSS_CYCLE_ENABLED` | `false` | Allow a persisted Observation outside the current batch as a typed path pivot |

### Retiring the legacy case writers

The legacy producers (agentic funnel backfill, Tier-2 IP pivot, Tier-2 case
policy, exact-dedupe case merge, agent case promoter, fusion incident
correlator) keep their code for rollback but stop writing automatically.

| Variable | Default | Description |
|----------|---------|-------------|
| `AISOC_CORRELATION_CASE_WRITER_ONLY` | `1` | `1` disables every legacy automatic case writer regardless of the flags below. Set `0` only for a deliberate rollback |
| `AISOC_AGENT_AUTO_CASE` | `0` | Legacy rollback opt-in for the agent/funnel/Tier-2 writers; only effective when `AISOC_CORRELATION_CASE_WRITER_ONLY=0` |
| `AISOC_LEGACY_FUSION_CORRELATOR` | `false` | Re-enables fusion incident grouping (Redis/Postgres incident cache). It never writes `aisoc_cases` |

---

## Realtime service (`services/realtime`)

Source: [`services/realtime/src/index.ts`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/realtime/src/index.ts)

| Variable | Default | Description |
|----------|---------|-------------|
| `PORT` | `8086` | TCP port for the WebSocket and push endpoints |
| `LOG_LEVEL` | `info` | Pino log level (`trace`, `debug`, `info`, `warn`, `error`) |
| `REDIS_URL` | `redis://localhost:6379/4` | Redis connection used for the push subscription store |
| `KAFKA_BOOTSTRAP_SERVERS` | `localhost:9092` | Kafka brokers — the realtime service consumes the fused-alerts topic to push to clients |
| `KAFKA_TOPIC_FUSED` | `aisoc.alerts.fused` | Topic with fused alerts that should reach connected SOC clients |
| `VAPID_PUBLIC_KEY` | — | VAPID public key for Web Push — generate with `npx web-push generate-vapid-keys` |
| `VAPID_PRIVATE_KEY` | — | VAPID private key — keep in a secret manager |
| `VAPID_SUBJECT` | `mailto:soc@example.com` | Contact email or URL surfaced to push services |
| `INTERNAL_TOKEN` | — | Must match the API's `REALTIME_INTERNAL_TOKEN` (used by the API to fan out push events) |

---

## MCP server (`services/mcp`)

Source: [`services/mcp/src/config.ts`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/mcp/src/config.ts)

The MCP server runs as a sidecar that exposes Investigation Ledger tools to LLM clients (Claude Desktop, Cursor, Copilot, …) via the Model Context Protocol.

| Variable | Default | Description |
|----------|---------|-------------|
| `AISOC_URL` | `http://localhost:8081` | Base URL of the AiSOC API |
| `AISOC_API_URL` | falls back to `AISOC_URL` | Override the API URL independently if the API and web app live on separate hosts |
| `AISOC_API_KEY` | — | Long-lived API key (preferred for server-to-server use) |
| `AISOC_TOKEN` | — | Short-lived JWT (alternative to `AISOC_API_KEY`) |
| `AISOC_TIMEOUT_MS` | `20000` | HTTP timeout for outbound calls to the AiSOC API |
| `AISOC_MCP_VERBOSE` | `0` | Set to `1` to log every tool invocation to stderr |

---

## Ingest service (`services/ingest`)

Source: [`services/ingest/internal/config/config.go`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/ingest/internal/config/config.go)

| Variable | Default | Description |
|----------|---------|-------------|
| `HTTP_PORT` | `8080` | HTTP listener port |
| `KAFKA_BOOTSTRAP_SERVERS` | `localhost:9092` | Comma-separated broker list (canonical; `KAFKA_BROKERS` accepted as alias) |
| `KAFKA_TOPIC` | `security.events` | Topic for normalized events |
| `REDIS_ADDR` | `localhost:6379` | Redis address (for dedup and rate limiting) |
| `DATABASE_DSN` | `postgres://aisoc:aisoc@localhost:5432/aisoc?sslmode=disable` | Postgres DSN |
| `ATTCK_DATA_PATH` | — | Path to MITRE ATT&CK STIX bundle for technique tagging |
| `NORMALIZER_MODE` | `auto` | `auto`, `strict`, or `passthrough` |
| `MAX_BATCH_SIZE` | `1000` | Max events flushed per batch |
| `WORKER_COUNT` | `4` | Number of normalization workers |
| `TENANT_HEADER_KEY` | `X-AiSOC-Tenant` | HTTP header that carries the tenant slug |
| `JWT_SECRET` | — | **Required outside `ENV=development`.** HMAC secret used to verify ingest tokens. |
| `METRICS_PORT` | `9090` | Prometheus exporter port |
| `SHODAN_API_KEY` | — | Optional — enables Shodan enrichment when paired with `SHODAN_ENRICH_ENABLED=true` |
| `SHODAN_ENRICH_ENABLED` | `false` | Toggle Shodan IP enrichment |
| `SHODAN_CACHE_EXPIRY_SECS` | `86400` | Cache TTL for Shodan lookups |
| `VULN_CORREL_ENABLED` | `false` | Toggle CVE correlation against ingested events |
| `VULN_KAFKA_TOPIC` | `security.vulnerabilities` | Topic for emitted vulnerability findings |
| `NVD_API_KEY` | — | NVD API key (raises NVD rate limits when set) |

---

## Threat Intelligence service (`services/threatintel`)

Source: [`services/threatintel/app/config.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/threatintel/app/config.py)

| Variable | Default | Description |
|----------|---------|-------------|
| `SOORIN_TIP_URL` | `http://192.168.0.62:8888/api/license/feed/indicator/` | Soorin TIP license indicator feed URL |
| `SOORIN_TIP_API_KEY` | _(empty)_ | **Required to enable the feed.** Sent as `X-Api-Key`. Store only in the deployment secret / `.env` — never commit the key |
| `SOORIN_TIP_POLL_INTERVAL` | `86400` | Poll cadence in seconds (24h) |
| `SOORIN_TIP_BACKFILL_DAYS` | `90` | On first run (no Redis cursor), skip indicators older than this window then ingest forward |
| `SOORIN_TIP_MAX_PAGES_PER_RUN` | `10000` | Safety cap per poll cycle (~10 IOCs/page upstream) |
| `OTX_API_KEY` / `MISP_URL` / `TAXII_*` | _(empty)_ | Optional community feeds |
| `AISOC_AIRGAPPED` | `false` | When `true`, public feeds refuse to register; RFC1918 Soorin TIP stays allowed |

Cursor state is stored in Redis under `threatintel:soorin_tip:cursor`. Case Recon matches alert IOCs via `POST /api/v1/iocs/match` on this service (`AISOC_THREATINTEL_URL`, default `http://threatintel:8005`).

---

## UEBA service (`services/ueba`)

Source: [`services/ueba/app/core/config.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/ueba/app/core/config.py)

Every variable in this section accepts **both** an unprefixed name (e.g. `DATABASE_URL`, `KAFKA_BOOTSTRAP_SERVERS`) and the legacy `UEBA_`-prefixed name (e.g. `UEBA_DATABASE_URL`, `UEBA_KAFKA_BOOTSTRAP_SERVERS`). When both are set, the **unprefixed form wins** — this matches the convention used by every other Python service in the repo and the `services/ueba` section of `docker-compose.yml`, which exports unprefixed names.

The table below shows the canonical (unprefixed) name first and the legacy alias second. New deployments should prefer the unprefixed form. (See PR [#135](https://github.com/SoorinSecurity/Agentic_SOC/pull/135) for the implementation and [Issue #134](https://github.com/SoorinSecurity/Agentic_SOC/issues/134) for the original report.)

| Variable | Legacy alias | Default | Description |
|----------|--------------|---------|-------------|
| `DATABASE_URL` | `UEBA_DATABASE_URL` | `postgresql+asyncpg://aisoc:aisoc@localhost:5432/aisoc` | Postgres DSN for baselines and anomalies |
| `KAFKA_BOOTSTRAP_SERVERS` | `UEBA_KAFKA_BOOTSTRAP_SERVERS` | `localhost:9092` | Kafka brokers |
| `KAFKA_INPUT_TOPIC` | `UEBA_KAFKA_INPUT_TOPIC` | `security.events` | Topic the scorer consumes |
| `KAFKA_OUTPUT_TOPIC` | `UEBA_KAFKA_OUTPUT_TOPIC` | `ueba.anomalies` | Topic the scorer emits to |
| `KAFKA_CONSUMER_GROUP` | `UEBA_KAFKA_CONSUMER_GROUP` | `ueba-service` | Kafka consumer group ID |
| `BASELINE_WINDOW_DAYS` | `UEBA_BASELINE_WINDOW_DAYS` | `30` | History window used to compute behavioural baselines |
| `ANOMALY_THRESHOLD` | `UEBA_ANOMALY_THRESHOLD` | `3.0` | Z-score threshold for flagging an event as anomalous |
| `PEER_GROUP_MIN_SIZE` | `UEBA_PEER_GROUP_MIN_SIZE` | `3` | Minimum peers required for peer-group analysis |
| `SCORING_BATCH_SIZE` | `UEBA_SCORING_BATCH_SIZE` | `100` | Events processed per scoring batch |
| `OTEL_ENDPOINT` | `UEBA_OTEL_ENDPOINT` | `http://localhost:4317` | OTLP gRPC endpoint |
| `SERVICE_NAME` | `UEBA_SERVICE_NAME` | `aisoc-ueba` | OTel service name |
| `HOST` | `UEBA_HOST` | `0.0.0.0` | HTTP listener interface |
| `PORT` | `UEBA_PORT` | `8004` | HTTP listener port |

`services/ueba/alembic/env.py` follows the same rule: it reads `DATABASE_URL` first and falls back to `UEBA_DATABASE_URL`, so `alembic upgrade head` and the running service always see the same DSN.

---

## Honeytokens service (`services/honeytokens`)

Source: [`services/honeytokens/app/core/config.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/honeytokens/app/core/config.py)

All variables use the `HONEYTOKEN_` prefix.

| Variable | Default | Description |
|----------|---------|-------------|
| `HONEYTOKEN_DATABASE_URL` | `postgresql+asyncpg://aisoc:aisoc@localhost:5432/aisoc` | Postgres DSN for token metadata and triggers |
| `HONEYTOKEN_ALERT_WEBHOOK_URL` | — | Webhook called when a token is triggered |
| `HONEYTOKEN_ALERT_WEBHOOK_SECRET` | `changeme` | **Rotate before going live.** HMAC-SHA256 secret for webhook signing |
| `HONEYTOKEN_TOKEN_TTL_DAYS` | `365` | Default token expiry |
| `HONEYTOKEN_OTEL_ENDPOINT` | `http://localhost:4317` | OTLP collector endpoint |
| `HONEYTOKEN_SERVICE_NAME` | `aisoc-honeytokens` | OTel service name |
| `HONEYTOKEN_HOST` | `0.0.0.0` | HTTP listener interface |
| `HONEYTOKEN_PORT` | `8005` | HTTP listener port |

---

## Purple Team service (`services/purple-team`)

Source: [`services/purple-team/app/core/config.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/purple-team/app/core/config.py)

All variables use the `PURPLE_TEAM_` prefix.

| Variable | Default | Description |
|----------|---------|-------------|
| `PURPLE_TEAM_DATABASE_URL` | `postgresql+asyncpg://aisoc:aisoc@localhost:5432/aisoc` | Postgres DSN for emulation runs and findings |
| `PURPLE_TEAM_CALDERA_URL` | `http://localhost:8888` | Caldera server URL |
| `PURPLE_TEAM_CALDERA_API_KEY` | `ADMIN123` | **Rotate before going live.** Caldera REST API key |
| `PURPLE_TEAM_ART_REPO_PATH` | `/opt/atomic-red-team` | Filesystem path to the Atomic Red Team checkout |
| `PURPLE_TEAM_ART_ATOMICS_PATH` | `/opt/atomic-red-team/atomics` | Path to the `atomics/` directory inside ART |
| `PURPLE_TEAM_ATTACK_STIX_URL` | `https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/enterprise-attack.json` | URL to the MITRE ATT&CK STIX bundle |
| `PURPLE_TEAM_OTEL_ENDPOINT` | `http://localhost:4317` | OTLP collector endpoint |
| `PURPLE_TEAM_SERVICE_NAME` | `aisoc-purple-team` | OTel service name |
| `PURPLE_TEAM_HOST` | `0.0.0.0` | HTTP listener interface |
| `PURPLE_TEAM_PORT` | `8006` | HTTP listener port |

---

## Web app (`apps/web`)

The Next.js frontend reads only public, build-time variables. Anything sensitive belongs in the API layer.

| Variable | Default | Description |
|----------|---------|-------------|
| `NEXT_PUBLIC_API_URL` | `http://localhost:8000` | Base URL the browser uses to reach the API |
| `NEXT_PUBLIC_REALTIME_URL` | `http://localhost:8086` | HTTP base of the realtime service (used for VAPID subscription registration) |
| `NEXT_PUBLIC_WS_URL` | `ws://localhost:8086` | WebSocket URL for the realtime feed |
| `NEXT_PUBLIC_VAPID_PUBLIC_KEY` | — | Must match the realtime service's `VAPID_PUBLIC_KEY` |

---

## CORS configuration

CORS is configured the same way across every AiSOC service — Python (FastAPI), Go (`ingest`, `enrichment`), and TypeScript (`realtime`) — by reading a single environment variable. This is the variable to set when you put AiSOC behind a custom domain or want to restrict cross-origin access in production.

### Variables

| Variable | Priority | Description |
|----------|----------|-------------|
| `AISOC_CORS_ORIGINS` | **1 (canonical)** | Comma-separated allow-list. Set this in every environment. |
| `CORS_ORIGINS` | 2 (legacy alias) | Honoured when `AISOC_CORS_ORIGINS` is unset. Existing Helm charts and dev scripts that already use this keep working. |
| _(none set)_ | 3 (default) | Each service falls back to `http://localhost:3000`, `http://localhost:3001`, `http://127.0.0.1:3000`, `http://127.0.0.1:3001`, `https://tryaisoc.com`, `https://www.tryaisoc.com`. |

Examples:

```bash
# Production, single console domain
AISOC_CORS_ORIGINS=https://soc.example.com

# Multiple consoles (analyst app + responder PWA on a subdomain)
AISOC_CORS_ORIGINS=https://soc.example.com,https://responder.example.com

# Local dev across the standard ports (matches the default)
AISOC_CORS_ORIGINS=http://localhost:3000,http://localhost:3001
```

### Production safety guard

The Python helper at [`services/api/app/core/cors.py`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/api/app/core/cors.py) (vendored byte-identical into every Python service) and the TypeScript guard in [`services/realtime/src/index.ts`](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/services/realtime/src/index.ts) both **refuse to start** if the allow-list contains `*` while `allow_credentials` is `true` and any of `AISOC_ENV`, `ENVIRONMENT`, or `APP_ENV` equals `production` or `prod`. This catches the canonical CORS misconfiguration (wildcard + cookies / `Authorization` headers) before the deploy goes live.

Outside production the same combination logs a warning and silently disables credentials — local dev stays usable when someone exports `CORS_ORIGINS=*`.

The `honeytokens`, `purple-team`, and `ueba` services run with `allow_credentials=false` by design (no session cookies cross-origin), so wildcard origins are allowed there even in production — useful when honeytoken trip pixels are fetched from arbitrary origins.

### Go services (`ingest`, `enrichment`) and the realtime service (`realtime`)

These services read the same `AISOC_CORS_ORIGINS` / `CORS_ORIGINS` pair and fall back to the same default allow-list. `ingest` and `enrichment` keep `AllowCredentials: false` (they are token-authenticated per request, not cookie-authenticated). The realtime service runs with credentials enabled because the SSE / WebSocket streams carry the console's session cookie; it enforces the same production wildcard guard as the Python helper.

---

## Example `.env` (full stack)

```bash
# --- API ---
SECRET_KEY=$(openssl rand -hex 32)
ACCESS_TOKEN_EXPIRE_MINUTES=1440
DATABASE_URL=postgresql+asyncpg://aisoc:changeme@localhost:5432/aisoc
REDIS_URL=redis://localhost:6379/0
KAFKA_BOOTSTRAP_SERVERS=localhost:9092
OPENSEARCH_URL=http://localhost:9200
QDRANT_URL=http://localhost:6333
# Canonical, applies to every service. Legacy CORS_ORIGINS still works.
AISOC_CORS_ORIGINS=http://localhost:3000

# --- API: SSO (set both blocks if you actually use SSO) ---
JWT_SECRET=$(openssl rand -hex 32)

# --- Agents ---
OPENAI_API_KEY=sk-...
OPENAI_MODEL=gpt-4o
ENRICHMENT_SERVICE_URL=http://enrichment:8011

# --- Realtime ---
VAPID_PUBLIC_KEY=...
VAPID_PRIVATE_KEY=...
VAPID_SUBJECT=mailto:soc@example.com
INTERNAL_TOKEN=$(openssl rand -hex 32)
REALTIME_INTERNAL_TOKEN=${INTERNAL_TOKEN}

# --- MCP ---
AISOC_URL=http://localhost:8000
AISOC_API_KEY=...

# --- Ingest ---
HTTP_PORT=8080
KAFKA_TOPIC=security.events
DATABASE_DSN=postgres://aisoc:changeme@localhost:5432/aisoc?sslmode=disable
JWT_SECRET=${JWT_SECRET}

# --- UEBA / Honeytokens / Purple Team ---
UEBA_DATABASE_URL=${DATABASE_URL}
HONEYTOKEN_DATABASE_URL=${DATABASE_URL}
HONEYTOKEN_ALERT_WEBHOOK_SECRET=$(openssl rand -hex 32)
PURPLE_TEAM_DATABASE_URL=${DATABASE_URL}
PURPLE_TEAM_CALDERA_API_KEY=...

# --- Correlation engine (v2.0) ---
# Same database as the API (the engine reads `alerts.llm_payload` and writes
# its own correlation columns; case creation goes through the API).
DATABASE_URL=${DATABASE_URL}
API_SERVICE_URL=http://localhost:8000
# Shared internal service credential. Required outside development.
# Correlation sends X-Tenant-Id for each workspace it processes.
AISOC_INTERNAL_TOKEN=aisoc-dev-internal-token-0123456789abcdef
AISOC_CORRELATION_OWNER=graph_engine
# `shadow` records decisions without mutation; `enforce` applies STRONG attachments.
AISOC_CORRELATION_STREAMING_MODE=enforce
AISOC_CORRELATION_THETA=3
AISOC_CORRELATION_ATTACH_THRESHOLD=4
AISOC_CORRELATION_ATTACH_MIN_EVIDENCE_GROUPS=2
AISOC_CORRELATION_ATTACH_AMBIGUITY_MARGIN=2
AISOC_CORRELATION_LOOKBACK_HOURS=72
AISOC_CORRELATION_MIN_CASE_ALERTS=2
AISOC_CORRELATION_POLL_SECONDS=60
AISOC_CORRELATION_BUSY_POLL_SECONDS=5
AISOC_CORRELATION_TRIAGE_GRACE_SECONDS=1800
AISOC_CORRELATION_CLAIM_TTL_MINUTES=15
AISOC_CORRELATION_WORKER_ENABLED=true
# API only: draw observations as role edges between their own entities instead
# of hub nodes with entity leaves. Per-request override:
# `?observations=edge|node` on /cases/{id}/correlation and /cases/candidates/{key}.
AISOC_CORRELATION_GRAPH_EDGES=false
AISOC_INTERNAL_TOKEN=${INTERNAL_TOKEN}

# --- Soorin TKG second opinion (case workspace → TKG tab) ---
# Read-only toward the graph: the API calls graph/overview, knowledge/resolve and
# knowledge/context only. Ingestion is a separate, operator-run script.
# Unset values are not an error — the panel renders "not configured".
AISOC_FEATURE_TKG_EVALUATION=true
AISOC_TKG_URL=http://192.168.0.55:2516
AISOC_TKG_EMAIL=${TKG_EMAIL}
AISOC_TKG_PASSWORD=${TKG_PASSWORD}
AISOC_TKG_KB_ID=01a1e46e-4874-7052-97b6-4717a860e793
AISOC_TKG_TENANT=tenant-blue
AISOC_TKG_SOURCE_SYSTEM=splunk
AISOC_TKG_SOURCE_INSTANCE=splunk-e2e
AISOC_TKG_TIMEOUT_S=20
# Canonical winners per evaluation. Hidden dedup occurrence rows are not counted:
# a case with three winners and hundreds of repeats is still a three-alert case.
AISOC_TKG_MAX_ALERTS=40
AISOC_TKG_BUDGET_MS=20000
AISOC_TKG_CACHE_TTL_S=900
# Comma-separated TKG document ids holding synthetic/seed data. Facts from
# these can corroborate a case but never confirm it (confidence capped at 55).
AISOC_TKG_SYNTHETIC_DOC_IDS=

# Setup/lab only: let the case panel push alerts the graph does not know about.
# Off by default — enabling it makes one endpoint able to write to the TKG.
AISOC_TKG_ALLOW_SEND=false
AISOC_TKG_SOURCE_NAME=agentic-soc-manual-20261116
AISOC_TKG_SEND_DELAY_S=1.0
AISOC_TKG_SEND_MAX_ALERTS=25

# --- Web ---
NEXT_PUBLIC_API_URL=http://localhost:8000
NEXT_PUBLIC_REALTIME_URL=ws://localhost:8086
NEXT_PUBLIC_VAPID_PUBLIC_KEY=${VAPID_PUBLIC_KEY}
```

Before going to production, run through the [Hardening Runbook](https://github.com/SoorinSecurity/Agentic_SOC/blob/main/docs/runbooks/HARDENING.md) to make sure every secret has been rotated away from the example values above.
