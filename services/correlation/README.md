# AiSOC Correlation Engine (v2.0)

The canonical automatic case-creation path. It correlates raw alerts on
`alerts.llm_payload` alone — the immutable payload written by the Splunk
connector — and creates campaign cases through the API. The legacy producers
(agentic funnel, Tier-2 pivot / case policy, agent case promoter, fusion
incident correlator) stay in the tree behind retirement gates for rollback only;
this engine is the single writer, and the case kinds it deliberately does **not**
reproduce are listed under [Case kinds](#case-kinds-produced-vs-deliberately-retired).

Reference (pipeline, keys, scoring, ownership, measured results):
[`docs/architecture/correlation-engine.md`](../../docs/architecture/correlation-engine.md).
Architecture reference: [`docs/architecture/correlation-engine.md`](../../docs/architecture/correlation-engine.md).
Field contract: [`docs/correlation-alert-field-contract.md`](docs/correlation-alert-field-contract.md).

## Pipeline

```
alerts.llm_payload
   │  extract_keys()            pure, no I/O, provenance + weights
   ▼
weighted keys  (host / user / ip / domain / hash / process_guid / process_name / url / file / registry / command)
   │  observation_signature()   graph-based dedup, not dedup_hash
   ▼
Observation                    <shape> | the rule's own observation_key_columns
   │  L1 + L2 + L3  ≥ θ=3
   ▼
connected component            union-find over passing pairs
   │  canonicalise              soft-dedup losers → their winner
   ▼
POST /api/v1/cases/from-correlation
```

## Why it does not reuse `dedup_hash`

`dedup_hash` answers "is this the same alert content?". Campaign correlation
asks a different question: "are these different alerts the same *action*?".
The engine therefore groups on the topology of the action (which process
accessed which target, which user wrote which file). Eligible soft-dedup losers
may contribute witness context and provenance to correlation observations;
`_canonicalise` maps them to their winner, and they never become independent
Case members or entries in `aisoc_cases.alert_ids`.

## Case kinds: produced vs. deliberately retired

An alert can belong to **one** case only. Running the retired producers in
parallel with this engine meant two engines could claim the same alert and put
it in two cases, so the retired shapes were switched off on purpose instead of
being ported. They delivered little value on their own, and the single-writer
invariant (atomic claim on `alerts.correlation_owner`) is worth more than
keeping them.

| Case kind | Legacy producer | Produced now? | Where it stands |
|---|---|---|---|
| Multi-alert campaign from shared entities (host / user / IP / domain / hash / process GUID) | `services/api/app/services/agentic_funnel.py` (`creation_method='agentic_funnel'`) | **Yes** | This engine: weighted keys → observations → L1/L2/L3 ≥ θ, connected components, `creation_method='correlation-engine'` |
| Single-alert "incident" case for one eligible seed | `agentic_funnel.run_backfill` (`case_kind='incident'`) | **No, by design** | `case_skip_reason()` returns `below_min_case_alerts` (`AISOC_CORRELATION_MIN_CASE_ALERTS=2`) |
| Investigation checklist / Splunk SPL pivot tasks (`aisoc_case_tasks`) | `agentic_funnel._tasks_for` and `services/agents/app/workers/case_promoter.py` | **No** | `POST /cases/from-correlation` writes one system timeline comment (`services/api/app/services/emitters.py`) and no task rows |
| Escalated-true-positive case from triage | `services/agents/app/workers/case_promoter.py` | **No** | Triage no longer opens cases; evidence that overlaps still clusters here on its own keys |
| Tier-2 "IP pivot" campaign + runbook `case_created` | `services/api/app/services/tier2_ip_pivot.py` | **Partially** | An IP is a weighted key (private `2`, public `3`), so IP-sharing bundles still cluster; there is no pivot-specific runbook step |
| Tier-2 adaptive `create` / `extend` | `services/api/app/services/tier2_adaptive/case_policy.py` | **Partially** | Creation belongs to this engine; extension happens in `/cases/from-correlation` by `tags->>'campaign_key'` |
| Campaign megacase repair | `services/api/app/services/campaign_reconcile.py` | n/a | Manual analyst action only (`POST /cases/{id}/reconcile-correlation`, `dry_run=true` by default) |
| Exact duplicate case merge | `services/api/app/services/exact_dedupe.py` | n/a | Retired mutation; alert soft-dedup remains, and dedup losers are hidden occurrences linked to canonical winners |
| Fusion incidents | `services/fusion/app/services/correlator.py`, `incident_store.py` | n/a | Never wrote `aisoc_cases`; gated by `AISOC_LEGACY_FUSION_CORRELATOR` |

### Linkage rules, legacy vs. this engine

Both generations require **shared entity evidence**; neither opens a case from a
rule name / `search_name` alone.

| Signal | Legacy `score_campaign_link` | This engine |
|---|---|---|
| Threshold | `0.55` same family, `0.70` cross-family | `θ = AISOC_CORRELATION_THETA` (default `3`) |
| Shared host | `0.35` + temporal ≤ `0.15` + family `0.15` (≈ `0.56`, links) | weight `2`, plus L2 story/chain `+1` or L3 graph `+1` |
| Shared user | `0.25` | weight `2` |
| Shared private IP | `0.28` same family, `0.20` next to a host/user | weight `2` (needs L2 or L3 to reach θ) |
| Shared public IP | same ladder | weight `3` |
| Shared hash / process GUID | not a key | weight `3` |
| Same detection family | booster `+0.15` | no direct equivalent; a shared analytic story or kill-chain drives L2 |
| Rule name / `search_name` | booster context only | identity-map lookup + role/theme only, never an edge |
| Membership | pairwise against the seed, no transitive | connected components (transitive) |

Two consequences are intentional:

* A campaign needs **two or more** canonical alerts; a lone true positive stays
  an alert. Set `AISOC_CORRELATION_MIN_CASE_ALERTS=1` only if that trade is
  wanted.
* Risk-threshold alerts are no longer forced into "supporting only": they carry
  the `general-intrusion` theme and take part like any other evidence.

Adding one of these shapes back belongs in **this** engine, behind the same
claim lock — not in a re-enabled legacy producer.

## Rule catalog (what each Splunk rule actually emits)

The engine must work for **every** rule a tenant runs, not for the handful of
rules that happened to be in a test corpus. A Splunk saved search declares the
columns it returns, and the 2000+ ESCU rules disagree about their names
(`dest` / `dvc` / `Computer` / `src_ip`; `process_guid` / `SourceProcessGUID`;
`user` / `user.username`). Guessing entities from field names is what made
`3cx.com` a "common domain" and could read an EKS rule's `user.groups{}` as a
host.

`app/data/splunk_rule_catalog.json` removes the guessing. It is generated from a
`security_content` checkout, one record per saved search:

| Field | Meaning |
|---|---|
| `output_fields` | Columns the SPL returns, in pipeline order, after `tstats`/`stats`/`table`/`rename`/`eval`/`rex`/`lookup`/`spath`/`drop_dm_object_name` |
| `output_fields_known` | `false` when the SPL cannot be analysed (`inputlookup`, `join`, a raw base search with no `stats`) — the list is then empty rather than invented |
| `field_kinds` | Which output columns are entities, and of which canonical kind (19 kinds, including typed user agent, signature, email, service, cloud resource, certificate, and registry value entities) |
| `threat_object_types` | Raw security-content field → declared threat-object type provenance; unknown future types fail the catalog check |
| `observation_shape` | The action the rule describes: `process_exec`, `process_injection`, `smb_write`, `file_identity`, `network_flow`, `account_activity`, `host_activity`, `registry_activity`, `risk_correlation`, `generic` |
| `observation_key_columns` | The ordered subset of *that rule's own* columns that builds its Observation key |

The data ships twice, on purpose: the `security_content` checkout is not part of
this repository, so a deployment must never depend on it being present.

* `app/data/splunk_rule_catalog.json` — runtime copy read by
  `app/services/rule_catalog.py` (`get_catalog().observation_key_columns(rule_name)`),
  so a cycle never pays a database round trip to learn a rule's schema. Lookup
  matches the Splunk saved-search name (`ESCU - <name> - Rule`) and the raw
  security_content name, case-insensitively.
* `correlation_rule_catalog` (migration `096`) plus its seed
  (`097_correlation_rule_catalog_seed.sql`: all 2181 rows in one
  `jsonb_to_recordset` statement, written one rule per line so the file is
  reviewable and diffable) — the same rows in Postgres for SQL
  inspection, e.g. "which rules emit `RelativeTargetName`?". Global reference
  data: no `tenant_id`, no RLS. The seed is a migration because an applied
  migration is never re-executed; a refreshed catalog is therefore a *new* seed
  file, not an edit of the old one. Migration `098` adds the provenance columns
  used by rules learned at runtime (see below).

The catalog says what a rule *emits*. `correlation_rule_identity_maps` (090)
still says which fields an operator wants *mined* for a tenant, and keeps
precedence when both exist.

### Observation keys

`observation_signature()` builds an observation's dedup key from
`observation_key_columns` of that rule — never from a hardcoded signature per
rule family:

| Shape | Key |
| --- | --- |
| `process_injection` | `process_injection \| host \| SourceProcessGUID \| TargetProcessGUID` |
| `smb_write` | `smb_write \| host \| src_user \| RelativeTargetName \| ShareName` |
| `process_exec` | `process_exec \| host \| process_guid \| process_name` |
| `network_flow` | `network_flow \| src \| dest \| domain` |
| `risk_correlation` | `risk_correlation \| risk_object` |
| rule with no schema | `entity \| technique \| sha1(strong keys)` |
| no entities at all | `alert \| <alert_id>` (never merges) |

Four rules keep the keys honest: a column with no value is dropped rather than
replaced by a placeholder; key columns come from the rule's *declaration*, not
from whatever fields one alert happened to carry (otherwise one payload could
reshuffle a whole tenant's campaigns); a key column must be justified by its
name, so a free-text `Description` that happens to carry a URL is evidence, not
identity; and a URL is a key column only when the rule has no endpoint column —
CRL/OCSP paths are per-request, and keying on them split one rule's 161 alerts
into 161 observations.

### The retired wildcard

`correlation_rule_identity_maps` used to carry a single `ESCU - *` row (seeded
by 090) that applied five corpus slices' field names to every ESCU rule. Because
a map is a *closed* taxonomy, it did not merely fail to help: it dropped every
column it did not list, so a rule's `src_domain` or `ShareName` was never mined.
Migration `096` deletes that row. The engine now mines each rule with the field
set its own schema declares (`RuleSchema.identity_fields()`), and falls back to
name-based mining only when a rule has no catalogued entity column at all.

```bash
# regenerate from a security_content checkout (needs the dev-only PyYAML dep)
cd services/correlation
python -m app.scripts.build_rule_catalog \
    --source /path/to/security_content \
    --out app/data/splunk_rule_catalog.json \
    --sql-out ../api/migrations/097_correlation_rule_catalog_seed.sql --stats
```

The generated `--sql-out` migration is the **only** write path for content rules:
apply `096` (table) and then the seed, which is a single `jsonb_to_recordset`
`INSERT … ON CONFLICT (rule_name) DO UPDATE`, so re-applying it is idempotent.
There is deliberately no separate loader script — a second writer for the same
table drifts from the seed the moment either one is updated.

Current coverage (`catalog_version` 3): 2166 of 2181 rules have a derived field
set and 15 are recorded with an unknown SPL schema. The pinned corpus contains 27
declared threat-object types; all map into the 19-kind vocabulary, and 903 rules
carry non-empty `threat_object_types` provenance in the generated seed.

The analyser takes the **last schema-determining command**, not the first:
`… | inputlookup x | table a, b` emits exactly `a, b`, and
`tstats … | join [tstats … | fields a, b]` emits both sides. Constructs that
defeat enumeration are recorded as such rather than given a made-up column
(`stats values(*) as *`, `table *`, a bare `inputlookup`, a raw-event base
macro): those rules fall back to learning from the alert itself at runtime.

### Rules the catalog does not know

A tenant can run a saved search the catalog has never seen: a custom rule, a
newer detection, a per-tenant copy under a different name. The engine resolves a
schema for **every** rule it meets, in this order:

1. the resolver's LRU/TTL cache (process memory);
2. `correlation_rule_catalog` — the seeded rows plus anything learned earlier;
3. the shipped JSON artifact;
4. derivation from the alert itself: `llm_payload.rule.spl` when the SPL can be
   analysed. When it cannot, the payload's `alert_fields` are only a field list —
   it says which columns exist, not which one identifies the action — so the
   resolver asks the catalog `rules_emitting(field)` for every column and
   borrows the `observation_shape` + `observation_key_columns` of the catalogued
   rule sharing the most columns (minimum two, covering ≥ half the payload's
   columns; only key columns the payload actually carries are adopted). Such a
   row is recorded as `derived_from = 'catalog_neighbors'` with
   `output_fields_known = false`, and a resemblance too thin to be evidence falls
   back to the plain `alert_fields` schema;
5. nothing — extraction still classifies payload values by shape, so an
   unresolvable rule degrades to the previous behaviour instead of dropping data.

A rule learned at step 4 is written back to `correlation_rule_catalog` with
`source = 'runtime'`, `derived_from` (`spl`, `alert_fields` or `catalog_neighbors`), `sample_alert_id`
and `learned_at`, so the next process start finds it at step 2 and the row can be
audited against the alert that taught it. The insert is `ON CONFLICT DO NOTHING`:
a heuristic never overwrites a curated row, and two replicas learning the same
rule at once is harmless.

Offline and runtime derivation are the same code (`app/normalizer/spl_schema.py`),
so a rule learned from its own SPL gets the identical `output_fields`,
`field_kinds`, `observation_shape` and `observation_key_columns` that
`build_rule_catalog.py` would have produced for it.

The cache is per process, bounded and expiring, so an operator's SQL fix reaches
the engine within minutes without a restart. Negative answers are cached too —
otherwise a rule with nothing to derive would re-run derivation and re-query the
catalog for every one of its alerts.

| Setting | Default | Meaning |
|---|---|---|
| `rule_schema_cache_size` | `100` | maximum rules held in RAM per process |
| `rule_schema_cache_ttl_seconds` | `600` | how long a resolved schema is trusted |
| `rule_schema_learning_enabled` | `true` | write unknown rules back to the table; `false` falls through to step 5 |

Schema resolution is advisory: `ExtractedKeys` records the resolved
`observation_shape`, `schema_key_columns` and `schema_source`, while extraction
still classifies every payload value by shape. A missing or wrong schema can
therefore never hide an entity, and a resolver failure (database down, unusable
SPL) leaves the cycle running on the previous behaviour.

A learned schema is also what mines the alert: its `field_kinds` become the
rule's identity map across all 19 canonical kinds, so a rule nobody catalogued
is read with the columns it actually emits from the first
alert onward.

## Running

```bash
# full stack
docker compose up -d correlation

# local, against the dev database
cd services/correlation
python -m pytest                     # pure tests, no services required
python -m app.worker                 # background loop

# + the 3 DB-backed engine tests (ledger upsert union, case-link reconcile, and
# a full cycle that publishes the ambient report). They clone the deployed
# tables into a throwaway `correlation_test_*` schema with
# CREATE TABLE ... (LIKE ... INCLUDING ALL) and drop it again, so the SQL runs
# against the real column/constraint shapes and no row outside that schema is
# touched. They skip when no DSN is set.
export CORRELATION_TEST_DSN="$DATABASE_URL"   # the dev script exports the Docker Postgres
python -m pytest tests/test_engine_db.py
```

The service needs `DATABASE_URL` and `API_SERVICE_URL`. `AISOC_INTERNAL_TOKEN`
can authenticate the correlation-to-API internal call. The tenant is carried
separately in `X-Tenant-Id`; no tenant-bound API key is required.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AISOC_CORRELATION_OWNER` | `graph_engine` | Value written to `alerts.correlation_owner` |
| `AISOC_CORRELATION_STREAMING_MODE` | `enforce` | `shadow` records decisions without mutation; `enforce` atomically applies STRONG Case attachments |
| `AISOC_CORRELATION_THETA` | `3` | Minimum score to link two observations |
| `AISOC_CORRELATION_LOOKBACK_HOURS` | `72` | Context window |
| `AISOC_CORRELATION_MIN_CASE_ALERTS` | `2` | Distinct canonical alerts needed to open a case (1 lets one repeated detection become a "campaign") |
| `AISOC_CORRELATION_ATTACH_THRESHOLD` | `4` | Score required to attach one alert to an existing Case |
| `AISOC_CORRELATION_ATTACH_MIN_EVIDENCE_GROUPS` | `2` | Independent evidence groups required for STRONG attachment |
| `AISOC_CORRELATION_ATTACH_AMBIGUITY_MARGIN` | `2` | Minimum score gap to distinguish the winning Case |
| `AISOC_CORRELATION_ACTIVE_CASE_MAX_CANDIDATES` | `32` | Maximum open Cases considered per new observation |
| `AISOC_CORRELATION_REASSESSMENT_MAX_ALERTS` | `100` | Historical `no_case` work items processed per cycle |
| `AISOC_CORRELATION_REASSESSMENT_MAX_CANDIDATES` | `500` | Historical candidate cap per token/version trigger |
| `AISOC_CORRELATION_LOCAL_HUB_ABSOLUTE` | `50` | Minimum host degree before the host-only pair gate can apply |
| `AISOC_CORRELATION_LOCAL_HUB_RATIO` | `0.25` | Minimum share of the window before a high-degree host is treated as a hub |
| `AISOC_CORRELATION_LOCAL_HUB_MIN_OBSERVATIONS` | `20` | Minimum sample size before ratio-based host veto is evaluated |
| `AISOC_CORRELATION_POLL_SECONDS` | `60` | Idle worker cadence |
| `AISOC_CORRELATION_BUSY_POLL_SECONDS` | `5` | Busy worker cadence while queued correlation work remains |
| `AISOC_CORRELATION_CLAIM_TTL_MINUTES` | `15` | Stale-claim recovery window |
| `AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED` | `false` | Project observations into Neo4j; PostgreSQL/in-memory graphs are separate |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MODE` | `off` | `off`, `shadow`, or `enforce` for typed cross-cycle evidence |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_TIMEOUT_SECONDS` | `5.0` | Neo4j read timeout; local scoring continues on timeout |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_RESULTS` | `5000` | Bounded, deterministic candidate-read result cap |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_HUB_DEGREE` | `50` | Weak-entity degree ceiling used by Neo4j candidate reads |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_PATH_SPAN_SECONDS` | `259200` | Maximum first-seen span across a typed Neo4j path |
| `AISOC_CORRELATION_NEO4J_CROSS_CYCLE_ENABLED` | `false` | Permit a persisted prior-cycle Observation as a path pivot |

For streaming Case attachment, `shadow` records candidate/attach decisions without changing membership, while `enforce` applies STRONG decisions atomically and leaves WEAK/AMBIGUOUS decisions for analyst review. Search-window metadata is always provenance-only; no search-window mode flag exists. Correlation currently has no Kafka consumer, so Kafka wake-up variables are not part of its configuration.

For Neo4j candidate lookup, `off` uses only the local PostgreSQL-ledger graph. `shadow` reads and reports
Neo4j path evidence without changing membership. `enforce` accepts a path only
after local L1, time-quality, normalizer-version, tenant, and hub validation; it
adds L3 to an existing local pair and never creates a Case by itself. The local
attack-chain annotation cannot replace scored connected components. Process
GUID projection is host-scoped, and the destructive live reconcile execute path
is disabled.

## Operational endpoints

| Route | Purpose |
|---|---|
| `GET /healthz` | HTTP liveness only |
| `GET /readyz` | Database, tenant count, graph state, and persisted worker heartbeat |
| `GET /metrics` | Prometheus |
| `POST /v1/run` | Run one cycle for every tenant in the window |
| `POST /v1/run/{tenant_id}` | Run one cycle for a single tenant (backfill / verification) |
| `GET /v1/diagnostics/{tenant_id}` | Ambient keys and the pairs they vetoed in that tenant's **last cycle in this process** (404 until a cycle runs; not persisted history) |

`POST /v1/*` is guarded by `AISOC_INTERNAL_TOKEN`; in production an unset token
returns 503 rather than opening the endpoint.

### Worker observability

The worker persists instance and per-tenant cycle state in migration
`102_correlation_worker_status.sql`. Required database reads and writes now
raise an explicit `SafeDbUnavailableError` instead of treating a pool timeout as
an empty tenant set or successful write. `/readyz` reports `ready`, `disabled`, or
503 for missing/stale/degraded/stopped heartbeat state. `/api/v1/health/pipeline`
and `/cases` consume the same worker heartbeat; they do not infer a healthy
correlation service from the presence of alerts or cases.

A stopped worker, stale heartbeat, database outage, or disabled worker is
expected to be red or unavailable. Operators should inspect
`correlation_worker_status.last_error` and `correlation_tenant_status.last_error`
in PostgreSQL before triggering a manual cycle.
