# Correlation engine

The graph correlation engine (`services/correlation`) turns a stream of
individual alerts into campaign cases. It is the canonical automatic
case-creation path: legacy producers are feature-gated and stay behind their
retirement defaults, while the engine owns alert claims and opens cases through
`POST /api/v1/cases/from-correlation`.

This file is the reference for the engine. The case object itself (lifecycle,
state machine, promotion gates) is in
[case-lifecycle.md](case-lifecycle.md); the analyst-facing surface is described
in [the console docs](../../apps/docs/docs/concepts/cases.md).

| Concern | File |
| --- | --- |
| Key extraction (pure, no I/O) | [`services/correlation/app/normalizer/extract_keys.py`](../../services/correlation/app/normalizer/extract_keys.py) |
| Action signatures and roles | [`observations.py`](../../services/correlation/app/services/observations.py), [`normalizer/roles.py`](../../services/correlation/app/normalizer/roles.py) |
| Scoring, components | [`scoring.py`](../../services/correlation/app/services/scoring.py) |
| Claim, cycle, case creation | [`engine.py`](../../services/correlation/app/services/engine.py) |
| Frequency baselines | [`frequency.py`](../../services/correlation/app/services/frequency.py) |
| Cycle diagnostics | [`diagnostics.py`](../../services/correlation/app/services/diagnostics.py) |
| Read-side projection | [`services/api/app/services/candidate_discovery.py`](../../services/api/app/services/candidate_discovery.py) |

## 1. Why a second engine

The legacy promoter decides from **one alert's** triage verdict and links
siblings by host/IP/user inside a 48-hour window. That is a reasonable triage
shortcut and a poor campaign detector: the alert that trips it is not
necessarily the one that describes the intrusion, and soft-dedup losers either
flood the case or get dropped.

The graph engine asks a different question from a different input:

- **Dedup** answers *"is this the same alert content?"* (`dedup_hash` in Fusion).
- **Correlation** answers *"are these different alerts the same attacker
  action, and is this action one campaign?"*

So the engine ignores `dedup_hash` entirely. It reads `alerts.llm_payload` — the
immutable payload the connector wrote — extracts entities and the shape of each
action, and groups actions by the topology of what they touched.

## 2. Pipeline

```
alerts.llm_payload
  │  extract_keys()          pure: value-shaped typing, provenance, weights, time_quality
  ▼
weighted keys                19 typed kinds: host/user/network identity, process/file/registry/command evidence, and typed email/service/cloud/certificate artifacts
  │  observation_signature() graph-based dedup (not dedup_hash)
  ▼
(:Observation)               LSASS pair · SMB user+minute+target · file hash · entity set
  │  candidate index          local inverted token index; no all-pairs allocation
  ├  Neo4j shadow/enforce     optional typed cross-cycle L3 evidence only
  ▼
L1 + L2 + L3 ≥ θ=3            local scoring + validated external evidence
  ▼
connected component          union-find over passing pairs; no ingest-batch override
  │  canonicalise           exclude dedup losers / keep canonical winners
  ▼
POST /api/v1/cases/from-correlation
```

Postgres is the source of record: the engine claims rows from `alerts`,
resolves each to its `llm_payload`, and keeps a durable
`correlation_observations` ledger. Kafka (`AISOC_CORRELATION_KAFKA_ENABLED`) is
only a wake-up hint, so the engine runs without a broker and every test is
deterministic. Neo4j holds the queryable `(:Observation)` layer and can supply
bounded typed cross-cycle paths, but it never owns component membership or Case
state. A graph outage, timeout, or stale projection degrades to the local
PostgreSQL-ledger score and is recorded in diagnostics.

Attack-chain detection annotates an already-scored component. It cannot replace
normal connected components, and `created_at`, rule count, or technique count
alone cannot create a campaign. `alert_time_fallback` cannot supply reliable
chronology. High-degree host-only pairs are vetoed unless a strong corroborating
typed identity/path exists. Host-local evidence (`process_guid`, process name,
file, registry key, command, service, and registry value) uses the same
`host|value` token in local scoring and Neo4j projection, so reusable values
cannot join observations on different victims. Weight-one artifacts remain
available for direct veto diagnostics but are excluded from the L3 path index.

## 3. What is read from the payload

`extract_keys()` consumes `llm_payload` only, never the denormalised
`alerts.hostname` / `src_ip` columns — those are connector projections, and for
a Splunk notable the `host` column is index metadata.

| Payload path | Used as |
| --- | --- |
| `event_time`, `alert_time`, `event_time_source` | time quality (`first_event` vs `alert_time_fallback`) |
| `rule_name`, `severity` | observation metadata; role assignment runs on the rule name |
| `annotations.mitre_attack` / `.analytic_story` / `.kill_chain_phases` | L2 only — techniques never become entity keys |
| `entity` + `entity_type`, `risk_object` + `risk_object_type` | typed entity |
| `alert_fields.*` | entity keys — every string field is walked; the value shape decides, the field name is a tie-breaker |
| `alert_fields.dest` / `dvc` / `dest_nt_host` / `Computer` / `hostname` | event host (highest-priority victim identity) |
| `alert_fields.SourceProcessGUID` / `TargetProcessGUID` | `process_guid`, scoped to the host |
| `alert_fields.process_hash` / `sha256` / `md5` | `hash` |
| `alert_fields.RelativeTargetName` / `ShareName` | SMB signature input, not a key |
| `rule.title` / `description` / `spl` / `macro_definitions` | skipped free text |

**The `host` trap.** For Splunk-shaped payloads (`_is_splunk_payload`: at least
four of `alert_time`, `date_context`, `time_window`, `annotations`,
`alert_fields`, `rule_name`) the bare `host` field and
`_meta.indexer_host` are dropped, and so is any `entity` / `risk_object` equal
to them. Indexer identity is identical on every alert; treating it as the victim
merges unrelated incidents.

`time_quality` gates context: with `alert_time_fallback` the alert cannot seed a
new candidate and earns no L2/L3.

### 3.1 Per-rule schema: the rule catalog

Field-name hints are a fallback, not a contract. A saved search already declares
which columns it returns, and the 2000+ ESCU rules disagree about their names
(`dest` vs `dvc` vs `Computer` vs `src_ip`; `process_guid` vs
`SourceProcessGUID`; `user` vs `user.username`). `app/data/splunk_rule_catalog.json`
— generated from a `security_content` checkout by
`app/scripts/build_rule_catalog.py` — records, per saved search, the columns its
SPL emits and the subset that should key an Observation:

| Catalog field | Consumer |
| --- | --- |
| `output_fields` | which payload keys the rule can actually produce |
| `field_kinds` | output column → entity kind, so `user.groups{}` is never a host |
| `observation_shape` | the action: `process_exec`, `process_injection`, `smb_write`, `file_identity`, `network_flow`, `account_activity`, `host_activity`, `registry_activity`, `risk_correlation`, `generic` |
| `observation_key_columns` | the ordered columns that build the dedup key for that shape |

Derivation is static and conservative: `output_fields_known=false` marks the SPL
that cannot be enumerated, so an unknown schema is recorded as unknown rather
than guessed. The analyser follows the **last** schema-determining command —
`… | inputlookup x | table a, b` emits `a, b`, and a `join`/`append` whose
subsearch is analysable emits the union of both sides (the `tstats … | join
[tstats … | fields …]` pattern ESCU uses heavily). Wide projections
(`stats values(*) as *`, `table *`), a bare `inputlookup`, an `appendpipe` over
an unknown base and a raw-event base macro stay unknown by design: their output
is every field the event happens to carry. Of 2181 rules, 2167 have a derived
field set, 10 carry no recognisable entity column at all and 14 remain unknown.

Precedence is unchanged: an operator mapping in `correlation_rule_identity_maps`
(tenant-exact → global-exact → tenant-pattern → global-pattern) wins over the
catalog, and the catalog wins over name-based guessing. The catalog is global
reference data (no tenant column, no RLS); the same rows are queryable in
Postgres as `correlation_rule_catalog` (consolidated foundation migration `096`; canonical 2181-rule seed in `097`). These two migrations are designed for both Docker initdb and API migration runner execution on fresh databases.

A rule the catalog does not know is resolved at runtime by
`app/services/rule_schema_resolver.py`: LRU/TTL cache → `correlation_rule_catalog`
→ the JSON artifact → `llm_payload.rule.spl` → **catalog neighbours** →
`llm_payload.alert_fields`. The neighbour step exists because a field list says
what an alert carries, not which column identifies the action: when the rule's
search is unanalysable, `rules_emitting(field)` is asked for every column of the
payload and the catalogued rule sharing the most columns (≥ 2, covering ≥ half
the payload's columns) donates its `observation_shape` and its key columns —
restricted to columns the payload actually has. Provenance is
`derived_from = 'catalog_neighbors'` (migration `101`).
Offline and runtime derivation share one implementation
(`app/normalizer/spl_schema.py`), so a learned rule gets the same schema the
generator would have produced. Learned rows are written back with
`source = 'runtime'`, `derived_from` and `sample_alert_id` (migration `098`), and
`ON CONFLICT DO NOTHING` keeps a heuristic from overwriting a curated row; the
cache (`rule_schema_cache_size` / `rule_schema_cache_ttl_seconds`, default 100
rules / 600 s) keeps a cycle from touching the table per alert, while the TTL
still picks up an operator's fix without a restart.

Resolution is advisory, never a gate. `ExtractedKeys` records
`observation_shape`, `schema_source` and `schema_key_columns` for the observation
layer, but extraction keeps classifying every payload value by shape, so a
missing or wrong schema cannot hide an entity, and a resolver failure leaves the
cycle on the previous behaviour.

## 4. Node vocabulary

The vocabulary is **closed and value-shaped**, not field-shaped. A Splunk rule
may emit any fields it likes; those fields never become node kinds, their values
are classified into the canonical 19-kind vocabulary, and anything that is not one
of those shapes is deliberately not a node. The type map is generated from all 27
`security_content` `threat_objects[].type` values; unknown future types fail the
catalog checker instead of being silently guessed.

| Node kind | Source shape | Edge to the observation | Weight |
| --- | --- | --- | --- |
| `observation` | one deduplicated attacker action | — | — |
| `host` | event host | `OBSERVED_ON` | 2 (1 for a hub) |
| `user` | account, SID | `INVOLVES_USER` | 2 (1 for SYSTEM SIDs, machine and ambient accounts) |
| `ip` | IPv4/IPv6, `::ffff:` folded | `USES_IP` | 3 public / 2 private / 0 CDN or tunnel |
| `domain` | FQDN, URL host | `QUERIED_DOMAIN` | 3 threat-intel / 2 unknown / 1 well-known or ambient / 0 tunnel prefixes |
| `hash` | MD5/SHA1/SHA256 | `MATCHES_HASH` | 3 rare / 2 common |
| `process_guid` | Sysmon `ProcessGuid` and friends | `INVOKES_PROCESS` | 3, always |
| `process_name` | Executable/process identity | `INVOLVES_PROCESS` | 2, host-scoped |
| `url` | bounded URL without query/fragment | `USES_URL` | 2 |
| `file` | File name/path identity | `TOUCHES_FILE` | 2, host-scoped |
| `registry` | Registry key/object | `WRITES_REGISTRY` | 2, host-scoped |
| `command` | bounded command invocation | `EXECUTES_COMMAND` | 2, host-scoped |
| `user_agent` | declared HTTP/client user agent | `USES_USER_AGENT` | 1, ambient when weak |
| `signature` | declared analytic/IDS signature | `MATCHES_SIGNATURE` | 1, ambient when weak |
| `email_address` | sender/recipient address | `INVOLVES_EMAIL` | 2 |
| `email_subject` | bounded email subject | `MATCHES_EMAIL_SUBJECT` | 1, ambient when weak |
| `service` | service identity | `USES_SERVICE` | 2, host-scoped |
| `registry_value` | typed registry value | `USES_REGISTRY_VALUE` | 1, host-scoped |
| `cloud_resource` | bucket/account/cloud resource | `TARGETS_CLOUD_RESOURCE` | 2 |
| `certificate` | certificate serial | `USES_CERTIFICATE` | 2 |
| `key` (fallback) | a kind this build does not know | `CONTRIBUTES_KEY` | as scored |

Classification runs **typed field hint before lossy path/text rejection** for
catalog-declared file, registry, command, user-agent, signature, email, service,
cloud-resource, and certificate fields; otherwise it runs shape before field name:
skip fields → GUID → SID → IP → hash → URL/FQDN → field hint. Values are normalised
first (lowercase, GUID braces stripped, `::ffff:` stripped, trailing DNS dot
removed); an FQDN host also emits its short name as an alias capped at weight 2,
so the short form can never outweigh the full one.

Nothing else can be a node: untyped paths and free-text/bulk columns (`_raw`,
`spl`, `title`, unrestricted script blocks, …), numbers,
placeholders, loopback and unroutable addresses, system SIDs, CDN ranges,
`isatap.` / `teredo.` tunnels, and the documented `SYSTEM_PROCESSES` list.
Mining those is how a keyword collision becomes a phantom entity.

Host-local kinds are **scoped** (`kind:<host>|<value>`). This includes
`process_guid`, process name, file, registry key, bounded command, service, and
registry value. The lab corpus reuses synthetic process GUIDs across domain
controllers, and process names such as `powershell.exe` appear across unrelated
hosts; host scope prevents either from becoming a cross-victim campaign key.

### Adding a kind

A new kind must be added everywhere or the console and the engine disagree:

1. `extract_keys.py` — `KINDS`, `_classify`, `_weight`, and its hint set.
2. `observations.py` — is it a signature input or a scoring key?
3. `candidate_discovery._build_graph` — the token → (node kind, edge kind) entry.
4. `CandidateGraphView.KIND_META` — label, colour, canvas shape, size, hint
   (the legend chip and the canvas both read this table).
5. Docs and tests (`tests/test_extract_keys.py`; frontend tests if the legend
   moves).

Stored tokens keep their old kind, so a rollout affects only newly extracted
keys. Back-filling is a re-normalisation of `llm_payload`, not a migration.

## 5. Graph-based deduplication

`observation_signature()` groups alerts into one `(:Observation)` by the
topology of the action, not by a content hash. The key is built from the rule's
own `observation_key_columns` (see §3.1), so it follows the rule's schema rather
than a hardcoded signature per rule family:

| Shape | Signature |
| --- | --- |
| `process_injection` | `process_injection \| host \| SourceProcessGUID \| TargetProcessGUID` |
| `smb_write` | `smb_write \| host \| src_user \| RelativeTargetName \| ShareName` |
| `process_exec` | `process_exec \| host \| process_guid \| process_name` |
| `network_flow` | `network_flow \| src \| dest \| domain` (a URL only when the rule has no endpoint column) |
| `risk_correlation` | `risk_correlation \| risk_object` |
| rule with no schema | `entity \| technique \| sha1(strong non-GUID keys)` |
| no entities | `alert \| <alert_id>` (never merges) |

Three properties are load-bearing. A column with no value is dropped, not
replaced by a placeholder, so a payload missing `TargetProcessGUID` still dedups
on host + source GUID. Key columns are chosen from the rule's *declaration*, so
a field that only one alert happened to carry cannot reshape the key of every
other alert of that rule. And a key column must be justified by its name: a
free-text `Description` whose value looks like a URL is evidence, not identity.

Signatures are bounded to 512 characters (`bounded_key()`): a Splunk
`process_hash` can carry a multi-line blob of every hash of a file, and an
unbounded key made the whole case bundle fail validation with
`payload_too_large`. Over-long keys keep a readable prefix plus a stable
`|#<sha256 prefix>`, so two alerts still share an observation exactly when they
did before.

Roles (`normalizer/roles.py`) label an observation (`credential_access:*`,
`lateral_movement:*`, `general:intrusion`, …) and provide one hard veto: two
distinct C2 frameworks never merge, whatever the score.

## 6. Scoring

```
score = min(Σ weight(shared keys), 18)        L1
      + 1 if a story / kill-chain / technique test passes, and L1 ≥ 2   L2
      + 1 if a real 3-hop path exists, and L1 ≥ 2                       L3
pair is linked when score ≥ θ = 3
```

- **L3 is a real 3-hop path** (`A–K1–C–K2–B` through a *third* observation, two
  distinct keys). Firing on any shared key would be a constant `+1` for every
  pair with L1 ≥ 2, i.e. θ = 2 — the value measured as almost always a false
  positive.
- **L2 uses analytic story, phase progression and technique difference**, never
  wall-clock proximity, and only when both sides carry rule event times.

**Ambient values are not evidence on their own.** A key is ambient when it is
weak and its kind is a high-reuse/typed-weak kind (`host`, `user`, `domain`, user
agent, signature, email address/subject, service, registry value, cloud resource,
or certificate). IPs and hashes are never ambient; medium/strong typed artifacts
remain usable evidence. Ambient detection is absolute
(`H_HUB=500`, `T_USER_COMMON=50`, `T_COMMON_DOMAIN=100` per 30 days) **and**
relative — a `domain` on ≥ 25 % of the window's alerts (from 8 alerts up) is
tenant-wide even when it sits far below the absolute bar. Hosts keep only the
absolute bar: the victim of a single-host campaign legitimately appears on every
alert.

Ambient keys are suppressed from L1 (kept on the pair at weight 0, so the
inspector still explains the link), and a pair whose shared keys are **all**
ambient is vetoed (`ambient_keys_only`). Without that rule three weak ambient
values sum to exactly θ = 3, and a tenant-wide AD domain plus two hub hosts
correlated unrelated activity with itself. Measured on the 166-notable corpus:
injecting the tenant's domain into every payload leaves the run identical while
vetoing the 1 487 pairs that share only it
(`test_a_tenant_wide_domain_changes_nothing`).

Every cycle can be explained: `GET /v1/diagnostics/{tenant_id}` returns the
ambient keys with their frequency, share and the rule that flagged them, plus
the vetoed pairs with both roles. It describes the tenant's **last cycle in the
process** (404 until one runs) and is not persisted history.

## 7. Owned alerts and case creation

The engine claims an alert atomically (`correlation_owner` = its
`AISOC_CORRELATION_OWNER`, default `graph_engine`) with `FOR UPDATE SKIP LOCKED`,
so one alert can never land in two cases. Rows claimed by the retired promoter
still carry `legacy`; both values are honoured when ownership is checked.

Stale claims are retried after `AISOC_CORRELATION_CLAIM_TTL_MINUTES` (default `15` minutes);
`correlation_state='error'` is retried on the next cycle.

`_claim` never resurrects consumed work: `funnel_stage='deduplicated'`,
`canonical_alert_id IS NOT NULL`, and the terminal `cased` state remain excluded
from independent ownership claims. This prevents a loser from being re-offered
as a new alert after its canonical winner was processed.

That claim guard is deliberately different from evidence selection. In normal
correlation, `_load_context` includes eligible, unowned soft-dedup losers as
witness context even when their correlation state is already `no_case` or
`deferred`; tenant scope, `case_id IS NULL`, disposition, and triage-age guards
still apply. Rebuild snapshots and seeds eligible loser rows regardless of when
exact dedup ran. `_canonicalise` maps them to their winner, so they can inform
scoring and observation provenance without becoming independent Case members.
`correlation_state` only records engine outcomes (`claimed | cased | no_case |
error | deferred | suppressed`); dedup is not a correlation outcome and never
writes that column. Migration 120 normalized legacy `deduplicated` /
`deduplicated_into_case` rows: cased witnesses became `cased`, uncased losers
became NULL.

`POST /api/v1/cases/from-correlation` is the write path. It is tenant-scoped and
guarded by a dedicated API-key scope, `cases:write:correlation`.

| Guarantee | Behaviour |
| --- | --- |
| Unknown / foreign alert id | `422 unknown_or_foreign_alert_ids` |
| Only soft-dedup losers | `422 no_eligible_alerts` |
| Alert already owned elsewhere | dropped from membership, counted in `alerts_ignored`; `422 alerts_already_cased` when nothing is claimable |
| New case with fewer than 2 claimable alerts | `422 single_alert_campaign` (extending an existing case by one alert is allowed) |
| Same open campaign key | `201` with `created: false`, same case id, alert linked |
| New campaign | `201` with `created: true`, `aisoc_cases` row + UUID `alerts.case_id` |

**Deduplicated alerts are witness context, not independent Case members.** They
remain alert rows with occurrence metadata and their IDs are retained in the
correlation observation ledger as provenance. Only canonical winners are
submitted as Case members and enter `aisoc_cases.alert_ids` or the case-scoped
observation-member projection. This lets correlation use a loser to explain a
relationship without counting the duplicate as an independent member.

A soft-dedup winner can represent losers in several components. Components are
processed strongest-first and a winner is assigned to the first component that
needs it, so the same two alerts cannot be written into two cases.

Every case records which writer produced it (`aisoc_cases.creation_method`,
migration 075): `correlation-engine` for this engine, `manual` for cases an
analyst opens through `POST /api/v1/cases`, and `agentic_funnel` on the cases
left behind by the retired backfill.

### Case kinds this engine produces

Automatic case creation has a single owner, so the retired producers stay
switched off rather than running in parallel: an alert claimed by two engines is
an alert in two cases. What this engine reproduces, and what it deliberately
does not, is fixed:

| Case kind | Legacy producer | Produced now? |
| --- | --- | --- |
| Multi-alert campaign from shared entities (host / user / IP / domain / hash / process GUID) | agentic funnel | **Yes** — this engine, `creation_method='correlation-engine'` |
| Single-alert "incident" case | agentic funnel (`case_kind='incident'`) | **No** — `AISOC_CORRELATION_MIN_CASE_ALERTS=2` |
| Investigation checklist / Splunk SPL pivot tasks (`aisoc_case_tasks`) | agentic funnel, agent case promoter | **No** — one system timeline comment only |
| Escalated-true-positive case from triage | agent case promoter | **No** |
| Tier-2 "IP pivot" campaign + runbook `case_created` | `tier2_ip_pivot` | **Partially** — an IP is a weighted key, but there is no pivot-specific runbook step |
| Tier-2 adaptive `create` / `extend` | `tier2_adaptive.case_policy` | **Partially** — creation here, extension through `tags->>'campaign_key'` |
| Campaign repair, duplicate case merge, fusion incidents | `campaign_reconcile`, `exact_dedupe`, fusion correlator | n/a — none of them created a case through this engine |

The 0.55 / 0.70 legacy thresholds versus θ and the key weights, plus the
per-producer retirement notes, live in
[`services/correlation/README.md`](../../services/correlation/README.md#case-kinds-produced-vs-deliberately-retired).

### Coverage repair

The case view rebuilds observations from the ledger, and `_load_context` skips
cased alerts — so a ledger row rewritten under a different key could leave a
cased alert with a `case_id` and no observation, and the case graph silently
lost evidence. `_repair_case_coverage()` re-observes cased alerts that no row
lists, restoring "every alert with a payload belongs to one observation".

## 8. Read-side projection

Candidates and graph-engine cases are the same object at different workflow
stages, so they are explained by one component fed by two endpoints that return
identical payloads:

| Surface | Endpoint |
| --- | --- |
| Candidate | `GET /cases/candidates/{candidate_key}` |
| Case | `GET /cases/{case_id}/correlation` |
| Saved scope | `PUT /cases/{case_id}/correlation/scope` (`case_alert_scopes`) |

`CandidateDiscovery.describe_alert_set()` and `_assemble_component` are shared
with discovery, so the two surfaces cannot drift.

The candidate list re-implements the engine's arithmetic, not an approximation:
L1 sums the per-key weights the engine persisted (`token_weights`, migration
080), capped at 18; L2 applies the same three ordered tests and is gated on
L1 ≥ 2; L3 reads the persisted tokens (migration 079) and needs a distinct-key
3-hop path; `roles_conflict()` drops vetoed pairs. The old version scored
3/3/2/1 per entity *kind* and used temporal proximity for L2, so `min_score` —
and therefore the number θ is compared with — had never gated anything. Parity is
pinned by `test_candidate_scoring_parity.py`.

The case header and the graph measure different things on purpose: the header is
the engine's campaign description frozen at open time, `Member alerts` is
`aisoc_cases.alert_ids`, the `Alerts (N)` tab is the canonical member evidence set,
and `Peak link` is the strongest single pair
score.

### Projections

The API can draw an observation two ways (`?observations=edge|node`, default
from `AISOC_CORRELATION_GRAPH_EDGES`):

- **Actions as nodes** — a hexagon per observation with entity leaves.
- **Actions as edges** — a role-labelled edge between the entities the action
  related. Two endpoints → one edge, three or four → every pair, more than four
  → a spanning tree over the strongest endpoints; duplicate pairs collapse into
  `×N`. Scored pair links are re-anchored, never re-scored.

The evidence set is canonical `aisoc_cases.alert_ids` ∪ canonical
`alerts.case_id` membership. Deduplicated loser rows are excluded from the header,
observation ledger, graph evidence and TKG payload.

### Alert scope

Three levels, with different cost: **hide** (client-side), **exclude** (the
component is rebuilt server-side from the surviving alerts; on a case the
exclusion is saved, and the alert stays case evidence), and **filter**
(`field|op|value|include|exclude` evaluated against `llm_payload` only —
`include` filters AND, `exclude` filters OR). Denormalised `affected_*` columns
are deliberately not addressable: the engine reads the payload, so filtering on
those columns would disagree with the graph on screen. Every exclusion is echoed
with its reason, which gives the analyst a restore path.

The `dedup hidden` switch is a **view**, not a scope: it drops all-witness
observations from the canvas and folds the witnesses into an accordion in the
Alerts tab, without excluding an alert or recomputing a score.

## 9. Operations

| Variable | Default | Meaning |
| --- | --- | --- |
| `AISOC_CORRELATION_OWNER` | `graph_engine` | Value written to `alerts.correlation_owner` |
| `AISOC_CORRELATION_THETA` | `3` | Minimum pair score to link |
| `AISOC_CORRELATION_LOOKBACK_HOURS` | `72` | Context window |
| `AISOC_CORRELATION_MIN_CASE_ALERTS` | `2` | Distinct canonical alerts a new case needs |
| `AISOC_CORRELATION_LOCAL_HUB_ABSOLUTE` | `50` | Minimum host degree before a host-only pair gate applies |
| `AISOC_CORRELATION_LOCAL_HUB_RATIO` | `0.25` | Minimum host share of the scored window for hub classification |
| `AISOC_CORRELATION_LOCAL_HUB_MIN_OBSERVATIONS` | `20` | Minimum sample before ratio-based host classification |
| `AISOC_CORRELATION_POLL_SECONDS` | `60` | Idle worker cadence |
| `AISOC_CORRELATION_BUSY_POLL_SECONDS` | `5` | Busy worker cadence when queued rebuild, reassessment, entity, or alert work exists |
| `AISOC_CORRELATION_CLAIM_TTL_MINUTES` | `15` | Stale-claim recovery |
| `AISOC_CORRELATION_WORKER_ENABLED` | `true` | Run the loop |
| `AISOC_CORRELATION_KAFKA_ENABLED` | `false` | Kafka as a wake-up hint only |
| `AISOC_CORRELATION_NEO4J_PROJECTION_ENABLED` | `false` | Project observations into Neo4j; does not control PostgreSQL/in-memory correlation graphs |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MODE` | `off` | `off`, `shadow`, or `enforce` for typed cross-cycle evidence |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_TIMEOUT_SECONDS` | `5.0` | Read timeout; timeout falls back to local scoring |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_RESULTS` | `5000` | Maximum deterministic path rows per read |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_HUB_DEGREE` | `50` | Degree ceiling for weak graph entities |
| `AISOC_CORRELATION_NEO4J_CANDIDATE_MAX_PATH_SPAN_SECONDS` | `259200` | Maximum endpoint/pivot first-seen span for a typed path |
| `AISOC_CORRELATION_NEO4J_CROSS_CYCLE_ENABLED` | `false` | Allow a persisted Observation outside the current batch as pivot |

Routes: `GET /healthz`, `GET /readyz`, `GET /metrics`,
`POST /v1/run` (all tenants), `POST /v1/run/{tenant_id}` (backfill),
`GET /v1/diagnostics/{tenant_id}`. `POST /v1/*` is guarded by
`AISOC_INTERNAL_TOKEN`; in production an unset token answers 503 rather than
opening the endpoint.

Rolling the engine's decisions back to re-run from scratch:

```sql
UPDATE alerts
   SET correlation_owner = NULL, correlation_claimed_at = NULL,
       correlation_state = NULL, case_id = NULL
 WHERE case_id IN (SELECT id FROM aisoc_cases
                    WHERE creation_method = 'graph_correlation');
```

Keying on `creation_method` rather than free-text `created_by` keeps the
rollback independent of conventions and never touches the other engine's cases.

## 10. Verification and limitations

Pinned by `services/correlation/tests/test_corpus.py` on the real 166-notable
lab corpus (payload only):

```
alerts 166 → observations 58 → components 8
largest: score 18 · 60 alerts · three hosts · credential access + NTDS + SMB + 3CX
isolated MSI privesc excluded ✓   three distinct C2 frameworks never merged ✓
```

`test_engine_db.py` covers the two SQL behaviours whose failures only appeared
in production (ledger upsert unions `alert_ids`; `_link_case` rebuilds
`aisoc_cases.alert_ids` from ownership in the same transaction), by cloning the
deployed tables into a throwaway schema.

Known limitations, recorded so they are not mistaken for bugs:

1. **Frequency thresholds are uncalibrated.** With 166 alerts no value crossed
   `H_HUB` / `T_USER_COMMON` / `T_COMMON_DOMAIN`, so only the static lists
   applied. They need a production-sized tenant to mean anything.
2. **The window is a fixed lookback.** A campaign spanning weeks is only grouped
   when its alerts fall inside one window; incremental "attach to an old
   campaign" works only through `campaign_key` reuse at the API.
3. **Per-host LSASS clusters stay separate.** Host-scoped GUIDs fix the false
   merge but mean each DC forms its own component; cross-host merging happens
   only through a shared host/user/IP.
4. **Legacy cases are never re-evaluated.** An alert already linked to a legacy
   case is out of scope. A merge pass is future work.
5. **The Go ingest graph is unchanged.** The engine merges the `(:Alert)` nodes
   it needs; the ingest-side projection remains the canonical attack graph.
6. **Lab corpus caveat.** `attack_data` has fixed patterns
   (`AtomicRedTeam` paths, `attackrange.local` hosts); generalising needs
   customer data from that customer.
