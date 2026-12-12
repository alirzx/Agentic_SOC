# SOC and TKG runtime quality V3

December 7, 2026. Both repositories continue on `fix/soc-tkg-runtime-quality-v1` from SOC `c32a6dae` and TKG `e832c57`. Main and Server 55 are outside this release checkpoint. See the [V2 work package register](SOC_TKG_RUNTIME_QUALITY_V1.md) and [Server 55 release procedure](../architecture/tkg-server55-release.md).

## Changes and boundaries

- Fusion uses `content_identity.canonical_content` for explicitly qualified Splunk connector observations when the mode is `shadow` or `enforce`. The legacy key keys primarily on source event identities. The content digest combines tenant, connector, OCSF class and version, rule identity, typed endpoints, observed evidence and the remaining vendor payload. Scoped transport paths are excluded. Object order and the defined unordered collections are normalized. Unknown values and nested evidence clocks remain significant. Rule-only or unstable unverified content is ineligible for the new path.
- `alert_sink._persist_content` persists the canonical row, durable occurrence and triggered TKG outbox in one transaction. Competing requests can match either unique index. Repeated occurrences retain source IDs, event time and count. A new security digest is an independent canonical alert. Previous alert rows, frozen payloads and receipts are preserved. Shadow mode emits prospective evidence for read-only operator analysis. Historical deduplication precision and false-merge rates still require reviewed data.
- Fusion acknowledges only after the configured durable sink and broker publish complete. A failed offset cannot be overtaken by a later commit on that partition. Agents verifies the canonical row and serializes work using the completed verdict under a run-scoped database lock. Replay after a committed verdict avoids a second provider call. If the verdict was lost after a provider returned, another call may be needed. Post-verdict Case repair, and propagation of later SOC occurrences into TKG remain open.
- TKG exact receipt replay leaves age, current status and job intact unless the nonterminal receipt has lost its job. A cancelled queue owner no longer detaches handler tasks. A new owner retains the existing fencing checks when recovering remaining running rows. Dependency-completion signals and mixed-KB fairness measurements are still pending.
- Recon includes Case authority in its packed state, can use a scoped rule anchor when an IOC is absent, accepts one bounded JSON reply from standard provider text blocks, and carries concise validation feedback on its bounded repair turn. The registered planner prompt version and lock were updated. Search candidates still require corroborating evidence, and tool and tenant checks remain in the existing runtime.

## Native test and build evidence

| Command or fixture | Result |
|---|---|
| SOC migration runner with required and strict modes | PostgreSQL 16 migrated through 104 |
| Fusion `pytest -q tests/test_content_identity.py tests/test_alert_sink.py tests/test_consumer_dlq.py tests/test_deduplicator.py tests/test_fingerprint_layer1.py`, migrated `TKG_TEST_CHAIN_DSN` | 43 passed. Includes concurrent canonical inserts, atomic outbox rollback, occurrence count and poison-offset tests |
| SOC API `pytest -q tests/api/v1/test_tkg*.py tests/test_agents_investigation_proxy_contract.py tests/test_investigation_cost_scope.py`, native DSNs and adjacent TKG checkout | 119 passed |
| Agents worker, stage, Recon and prompt-integrity selections | 56 passed, one real-Kafka integration skipped |
| TKG `cargo test --locked -p utopia-server soc_ -- --test-threads=1`, migrated PG16 and loopback model mocks | 18 passed |
| TKG `cargo test --locked -p utopia-store --lib jobs::`, native PG16 | 18 passed |
| SOC `pytest -q tests/test_server55_production_arguments.py`, coordinated Compose fixtures | Four passed |

The canonical CPU Dockerfile build could not resolve the pinned CPU Torch wheel with only the local cache. A qualification-only source overlay on the verified dependency image was built without network access. The overlay contains source from TKG `1d1774f8f4a3d262ceb2aee36acccad3eedd6e0e` and was exercised with all three pinned models, individually, on loopback inside offline test containers. It does not replace the canonical release-image build.

## Actual performance

Four concurrent Fusion tasks wrote to an isolated local PostgreSQL 16 instance. Durable timing includes canonicalization, insert or replay handling, occurrence and outbox work. Each group composed ten delivery attempts from five distinct source occurrences. Five waves produced 661 canonical alerts and outbox rows, from 6,610 attempts and 3,305 occurrences. The first 100-record wave exposed a race between the unique ID and tenant/digest indexes. The table shows the successful rerun after fixing it.

| Attempts | Alert/outbox rows | Occurrences | P50 ms | P95 ms | P99 ms | Seconds |
|---:|---:|---:|---:|---:|---:|---:|
| 10 | 1 | 5 | 5.15 | 73.08 | 73.46 | 0.085 |
| 100 | 10 | 50 | 2.70 | 7.73 | 8.03 | 0.107 |
| 500 | 50 | 250 | 2.71 | 4.07 | 4.40 | 0.452 |
| 1,000 | 100 | 500 | 3.06 | 4.56 | 5.50 | 1.027 |
| 5,000 | 500 | 2,500 | 3.03 | 4.53 | 5.25 | 5.054 |

The waves measured avoided independent alerts and outbox rows. They neither invoked Auto-triage nor measured the number of skipped model calls. The existing `soorin.e2e.reliability_5k_http` remains the separate HTTP-to-search acceptance gate. The host ran near its swap limit. This checkpoint used a single disposable PostgreSQL container with separate SOC and TKG databases and sequential isolated model containers. No full SOC application stack was started.

| CPU model on the current-source overlay | Requests | Observed request latency | Container ready | Other evidence |
|---|---:|---|---:|---|
| BGE-M3 | 6 | Median 333.02 ms | 15 s | 26 inputs, 10 encoded, 16 repetitions avoided, 1,024 finite dimensions, 1.694 GiB post-probe container memory |
| BGE-Reranker-v2-M3 | 3 | Median 677.52 ms | 13 s | 12 pairs, relevant synthetic document ranked first in each repeat, 717.1 MiB post-probe container memory |
| Cybersecurity NER | 2 | Median 54.81 ms | 10 s | One review-only proposal, zero complete expected mentions on the fragment fixture, 404.3 MiB post-probe container memory |

The laptop used one model thread. Embedding and reranking were capped at 1.2 CPU and 3 GiB; NER at 1 CPU and 896 MiB for this fixture. These measurements do not separate tokenization from inference, provide peak-memory instrumentation, or demonstrate loaded queue performance. The previous locally deployed image returned five fragment proposals on the NER fixture. The current source reduced that to one without recovering the complete expected mentions. NER quality remains pending review.

## Runtime settings and data flow

`AISOC_ALERT_CONTENT_DEDUP_MODE` is the only new configurable runtime value. The source and Compose default is `off`. The native fixture used `enforce`. The historical Server 55 environment did not contain this option. After a later rollout approval, start with `shadow` and use the read-only workspace/connector audit. No proposed numeric increases to worker, DB, model, reconciliation or Recon limits are supported by this run.

```mermaid
flowchart LR
  A[Authorized connector alert] --> B[Fusion canonical persistence]
  B --> C[Alert plus occurrences in SOC]
  C --> D[Transactional Alert outbox]
  C --> E[Canonical verdict in ledger]
  E --> F[TriageDecision outbox]
  E --> G[Case association and Case outbox]
  D --> H[Scoped TKG receipt]
  F --> H
  G --> H
  H --> I[Graph readiness and bound receipt]
  I --> J[Scoped SOC reconciliation]
  C --> K[Later occurrence retained in SOC]
```

SOC owns alert identity. TKG owns source-scoped canonical entity links and receipt state. The original source record and fact evidence provide provenance. Directed addresses and observed host roles retain the existing reviewed ontology projection. TKG knowledge time and event time remain separate. The recorded Server 55 totals of 46 HTTP 500 failures, three HTTP 422 failures and 116 historically quarantined materializations still require record-level read-only reconciliation. No recovery or activation was performed.

## V3 work packages

| Work package | Disposition | Remaining evidence |
|---|---|---|
| WP-38–WP-41 | Implemented and locally verified for qualified Splunk input | Other connector envelopes and historical false-merge audit |
| WP-42–WP-45 | Native transaction, offset, triage guard and receipt tests passed | Provider-response ambiguity, Case handoff repair and occurrence projection |
| WP-46 | Scoped prospective shadow audit added | Verified historical cohort and operator review |
| WP-47–WP-48 | Queue ownership and cancellation verified | Workload fairness, dependency wake-up and queue latency |
| WP-49–WP-50 | Runtime cap inventory and gated Compose propagation | Coordinated workload tuning |
| WP-51–WP-52 | Three pinned real CPU models exercised; embedding reuse measured | Tokenization, queue and peak resource measurements |
| WP-53–WP-54 | Prior scoped dry-run contracts preserved | Resolve 49 HTTP failures and 116 quarantine identities with authorized records |
| WP-55 | Actual Fusion SQL-stage latency distributions captured | Kafka capture-to-binding, search and reconciler clocks |
| WP-56–WP-58 | Planner prompt, schema, recovery hints and no-IOC anchor implemented | Real-provider token, coverage and temporal comparison |
| WP-59 | Synthetic CPU retrieval sanity passed | Graph-RAG and Investigator beyond protected mocks |
| WP-60 | Isolated 5K persistence and outbox gate passed | Full HTTP-to-search 5K acceptance |
| WP-61 | Qualification-only model overlay built and run | Canonical selective release images and rollout |
