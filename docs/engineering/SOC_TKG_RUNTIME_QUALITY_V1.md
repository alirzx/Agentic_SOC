# Agentic SOC and Soorin TKG runtime quality

The December 7, 2026 checkpoint qualifies targeted source changes and native database contracts. The largest synthetic wave covered the producer and adapter. Full runtime acceptance remains pending. See [acceptance and commands](SOC_TKG_RUNTIME_QUALITY_V1_ACCEPTANCE.md) and [persistent progress](SOC_TKG_RUNTIME_QUALITY_V1_PROGRESS.md).

| Work package | Scope | Verified disposition | Remaining qualification |
|---|---|---|---|
| WP-01 Job lifecycle and failure classification | TKG | Deferred state and generation policy retained and exercised | Failure injection at scale |
| WP-02 Materialization queue reliability | TKG | Native receipt lifecycle passed | Scale and starvation measurements |
| WP-03 Legacy canonical identity recovery | TKG | Existing canonical recovery preserved | Historical ambiguous records |
| WP-04 Embedding batching and reuse | TKG | Existing in-request dedup tested | Real model throughput measurements |
| WP-05 Search deadlines and fallback | TKG | Native exact retrieval worked while embeddings failed | Hybrid timeout and concurrency |
| WP-06 Projection and entity-role attribution | Both | V3 and old-version compatibility tested via 103 and actual adapter | Production acceptance |
| WP-07 SOC outbox and receipt reconciliation | SOC | 119 API/outbox cases and read-only diagnosis | Operator-approved historic cohort recovery |
| WP-08 Derived Case and Triage dependencies | Both | Adjacent derived profiles and dependency contracts tested | Both derived lanes under protected runtime |
| WP-09 Recon planner and prompt quality | SOC | Focused Recon suite passed | Six-mode comparative investigation |
| WP-10 Evidence grounding and claim validation | SOC | Validated report evidence and confidence appendix | Attribution and action consistency under real provider |
| WP-11 Retrieval quality benchmark | TKG | Retrieval fixtures passed | Pinned real embedding and reranker quality |
| WP-12 Progressive 5K acceptance | Both | 6610 synthetic source-stage records processed | HTTP-to-search 5K acceptance |
| WP-13 CI and regression correction | SOC | Six historical stage regressions corrected | Final exact CI runs |
| WP-14 Workspace and tenant isolation | Both | Local PostgreSQL role and native receipt isolation qualified | Integrated multi-workspace rollout |
| WP-15 Graph Explorer quality | Both | Native and SOC graph component tests passed | Isolated browser and large graph performance |
| WP-16 Dependency-aware scheduling | TKG | Existing deferred processing verified in native receipt test | Mixed-workload scheduling |
| WP-17 Worker fairness and capacity | TKG | Existing heavy-job caps preserved | Fairness across KBs at load |
| WP-18 Inference deduplication | TKG | Durable dedup preserved | Multi-scheduler stress |
| WP-19 Structured SOC processing fast-path | TKG | Native structured SOC path worked with model mocks | Cost and latency comparison with actual runtime |
| WP-20 Graph versus semantic readiness | TKG | Graph readiness proved independently of semantic fallback | CPU model runtime |
| WP-21 Model telemetry | TKG | Existing counters tested in Python fixtures | Correlation and runtime saturation |
| WP-22 NER necessity and actual usage | TKG | Pinned weights preserved | Real NER proposal utility |
| WP-23 End-to-end latency | Both | Projection and normalization P95 measured | Cross-service distribution |
| WP-24 Graph SQL performance | TKG | Exact search in receipt fixture passed | Large graph query plans |
| WP-25 Alert revision propagation | Both | Current version and replay qualified via native fixtures | Superseding historical cohort |
| WP-26 Deferred policy diagnostics | Both | Existing deferred budgets and new diagnostic correlation | Operator manifest audit |
| WP-27 Periodic inference scheduling and freshness | TKG | 10010 generation capture, successful acknowledgement and rollback passed | Long-running concurrent scheduling |
| WP-28 Document-to-receipt consistency | TKG | Current document proof exercised in native fixture | Independent revision race at scale |
| WP-29 Demo historical coverage — deferred, shared scheduling in scope | SOC | Deferred per scope | Shared scheduler coverage continues with fixtures |
| WP-30 Job latency decomposition | TKG | Existing instrumentation reviewed | Lock time and dependency/active delay distributions |
| WP-31 Model invocation correlation | TKG | Model counters retained | Full service-to-model correlation |
| WP-32 Semantic input representation | TKG | Existing exact dedup and retrieval tests retained | Representation quality comparison |
| WP-33 Risk-object semantics | Both | V3 excludes risk object from endpoint mapping | Wider curated malformed and typed fixtures |
| WP-34 Source-event identity | Both | Distinct identity checked in every synthetic wave | Runtime audit at scale |
| WP-35 Timestamp provenance | Both | V3 reported and original clock behavior tested | Production provenance spot check |
| WP-36 Library and receipt progress consistency | TKG | Conservative readiness preserved | Library-to-receipt browser journey |
| WP-37 Original payload provenance and authorized access | Both | Bounded payload-free receipt diagnostics verified | Authorized original evidence retrieval journey |
