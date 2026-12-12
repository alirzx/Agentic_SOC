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

## Historical failure and recovery evidence

The supplied historical CAO snapshot reports 780 SOC deliveries with 615 locally bound, 116 materialization quarantines, 46 HTTP 500 quarantines and three HTTP 422 quarantines. It separately reports 731 TKG source keys with bound receipts, including 116 with a historical quarantine and zero unresolved quarantined source keys. The counts support investigating local receipt convergence. They do not establish identity matches per delivery or prove that this branch drained production.

The 500 cohort still needs per-record evidence. A normalizer decimal round-trip defect was reproduced in the prior release work and the current branch retains that fix. Source, binding, receipt and frozen hash must be correlated before any recovered-state transition. Exclude all three 422 records from HTTP 500 recovery. Use qualified Preview and the receipt identity before considering any explicitly versioned replacement. The current sprint ran no bulk recovery and made no production read.

## TKG phase qualification

| Register item | Status | Evidence or remaining scope |
|---|---|---|
| TKG-01 Scheduler | FIXED_AND_VERIFIED | Native generation, rollback and cooldown test passed |
| TKG-02 Worker capacity | IMPLEMENTED_NOT_FULLY_QUALIFIED | Existing worker caps preserved. Mixed-KB fairness remains open |
| TKG-03 Deferred policy | IMPLEMENTED_NOT_FULLY_QUALIFIED | Existing deferred retry and age policies preserved. Scale impact unmeasured |
| TKG-04 Materialization dependencies | IMPLEMENTED_NOT_FULLY_QUALIFIED | Native receipt test passed through extraction and graph dependencies |
| TKG-05 Receipt readiness | IMPLEMENTED_NOT_FULLY_QUALIFIED | Active source document checked locally. Sustained concurrent revision stress pending |
| TKG-06 Embedding | IMPLEMENTED_NOT_FULLY_QUALIFIED | In-request dedup retained and Python tests passed. Actual model evaluation pending |
| TKG-07 Model telemetry | IMPLEMENTED_NOT_FULLY_QUALIFIED | Existing counters verified by focused tests. Full per-receipt correlation pending |
| TKG-08 NER | DEFERRED_WITH_REASON | Pinned model was not run in isolated sprint stack. Offset-based fixtures passed |
| TKG-09 Reranker | DEFERRED_WITH_REASON | Real reranker comparison pending isolated CPU model qualification |
| TKG-10 Normalizer | FIXED_AND_VERIFIED | Three adapter profiles and cross-repository V3 contract verified locally |
| TKG-11 Graph quality | IMPLEMENTED_NOT_FULLY_QUALIFIED | Directed source roles and graph proof exercised in synthetic fixtures |
| TKG-12 Search | IMPLEMENTED_NOT_FULLY_QUALIFIED | Exact path and embedding outage verified. Hybrid and latency gates pending |
| TKG-13 APIs | IMPLEMENTED_NOT_FULLY_QUALIFIED | Receipt and gateway contract suites passed. Live discovery and permissions pending |
| TKG-14 Isolation | IMPLEMENTED_NOT_FULLY_QUALIFIED | Native SOC receipt and SOC database role isolation tested. Mixed-tenant scale pending |
| TKG-15 Deployment | IMPLEMENTED_NOT_FULLY_QUALIFIED | Migration and backup schema gate verified. New image qualification deferred |
| TKG-16 Acceptance | DEFERRED_WITH_REASON | Largest source wave completed. Current full model/image stack and HTTP-to-search 5K remain pending |
## Investigator quality

| Register item | Status | Evidence or remaining scope |
|---|---|---|
| INV-01 Invalid reasoning classification | IMPLEMENTED_NOT_FULLY_QUALIFIED | Existing parser and bounded error categories retained |
| INV-02 Structured planner repair | IMPLEMENTED_NOT_FULLY_QUALIFIED | Existing repair loop covered by focused Recon suite. Comparative gate pending |
| INV-03 Repeated and depth-limited tool selection | IMPLEMENTED_NOT_FULLY_QUALIFIED | Existing read-only tool registry and limits preserved |
| INV-04 Historical retrieval without IOC | DEFERRED_WITH_REASON | No dedicated no-IOC provider evaluation this checkpoint |
| INV-05 Semantic search evaluation | DEFERRED_WITH_REASON | Live pinned semantic evaluation pending |
| INV-06 Temporal tool selection | IMPLEMENTED_NOT_FULLY_QUALIFIED | Existing valid-time and record-time controls retained. Planner choice not benchmarked |
| INV-07 Incomplete context coverage | IMPLEMENTED_NOT_FULLY_QUALIFIED | Availability and partial coverage propagated to report inputs |
| INV-08 Metadata facts versus substantive historical evidence | IMPLEMENTED_NOT_FULLY_QUALIFIED | Existing evidence references and provenance retained. Quality benchmark pending |
| INV-09 Historical similarity execution-state semantics | FIXED_AND_VERIFIED | Distinct memory and TKG availability. No default zero in evidence appendix |
| INV-10 Unsupported normal-latency claim | IMPLEMENTED_NOT_FULLY_QUALIFIED | Updated report prompt policy. Real causal-claim evaluation pending |
| INV-11 Confidence consistency | FIXED_AND_VERIFIED | Shared prompt and canonical appendix labels verified with synthetic report |
| INV-12 Incorrect threat-actor attribution | IMPLEMENTED_NOT_FULLY_QUALIFIED | Attribution remains unverified in validated summary. Recommendation entailment pending |
| INV-13 Cross-agent recommendation validation | DEFERRED_WITH_REASON | No new cross-agent recommendation evaluator |
| INV-14 Recommendation deduplication | DEFERRED_WITH_REASON | Recommendation deduplication was not independently qualified |
| INV-15 Planner prompt and schema overhead | DEFERRED_WITH_REASON | Planner overhead remains unmeasured |
| INV-16 Model-aware token estimation | IMPLEMENTED_NOT_FULLY_QUALIFIED | Existing budget math retained. Real-provider token calibration pending |
| INV-17 Planner and assessment activity completeness | IMPLEMENTED_NOT_FULLY_QUALIFIED | SIEM progress and activity tested. Complete event coverage still open |
| INV-18 ReportWriter latency and output size | DEFERRED_WITH_REASON | Live ReportWriter performance pending protected-provider run |
| INV-19 Human-readable graph labels | IMPLEMENTED_NOT_FULLY_QUALIFIED | Both graph component suites passed. Full browser evidence pending |
| INV-20 Bitemporal metadata completeness | IMPLEMENTED_NOT_FULLY_QUALIFIED | Temporal contracts preserved and tested. User-facing completeness pending |
| INV-21 Risk-object and entity attribution | IMPLEMENTED_NOT_FULLY_QUALIFIED | Role-aware V3 exercised. Richer risk-object and report cases pending |
| INV-22 Alert symptom versus underlying root cause | IMPLEMENTED_NOT_FULLY_QUALIFIED | Guardrails require verified causes and separate delayed recording from processing |
| INV-23 Report formatting and assembly | FIXED_AND_VERIFIED | Generated evidence appendix replaced by validated appendix while preserving peer sections |
| INV-24 Real-provider evaluation harness | DEFERRED_WITH_REASON | No approved real provider traffic this checkpoint |
| INV-25 Full investigation cost accounting | IMPLEMENTED_NOT_FULLY_QUALIFIED | Existing cost tracking and one-time finalization tested. Live cost accounting pending |
| INV-26 TKG-enabled versus disabled comparison | DEFERRED_WITH_REASON | Six-mode study requires pinned model and an isolated runtime |
