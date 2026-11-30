# SOC runtime qualification

Baseline `8326a2c9` includes the Workflow SOC changes. The supplied server observations describe the prior deployment. Synthetic checks below establish source behavior. The exported five-file server patch was unavailable in the searched local patch files. Compare the server checkout to the release before cutover.

| Issues | Observation and classification | Affected path and reproduction | Change or acceptance gate |
|---|---|---|---|
| DB-01 | Confirmed missing UUID function | Agents ledger review task and suppression inserts | Exercise both SQL writers under a mocked PG16 contract |
| DB-02 | Confirmed schema drift | API ORM, migration 022 and raw Agents upsert disagree on generated IDs | Add a forward migration, qualify on restored database |
| DB-03–06 | Confirmed summary key and propagation defects. Repeated flush can add the same records twice | CostTracker → orchestrator → ledger and cost aggregates | Check multiple calls, missing usage, replay and tenant predicates |
| DB-07, AG-10 | Stale runs and duplicate launches observed. Ownership at process death unresolved | Alert/Case launch → background task → Redis/ledger | Verify terminal writes and identify orphaned runs without time-only reclamation |
| AG-08/09/11/14 | Confirmed settings can fail at first use. Slow provider stages observed | Agents startup, graph stages and Recon Limits | Validate enabled config and retain bounded stage settings |
| AG-01–03 | Planner exhausted 512 completion tokens. Cause of each invalid action unverified | Protected planner → schema validation → one repair | Qualify larger bounded output, sanitized failure categories |
| AG-04–07 | Conservative byte admission and actual provider usage are different measurements | ModelBudget → DLP → provider → telemetry | Test reservations, qualified estimated rates and missing metadata |
| AG-12/13 | Bounded multi-root evidence is expected | Recon seeds, tool authority and assessment | Exercise scoped multi-root fixtures. Semantic correctness needs live review |
| KG-01 | Two 422 quarantines. Exact rejected fields unknown | Frozen delivery → preview/ingest → quarantine | Classify safely. No speculative payload changes or replays |
| KG-02–08 | 32 bound deliveries previously observed. Deferred jobs can succeed | Fusion → outbox → sync → receipt reconciler | Mock worker and fencing contracts. Defer service-level replay |
| RP-01–08 | Unverified narrative claims and incomplete action presentation reported | Forensic/Responder → ReportWriter → API → Alert view | Trace original artifacts and distinguish advisory text from executable actions |
| UI-01–04 | Confirmed five-minute refresh cutoff and invalid projection silently collapsed | Alert and Case polling → historical result | Continue refreshing active scoped runs and distinguish unavailable data |
| UI-05–13 | Coverage aggregates include unrelated historical bindings. Evidence UX enhancement | Scoped coverage SQL, shared alert/case history views | Match current eligible pairs and show bounded evidence, temporal provenance and budgets |
| Ops, realtime, privacy | Connection failures observed. Optional stores may be absent by design | Agents emitter → realtime listener, DLP encode/decode, scoped public APIs | Verify network contract, auth denial and fail-closed fixtures |
