# SOC and TKG runtime quality acceptance

This checkpoint used synthetic or mocked data throughout. Ship readiness still requires an isolated HTTP-to-search scale run and subsequent operator acceptance.

## Local checks

| Check | Evidence |
|---|---|
| TKG migration chain including 10010 | PostgreSQL 16 with pgvector, native migration runner completed |
| TKG inference generation | 1 native PostgreSQL test passed with required database flag |
| TKG SOC admission and materialization | 18 native tests passed, including the synthetic rate-limit, receipt, and isolation path. 629 unrelated cases filtered |
| TKG Python contracts, extraction, models and retrieval | 165 passed, 76 subtests passed |
| SOC complete SQL migrations | Native runner applied through 103 in disposable PostgreSQL 16 |
| SOC coordinated API and outbox | 119 passed with the adjacent TKG checkout and native database, including the production schema and role gate |
| SOC focused frontend | 20 tests passed for Alert Investigation, Graph Explorer, and historical Cases |
| SOC Investigator | 38 focused lifecycle, SIEM, run-store and Recon tests passed. A separate 25-test run qualified report confidence, historical availability and structured Investigator behavior. Counts overlap |

Run the TKG native contracts using `UTOPIA_TEST_REQUIRE_DB=1 UTOPIA_MODEL_TEST_MODE=1 cargo test --locked -p utopia-server soc_ -- --test-threads=1` with a disposable migrated pgvector PostgreSQL DSN. The debug test flag authorizes loopback model mocks only. Keep it out of production. A first local run had 17 passes and one failure, since its environment omitted this flag. The model egress control rejected the mock as designed. The CI-equivalent run passed all 18.

The exact SOC local test selection was `pytest -q tests/api/v1/test_tkg*.py tests/test_agents_investigation_proxy_contract.py tests/test_investigation_cost_scope.py` from `services/api`, with `TKG_TEST_POSTGRES_DSN`, `TKG_TEST_CHAIN_DSN`, `TKG_TEST_CHECKOUT`, and `TKG_DERIVED_TEST_CHECKOUT` populated. Use the same complete migration chain before rerunning.

## Progressive source-level waves

Run `python scripts/tkg_projection_waves.py --tkg-checkout /path/to/utopia` with SOC API dependencies installed. This uses one local Python worker, distinct synthetic identities across five waves, independent observed and destination hosts, and a deterministic event clock. The benchmark checks identity, scope, checksum version, role attribution and uniqueness in every wave. The 5,000-alert wave had projection P95 0.095 ms and canonical normalization P95 1.109 ms on the supplied development machine. The total was 6,610 alerts across all waves. These timings exclude HTTP, model requests, and database processing.

## Later isolated end-to-end gate

Use a dedicated synthetic workspace, a fresh isolated database, and loopback-bound services. At wave sizes 10, 100, 500, 1,000 and 5,000, wait for complete accounting before proceeding. Track capture, submission, acceptance, queue eligibility, active materialization, identity, graph and semantic readiness, receipt binding, SOC reconciliation and search visibility. Verify duplicates, replay, current document revision and cross-workspace reads using an independent synthetic workspace. Run with the approved model settings, record versions, concurrency and stage latency distributions, and retain the wave evidence if resource limits are reached.

Present local fixture outcomes and actual runtime measurements with their respective clocks, routes, and endpoints. Keep the existing production dataset and caches separate. Perform a selective build from the approved immutable source revisions. Qualify TKG migration 10010 first and upgrade all TKG schedulers together. Pause SOC submissions while applying 103 and replacing the worker. Confirm that new automatic deliveries carry version 3, then run Preview and receipt reconciliation. Follow the canonical Server 55 preserve-mode runbook for credentials, backups, rollback and deployment approvals.

Additional suites verified 115 SOC Agents tests, including the prompt registry lock, protected LLM mocks, historical Recon, and the report fixture. Native TKG Graph TypeScript checking and 20 unit tests passed. The TKG scale-tool and native acceptance fixture suite passed 25 tests and 22 subtests. The existing TKG HTTP acceptance runner is `python -m soorin.e2e.reliability_5k_http`; its disposable-target checks must pass before sending any fixture.
