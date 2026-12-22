# Correlation Runtime Recovery Implementation Plan

**Goal:** Fix correlation worker failures after reassessment signature changes and pool exhaustion, while keeping hot reload and 500-alert batches resumable.

## Files / Services Discovered

- `services/correlation/app/services/engine.py`
- `services/correlation/app/services/reassessment_queue.py`
- `services/correlation/app/safe_db.py`
- `services/correlation/app/core/config.py`
- `services/correlation/app/worker.py`
- `services/correlation/app/main.py`
- `docs/ahmadi/start-dev-local.ps1`
- `services/correlation/tests/test_config_streaming.py`
- `services/correlation/tests/test_engine_db.py`
- `services/correlation/tests/test_safe_db_pool_lifecycle.py`

## Step-by-Step Plan

- [x] 1. Verify and keep reassessment caller/signature compatibility in all engine paths.
- [x] 2. Make DB pool acquire timeout configurable and pool lifecycle fake-safe.
- [x] 3. Set local correlation pool min/max/acquire timeout in the start script.
- [x] 4. Harden worker cycle state: stale tenant cycles, timeouts, and heartbeat recovery.
- [x] 5. Add focused pool/reassessment/runtime tests.
- [x] 6. Run narrow pytest and PowerShell syntax validation.
- [x] 7. Fix weight-1 tenant-domain evidence family classification and rerun the corpus suite.
- [x] 8. Update stale SQL-placeholder/corpus assertions to reflect actual fallback and campaign behavior.
- [x] 9. Recheck live health, ready, heartbeat, and claimed-state counts after final reload.

## Modified Files Log

- `services/correlation/app/services/engine.py` - reassessment grace and already-owned handling.
- `services/correlation/app/services/reassessment_queue.py` - backward-compatible grace default.
- `services/correlation/app/safe_db.py` - configurable acquire timeout and fake-pool-safe logging.
- `services/correlation/app/core/config.py` - pool and grace settings.
- `docs/ahmadi/start-dev-local.ps1` - local pool/grace environment values.
- `services/correlation/tests/test_case_decision.py` - already-owned source checks.
- `services/correlation/tests/test_safe_db_pool_lifecycle.py` - pool lifecycle/config source checks.
- `services/correlation/app/_vendor/correlation_core.py` - weight-1 domain/asset family and identity-veto hardening.
- `services/api/app/_vendor/correlation_core.py` - synchronized vendored copy.
- `services/correlation/app/services/active_case_candidates.py` - explicit evidence-family weights for attach/replay classification.
- `services/correlation/tests/test_corpus.py` - locate campaign by techniques instead of component index.
- `services/correlation/tests/test_catalog_migration_scope.py` - validate grace/fallback SQL arguments.
- `services/correlation/tests/test_shared_scoring_core.py` - direct tenant-domain family coverage.
- `services/api/tests/test_correlation_identity_policy_parity.py` - API vendored tenant-domain parity coverage.

## Risks & Dependencies

- Live `/healthz` and `/readyz` were recovered by a correlation-only restart.
- Remote PostgreSQL had 500 fresh claimed alerts after stale reconciliation; no stale claims remain at last verification.
- Weight-1 domain keys plus ambient identities triggered an over-broad evidence-family veto in the corpus.
- The corpus campaign assertion assumed components[0]; the intended two-technique campaign is component 2 in the current canonical ordering.
- No migration is required for runtime, pool, or evidence-family fixes.
- Final live restart: `/healthz` returned `ok`, `/readyz` returned `ready`, worker status became `started`.
- Live worker advanced from 49 to 51 cycles in the post-restart snapshot; stale claimed alerts were zero.
- Live alert states remained 355 cased, 1239 no_case, 500 fresh claimed; reassessment queue 24.
