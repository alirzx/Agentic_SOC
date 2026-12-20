# Hostless IP Correlation Implementation Plan

**Goal:** Make hostless alerts correlate through catalog-resolved IP entities while preserving payload authority and preserving guardrails for ambient, private, and unroutable IP values.

**Architecture:** The normalizer continues to derive typed keys only from `llm_payload` and the 097/098 rule schemas. Scoring continues to use L1/L2/L3. A small IP-only Case-floor policy allows a validated hostless IP component to open a Case with one canonical alert when it contains multiple distinct alert witnesses, while ordinary singleton/hostless components remain blocked. A typed asset resolver interface is added for future IP↔Host inventory resolution but remains no-op for this change.

**Tech Stack:** Python 3.11, FastAPI, asyncpg/PostgreSQL, existing correlation rule catalog and normalizer.

**Spec:** `docs/operations/case-preset-live-validation.md` and `docs/operations/correlation-alert-field-contract.md`

## Global Constraints

- No preset ID, preset name, expected Case count, or evaluator label enters runtime payload or database fields.
- `llm_payload` remains the entity source of truth.
- `affected_hosts`, `affected_ips`, `affected_users`, `raw_event`, and `enrichment_data` are not direct IP-correlation fallbacks.
- Rule catalog fields and runtime rule schemas override generic field-name guessing.
- Loopback, unspecified, multicast, link-local, and CDN IP values remain filtered/not correlation keys.
- TKG remains advisory and no automatic merge/split is introduced.

## Files / Services Discovered

- `services/correlation/app/normalizer/extract_keys.py`
- `services/correlation/app/services/observations.py`
- `services/correlation/app/services/engine.py`
- `services/correlation/app/core/config.py`
- `services/correlation/tests/test_extract_keys.py`
- `services/correlation/tests/test_observations.py`
- `services/correlation/tests/test_scoring.py`
- `services/correlation/tests/test_case_decision.py`
- `services/correlation/tests/test_engine_db.py`
- `services/api/migrations/097_correlation_rule_catalog_seed.sql`

## Step-by-Step Plan

- [ ] Add a typed no-op asset resolver module with `resolve_ip_to_host` and `resolve_host_to_ip` interfaces.
- [ ] Inject the asset resolver into `CorrelationEngine` without changing existing host/IP campaign behavior.
- [ ] Add an IP-only Case policy that distinguishes hostless IP evidence from ordinary singleton evidence.
- [ ] Reuse existing catalog/runtime schema IP field resolution; do not add `affected_ips` fallback extraction.
- [ ] Add tests for private/public IP payload extraction, hostless IP Observation construction, IP-only Case floor, and no-op asset resolver behavior.
- [ ] Run focused correlation tests, then `git diff --check`.
- [ ] Update service field contract and live report caveat for the implementation result only after tests pass.

## Risks

- Broad private IP ranges can become network hubs; existing ambient/hub guardrails and theta rules must remain intact.
- A hostless public IP can be a CDN/shared service and must remain excluded by existing CDN filtering.
- A single canonical alert repeated in soft-dedup occurrences must not be counted as multiple physical alerts for the IP-only floor.
- The no-op asset resolver must never synthesize an IP↔Host relationship or trigger an automatic merge.
