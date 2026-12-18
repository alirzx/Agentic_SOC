## Goal
Make Splunk query updates take effect immediately, keep checkpoint state compact and scoped to the active query, and propagate only the configured index into generated Simple-mode searches.

## Files / Services Discovered
- `services/api/app/api/v1/endpoints/connectors.py`: connector configuration updates and checkpoint-preserving merge.
- `services/api/tests/test_connectors_endpoint.py`: API connector response/config update regression coverage.
- `services/connectors/app/connectors/splunk.py`: query mode selection, Simple SPL generation, index extraction, and checkpoint filtering.
- `services/connectors/tests/test_splunk_simple_mode.py`: query mode, fallback, and index propagation tests.
- `services/connectors/tests/test_splunk_connector.py`: checkpoint, saved-search, and normalize regressions.
- `services/connectors/app/scheduler.py`: reloads connector rows before each poll and persists advanced checkpoints.
- `services/connectors/app/db/connector_repo.py`: persists `connector_config.checkpoint`.

## Step-by-Step Plan
- [ ] pending — Add API helper coverage proving query-defining config changes clear a stale checkpoint while unrelated config edits preserve it.
- [ ] pending — Add connector regressions proving a changed query scope cannot consume an old checkpoint and timed checkpoints retain only the active watermark ID.
- [ ] pending — Add regressions for full `index=agentic_notable` and automatic fallback generated Simple query carrying `agentic_notable` while ignoring other full-query clauses.
- [ ] pending — Reset checkpoint in the connector PATCH path when `custom_search`, `query_mode`, `saved_search`, or `earliest_time` changes.
- [ ] pending — Add a query scope fingerprint to Splunk checkpoints and reject a persisted checkpoint whose scope differs from the active connector query.
- [ ] pending — Generate Simple SPL with the configured index instead of hard-coded `index=notable`, including full-pipeline SPL whose only managed difference is the index.
- [ ] pending — Run focused connector and API tests, Ruff, and diff checks.

## Modified Files Log
- Pending implementation.

## Risks & Dependencies
- Resetting a query checkpoint may replay historical notables; downstream external-ID deduplication remains required and must not be removed.
- Existing checkpoints without a scope fingerprint must remain usable for backward compatibility unless the API detects an explicit query edit.
- Operator-authored custom SPL remains sacred; generated Simple mode must use only the base index, not copy filters, `head`, or other query clauses.
- `connector_config.checkpoint.seen` for time-bearing Splunk rows can shrink to the active watermark rather than accumulating every ingested batch ID.
- No application services or containers will be restarted; validation uses static checks and focused tests only.
