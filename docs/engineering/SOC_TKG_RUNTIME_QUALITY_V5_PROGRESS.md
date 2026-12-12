# V5 coordinated release checkpoint • 2026-12-12

The V1 register (WP-01–37, TKG-01–16, INV-01–26) and V3 report (WP-38–61)
remain the evidence baseline. Only changes below supersede those results.
All local inputs are synthetic. Production activation and replay remain prohibited.

| Package | Result | Evidence |
|---|---|---|
| WP-62 | FIXED_AND_VERIFIED | SOC main cfc1a5a2 → b54484d9 fast-forward locally and on personal. Merge 8cb92587 contains 20b1f395 and all 17 team commits. List with git log --oneline cfc1a5a2..b54484d9. Only test_tkg_outbox.py conflicted. Verify both curated destination and missing destination. TKG main 1f93db78 unchanged, feature 1d1774f8 already contains main. Both safety/runtime-v5-20261212 refs retained locally. |
| WP-63 | IMPLEMENTED_NOT_FULLY_QUALIFIED | Merged Agents CI selection 141 passed, one real broker test skipped initially. Stage fixtures retain SIEM. |
| WP-64 | FIXED_AND_VERIFIED | API selection 166 passed on migrations through 104. Concurrent administrative close, renewed activity, late tag merge, dry run, one comment, no fabricated resolution and new → closed derived snapshots verified in test_case_auto_close_postgres.py. |
| WP-65–67 | IMPLEMENTED_NOT_FULLY_QUALIFIED | Team features retained. Digest and API tests included above. |
| WP-68–72 | BLOCKED | Runtime, images and paired exact-head CI pending. Retain both branches. |

Demo Compose now defaults AISOC_CASE_AUTO_CLOSE_ENABLED from 1 to 0 and
AISOC_CASE_AUTO_CLOSE_DRY_RUN from 0 to 1. Explicit environment values still
override defaults. Check resolved values before recreating API. Keep disabled
and dry-run for rollout and rollback. Days, interval seconds and batch size
remain 7, 3600 and 100. Only JSON object or empty tags are eligible.
AISOC_LEDGER_STORE_LLM_CONTENT defaults from 1 to 0 in Compose. Recreate
Agents after verifying privacy settings. Preserve independent DLP and TKG paths.

WP-42, WP-63, WP-65–66 evidence update
The pinned Kafka admin client needs explicit start and close. After repairing
the skipped fixture, 164 Agents tests passed including real single-node
Kafka 7.5.0 malformed input → durable DLQ → partition offset 1, SIEM, Persian
fallback, privacy, ledger, prompt integrity and stage ordering. This covers
neither provider translation fidelity nor a broker cluster failover.

## WP-38–46 historical compatibility

Only connector-normalized Splunk envelopes are eligible. Manual API submissions,
windowed detections and unreviewed sources retain their separate identities.
From services/fusion against a disposable migrated fixture, run
`python -m app.services.legacy_content --tenant UUID --connector UUID --alert UUID`.
The default transaction is read-only. Require reconstructed promotion, matching
source fingerprint, prior processing and operator review of the returned digest
before considering the same command with `--approve-digest DIGEST`. Scope by
tenant and connector. Pause rollout on missing proof, multiple candidates,
changed evidence, incomplete historical triage or unresolved deliveries. The
command verifies identity only. It cannot certify prior downstream success.
Index approved rows before enabling enforcement. Keep production off.
Revert to off to ignore mapping metadata without losing occurrences.
No historical ID, dedup hash, frozen payload or Case membership is rewritten.
The first historical occurrence is counted already. New occurrences stay in
SOC. A later TKG propagation contract must page by durable occurrence ID,
bind tenant, connector and canonical receipt, and append event time and source
references without replacing the original document. That contract is pending.

## WP-42 durable ownership

Migrate SOC through 105 before replacing Agents. Drain older workers before
activation. Keep dedup off for rollback and retain additive columns. A five
minute database lease replaces the transaction spanning inference. The verdict
transaction checks the live token under the deterministic run lock and clears
it atomically. Expiry is an ambiguous outcome and increments a counter on
reclaim. External calls can recur. In the native one-connection test the idle
count was one while a synthetic provider was suspended, another alert completed,
a same-alert contender was blocked, cancellation left an expiring lease, stale
and wrong-tenant completion failed and one actual committed verdict suppressed
replay. Test selection 32 passed, Kafka skipped on this rerun after separate
broker qualification. Missing post-verdict Case recovery remains open.
Fusion 60 passed and connector contracts 33 passed. Historical reuse was
verified on synthetic data only.

## Recovery across revisions

With TKG 249d17f or later, use the existing bounded
`python -m app.services.tkg.recovery --workspace UUID --binding UUID --delivery UUID`
from services/api. Start with --diagnose and then default dry run. For a terminal
or quarantined materialization, require an identical local receipt, source, KB,
projection, frozen bytes, current document version and matching event checksum.
Missing proof or a superseding revision requires individual review. Only after
review use --apply --verified-preview-incident REF. The atomic update records
the original error and returns this receipt to polling. No duplicate submission.
The HTTP 500 workflow retains its separate eligibility checks. HTTP 422 stays
outside automatic recovery. The new database_pool_timeout response is retriable.
No historical attribution is possible for the 46, 3 or 116 reported cases
without scoped record evidence. No production recovery was attempted.

Planner prompt v5 carries the remaining exploration time, token and call
allowances after reserving the assessment. Only three recent rejection codes
from eight observations can enter the extra memory field. The model boundary
still enforces limits. Local planner, prompt lock and four synthetic benchmark
selections passed 51 tests. No live model accuracy measurement.

## Investigator output

Report generation now handles provider construction failure and validates
both artifacts against the same evidence inventory, including the fallback.
The deterministic confidence matrix remains in English in both artifacts.
Readable ledger prompts, responses and previews require explicit non-production
opt-in. The production guard overrides that opt-in. Full reports remain in
their access-controlled artifact path. Synthetic Agents selection 199 passed,
one broker skip. Use TKG_TEST_CHAIN_DSN for lease fixtures and leave DATABASE_URL
unset for unit tests. Setting the global URL also enabled persistence for a
fictional unresolved tenant, which correctly failed its foreign key. This is
not evidence of recovery for unresolved real tenants.
