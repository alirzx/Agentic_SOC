# Case-Member Dedupe + Witness Hardening — Implementation and Post-Run Record

- Date: 2026-12-17
- Scope: tenant `00000000-0000-0000-0000-000000000001`, database `aisoc` (`192.168.220.128:5433`)
- Status: implemented, migrated, executed via **Remove duplicates**, and verified in the live database

## Goal

1. Make **Remove duplicates** safe for correlated cases:
   - Deduplicate only exact duplicates inside the same case (same logical key + 15-minute window).
   - Never merge two cases and never mix cased and uncased alerts in one dedupe group.
   - Never set `alert_id.case_id = NULL` and never delete a case.
   - Keep duplicate (loser) alerts attached to their case via `case_id`, remove them from `aisoc_cases.alert_ids`, mark them `funnel_stage='deduplicated'` with `canonical_alert_id`, and record them in `case_dedup_witnesses`.
2. Remove the old `correlation_state='deduplicated'` / `deduplicated_into_case` contract from code, migrations, and data.
3. Make the correlation modal hide deduplicated alerts in **Graph, Alerts, Timeline, and Observations** tabs consistently.
4. Keep the Entities panel usable: wrap long entity names to at most 2 lines without changing hover buttons (`D`, `focus`, `hide`).
5. Verify the live database immediately after the user ran **Remove duplicates**.

## Files / Services Discovered

| Area | Path | Role |
|---|---|---|
| Dedupe service | `services/api/app/services/exact_dedupe.py` | Exact dedupe grouping, logical keys, marking losers, witness attachment, audit output |
| Case API | `services/api/app/api/v1/endpoints/cases.py` | Case evidence / `alert_ids` cache / `alert_count` projection / correlation timeline |
| Candidate discovery | `services/api/app/services/candidate_discovery.py` | Case-scoped observations and candidates |
| Correlation engine | `services/correlation/app/services/engine.py` | `_link_case`, `alert_ids` cache rebuild, case cleanup paths |
| Correlation worker | `services/correlation/app/worker.py` | Pending-alert selection and claim loop |
| Correlation repair scripts | `services/correlation/app/scripts/reconcile_canonical_occurrences.py` | Canonical occurrence reconciliation and case dedupe flag |
| Correlation witness helper | `services/correlation/app/services/case_dedup_witnesses.py` | Attach/detach witness rows |
| DB migrations | `services/api/migrations/116`–`120` | Witness table, backfill, membership guards, case dedupe guard flag, legacy state cleanup |
| Frontend modal | `apps/web/src/components/correlation/CorrelationInspectModal.tsx` | Hide-dedup behavior in Alerts / Graph / Timeline / Observations |
| Frontend entities | `apps/web/src/components/correlation/GraphEntityPanel.tsx` | Entity label wrapping |
| Architecture docs | `docs/architecture/correlation-engine.md`, `docs/architecture/case-lifecycle.md` | Updated correlation and case lifecycle contracts |

## Step-by-Step Plan

| # | Step / File or Service | Status |
|---|---|---|
| 1 | `116_case_dedup_witnesses.sql`: create `case_dedup_witnesses` + indexes + witness guard trigger | [x] |
| 2 | `117_dedup_witness_backfill.sql`: backfill witness rows from existing canonical pointers | [x] |
| 3 | `118_case_membership_guards.sql`: add `trg_alerts_case_membership_guard` and `trg_cases_delete_guard` | [x] |
| 4 | `exact_dedupe.py`: case-scoped grouping, case-member dedupe, witness attachment, false-positive exemption for cased alerts, `status`/`correlation_decision_reason` in logical-key input, remove `correlation_state='deduplicated'` writes | [x] |
| 5 | `119_case_member_dedupe_guard.sql`: allow `cased -> deduplicated` only with transaction-local `aisoc.allow_case_dedupe=on` | [x] |
| 6 | `correlation` engine: stop writing/reading dedupe correlation states; rebuild `alert_ids` cache from canonical members only; register witness attach | [x] |
| 7 | `worker.py`, `candidate_discovery.py`, `reconcile_canonical_occurrences.py`, `cases.py`: remove `correlation_state='deduplicated'`/`deduplicated_into_case`; align case evidence and counts with canonical members | [x] |
| 8 | `077_correlation_engine.sql`, `101_correlation_evidence_and_search_windows.sql`: remove dedupe values from comments/allowed-value lists | [x] |
| 9 | `120_correlation_state_dedup_cleanup.sql`: migrate legacy `correlation_state` values (`cased -> cased`, uncased -> `NULL`) | [x] |
| 10 | `GraphEntityPanel.tsx` + test: 2-line clamp for entity labels, hover buttons unchanged | [x] |
| 11 | `CorrelationInspectModal.tsx` + test: filter deduplicated observations/timeline in Timeline and Observations tabs, add hidden-dedup summary messages | [x] |
| 12 | Update architecture docs: `correlation-engine.md`, `case-lifecycle.md` | [x] |
| 13 | Run focused tests: API dedupe/correlation suite and frontend vitest tests | [x] |
| 14 | Apply migrations 116–120 to live DB and run **Remove duplicates** from UI | [x] |
| 15 | Post-run live DB audit (counts, invariants, witnesses, audit log, worker activity) | [x] |
| 16 | Remove temporary review/plan docs from `docs/ahmadi/case-review/` and keep this plan as the permanent record | [x] |

## Detailed Changes

### Database and guards

- `case_dedup_witnesses` stores `(tenant_id, case_id, alert_id, canonical_alert_id, observation_key, attached_at, attached_by, source)`.
  - One row per deduplicated loser; primary key `(tenant_id, case_id, alert_id)`.
  - Trigger `trg_case_dedup_witness_guard` rejects missing canonical pointer, self-pointer, and cross-tenant case.
- `trg_alerts_case_membership_guard` protects case membership changes and blocks turning a cased alert into `deduplicated` unless the transaction sets `aisoc.allow_case_dedupe=on`.
- `trg_cases_delete_guard` protects against case deletion without the explicit transaction flag.
- Migration 120 removed legacy `correlation_state` values; after cleanup: 0 rows use `deduplicated` / `deduplicated_into_case`, and `correlation_state` is only `cased`, `no_case`, `claimed`, or `NULL`.

### Dedupe semantics

- Candidate selection excludes alerts that already have a witness row, `canonical_alert_id`, `funnel_stage='deduplicated'`, or `funnel_stage='suppressed'`.
- Cased alerts skip the disposition/tag false-positive filter so legitimate case members can collapse.
- Grouping key includes logical alert identity plus `status` and `correlation_decision_reason`; groups are partitioned by `case_id`, so:
  - no group crosses two cases;
  - no group mixes cased and uncased alerts;
  - uncased alerts are grouped among themselves as before.
- Marking a loser:
  - keeps `case_id` unchanged;
  - sets `funnel_stage='deduplicated'` and `canonical_alert_id=<winner>`;
  - inserts a `case_dedup_witnesses` row (only for cased losers);
  - removes the loser from `aisoc_cases.alert_ids`;
  - does not delete any alert row.
- Legacy case mutation path (`dedupe_exact_cases`) remains retired and returns `case_mutation_retires_to_correlation_engine`; `cases_deleted=0`.

### Frontend behavior

- `CorrelationInspectModal`: Timeline and Observations tabs now use the same dedup filter as Alerts/Graph; hidden counts are reported in the summary text and empty states are handled.
- `GraphEntityPanel`: entity label uses `line-clamp-2 break-words leading-snug`; hover buttons `D`, `focus`, `hide` remain unchanged.

## Verification

### Tests run earlier in this work

- `services/api`: `python -m pytest tests/test_exact_dedupe.py tests/test_dedup_three_layer.py tests/test_candidate_discovery_filters.py tests/test_correlation_rebuild_transaction.py tests/test_legacy_case_writer_gates.py -q` → 82 passed.
- `apps/web`: `npx vitest run src/components/correlation/GraphEntityPanel.test.tsx` → 15 passed; `CorrelationInspectModal.test.tsx` → 8 passed.
- Not run: `services/api/tests/api/v1/test_tkg_outbox.py` (missing `prometheus_client` in the local environment).

### Live database check after Remove duplicates (2026-12-17, ~17:13 local / 13:40 UTC)

Remove duplicates run recorded in `audit_log`:

- Time: `2026-12-17 13:21:26 UTC`; endpoint `POST /api/v1/soc/funnel/dedupe-exact` returned HTTP 200.
- `audit_log.changes` result:
  - `alerts_deduplicated = 1453`
  - `groups_collapsed = 131`
  - `case_witnesses_attached = 1376`
  - `dangling_pointers = 0`, `nested_pointers_relinked = 0`
  - cases path: `case_mutation_retires_to_correlation_engine`, `cases_deleted = 0`, `deleted_ids = []`
  - Note: `alerts_deleted` is the historical response field name; physical alert count stayed 2094 (no row was physically deleted).

Alert totals:

| Metric | Count |
|---|---:|
| Total alerts | 2094 |
| Visible alerts endpoint count (all except `funnel_stage='deduplicated'`) | **641** (= 2094 − 1453) |
| `funnel_stage='deduplicated'` | 1453 |
| `canonical_alert_id IS NOT NULL` | 1453 |
| Cased alerts (`case_id IS NOT NULL`) | 1691 (315 canonical + 1376 deduplicated) |
| Uncased alerts | 403 (77 deduplicated + 326 other) |
| Cased deduplicated with witness rows | 1376 |
| Uncased deduplicated | 77 |
| `case_dedup_witnesses` rows | 1376 (23 cases, source=`exact-dedupe`, all with `observation_key`) |

Funnel stage distribution: `deduplicated` 1453, `cased` 315, `suppressed` 208, `triaged` 83, `investigating` 35.

Dedupe groups:

| Group type | Groups | Losers |
|---|---:|---:|
| Cased (case-member) | 122 | 1376 |
| Uncased | 9 | 77 |
| Total | 131 | 1453 |

Largest cased groups by rule: Process Execution via WMI 641 losers, Whoami 327, Windows Possible Credential Dumping 121, Suspicious C2 Named Pipe 61, SOAPHound 60 (these 60 belong to the uncased groups), ADFS Web Services 44, Mimikatz Crypto Export 43, HTML Help Spawn 39.

Cases:

| Metric | Value |
|---|---:|
| Total cases | 28 |
| Cases by `correlation-engine` / `creation_method='graph_correlation'` | 28 / 28 |
| status=`new`, merge_state=`active` | 28 / 28 |
| Cases with 0 canonical members | 0 |
| Cases with 1 canonical member | 0 |
| Canonical members per case (min / avg / max) | 2 / 11.25 / 60 |
| All alerts per case including witnesses (min / max) | 2 / 441 |
| Cases with witnesses | 23 |
| Cases with no witnesses | 5 |
| `aisoc_cases.alert_ids` cache vs canonical members mismatch | 0 |

Case `61d7bdbf-2feb-42ca-afc3-bb454b17f76c`: 9 canonical members in `alert_ids`, 229 witnesses, 238 total alerts with `case_id`. This matches the dry-run result (8 winners / 229 witnesses / 1 untouched).

Integrity checks (all returned 0):

- witness alert missing from `alerts`; witness alert with `case_id` NULL; witness alert `case_id` differing from witness `case_id`; witness case missing or cross-tenant; `alert_id = canonical_alert_id`.
- witness canonical alert missing; witness canonical not a member of the same case; witness loser not in `deduplicated` stage; witness loser with `canonical_alert_id` NULL; witness loser with `case_id` NULL.
- witness alert duplicated across two cases; witness alerts present in `aisoc_cases.alert_ids`; deduplicated alerts present in `aisoc_cases.alert_ids`.
- deduplicated alerts without `canonical_alert_id`; non-deduplicated alerts with `canonical_alert_id`; deduplicated alerts without witness rows where cased; witness row count vs cased deduplicated count.
- dangling/self/nested `canonical_alert_id`; canonical winner itself deduplicated/suppressed/from another tenant.
- alerts pointing to a missing case; `alert_ids` entry not matching an alert member; cases with cache != canonical member count.
- `correlation_state='deduplicated'` leftover; `deduplicated` with unexpected `correlation_state`; `correlation_observations.alert_ids` referencing missing alerts.

Remaining uncased state (for follow-up):

- `claimed`: 122 (86 suppressed, 29 triaged, 7 investigating) — down from 238 before case-member dedupe.
- `no_case`: 204 (122 suppressed, 54 triaged, 28 investigating).
- `deduplicated` uncased: 77 (60 claimed SOAPHound losers + 7 no_case PaperCut + 10 no_case Named Pipe).
- Uncased, non-suppressed, non-deduplicated: 118.

Worker after dedupe:

- `correlation_worker_status`: instance `correlation-1`, status `healthy`, 103 cycles, 0 failures, last success `2026-12-17 13:40:51 UTC`.
- 268 correlation decisions from `13:33:49` to `13:34:35 UTC`: 63 `attach`, 1 `new_component`, 46 `no_case`, 158 `candidate`.
- New case created after dedupe: `a3cb0a82-6e12-4f08-a5f7-ff007138ed0a` at `13:34:26 UTC` with 3 alerts (no dedup members); 5 cases were updated in that cycle.
- Migrations applied: 116–118 at `09:44:43 UTC`; 119–120 at `13:17:59 UTC`. Active triggers: `trg_alerts_case_membership_guard`, `trg_case_dedup_witness_guard`, `trg_cases_delete_guard`.

### Post-run observations / follow-up candidates

1. **Uncased loser pointing at a winner that later joined a case:** 12 SOAPHound uncased `deduplicated` losers point to canonical alert `a07de587-c0cb-5b29-90b6-f5014a317185`; the worker attached that winner to new case `a3cb0a82` at 13:34. The losers keep `case_id` NULL and have no witness row, so no cross-case merge happened and invariants hold. Decide whether attaching a formerly-uncased canonical should backfill witness rows for its uncased losers or leave them uncased.
2. **Claimed loop:** 122 uncased alerts remain `claimed` (86 already `suppressed`/`likely_benign`). This is separate from dedupe and still needs a policy fix so suppressed alerts do not re-enter the correlation claim loop.
3. **Correlation container config:** `correlation_worker_status.runtime_config` still shows `db_pool_min=4`, `db_pool_max=30`; confirm whether the running correlation image matches the latest repository defaults.
4. **Test environment:** `test_tkg_outbox.py` needs `prometheus_client` installed to run locally.

## Modified Files Log

Runtime code and schema (from this hardening work):

- `services/api/app/services/exact_dedupe.py` — case-member dedupe, witness attach, logical-key fields, removed legacy dedupe correlation states.
- `services/api/app/api/v1/endpoints/cases.py` — canonical `alert_count` projection, removed dedupe correlation states.
- `services/api/app/services/candidate_discovery.py` — removed dedupe correlation states and docstring update.
- `services/correlation/app/services/engine.py` — removed dedupe correlation states, canonical-only `alert_ids` cache rebuild.
- `services/correlation/app/worker.py` — removed dedupe states from pending checks.
- `services/correlation/app/scripts/reconcile_canonical_occurrences.py` — removed dedupe-state writes, added `aisoc.allow_case_dedupe` flag.
- `services/correlation/app/services/case_dedup_witnesses.py` — witness attach/detach helper.
- `services/api/migrations/077_correlation_engine.sql` — removed dedupe state values from comments/allowed set.
- `services/api/migrations/101_correlation_evidence_and_search_windows.sql` — removed dedupe state values from allowed set.
- `services/api/migrations/116_case_dedup_witnesses.sql` — new witness table and trigger.
- `services/api/migrations/117_dedup_witness_backfill.sql` — witness backfill.
- `services/api/migrations/118_case_membership_guards.sql` — alert membership and case delete guards.
- `services/api/migrations/119_case_member_dedupe_guard.sql` — transaction-local case dedupe flag in membership guard.
- `services/api/migrations/120_correlation_state_dedup_cleanup.sql` — cleanup of legacy `correlation_state` values.
- `apps/web/src/components/correlation/GraphEntityPanel.tsx` — 2-line entity name clamp.
- `apps/web/src/components/correlation/GraphEntityPanel.test.tsx` — updated label wrap test.
- `apps/web/src/components/correlation/CorrelationInspectModal.tsx` — dedup filtering for Timeline and Observations tabs.
- `apps/web/src/components/correlation/CorrelationInspectModal.test.tsx` — new hide-dedup tests for Timeline/Observations.
- `docs/architecture/correlation-engine.md` — updated dedupe/correlation state contract.
- `docs/architecture/case-lifecycle.md` — updated case membership/witness lifecycle contract.
- `services/api/tests/test_exact_dedupe.py`, `services/api/tests/test_dedup_three_layer.py`, `services/api/tests/test_candidate_discovery_filters.py` — updated/added tests for case-scoped dedupe and witness behavior.
- `docs/plans/PLAN-20261217-1713-case-member-dedupe-and-witness-hardening.md` — this permanent record.

Temporary review documents deleted after this report (contents folded into this plan and database):

- `docs/ahmadi/case-review/2026-12-17-case-status-review-before-remove-duplicates-fa.md`
- `docs/ahmadi/case-review/2026-12-17-case-61d7bdbf-investigation-fa.md`
- `docs/ahmadi/case-review/PLAN-2026-12-16-Case-and-remove-duplicates-hardening.md`
- `docs/ahmadi/case-review/agentic-soc-post-hardening-case-review.md`

## Risks & Dependencies

- All runtime changes are currently uncommitted in the working tree; deployment requires rebuilding/restarting the API, correlation worker, and web containers with the new code.
- Migrations 119 and 120 already ran on the live database; never rerun a destructive variant without checking `aisoc_schema_migrations`.
- The database was backed up by the user before Remove duplicates. The audit result shows only one `soc_funnel:dedupe_exact` entry at 13:21:26 UTC, consistent with a restore from backup before the earlier run.
- `aisoc.allow_case_dedupe` is transaction-local and must only be set by the exact-dedupe path around the guarded `UPDATE`; manual SQL edits without the flag will be rejected by the trigger (intended).
- Uncased dedup losers whose canonical winner later joins a case remain uncased and without witness rows; confirm whether product wants automatic witness backfill for that case.
- The claimed loop (122 alerts, including 86 suppressed) is still open and is independent of dedupe correctness.
- `test_tkg_outbox.py` cannot run locally until `prometheus_client` is installed.
