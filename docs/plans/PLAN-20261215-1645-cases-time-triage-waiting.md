# Cases Time Filters and Triage-Waiting Count Implementation Plan

**Goal:** Add a tenant-scoped triage-waiting alert count to the Cases stats and precise created/updated date filtering to the Cases list and totals endpoints.

**Architecture:** `aisoc_cases.created_at/updated_at` remain the Case date authority. The pending count is alert-level: count only alerts still waiting inside the correlation triage grace. The API owns SQL/filter construction, cache-key parity, and tenant scoping; the web remains a typed consumer of list/totals responses.

**Tech Stack:** FastAPI, SQLAlchemy text queries, PostgreSQL, Next.js/React/TypeScript, SWR, Vitest.

## Files / Services Discovered

- `services/api/app/api/v1/endpoints/cases.py`
- `services/api/tests/test_cases_tenant_isolation.py`
- `apps/web/src/lib/api.ts`
- `apps/web/src/components/cases/CasesView.tsx`
- `apps/web/src/components/cases/CasesView.correlation.test.tsx`
- `PROGRESS-cases-time-triage-waiting.md`

## Step-by-Step Plan

- [ ] 1. Extend `CaseTotalsResponse`, cache key, and `/cases/totals` with `triage_pending_alert_total`.
- [ ] 2. Count only tenant-scoped alerts with empty disposition that are younger than `AISOC_CORRELATION_TRIAGE_GRACE_SECONDS`, are not cased/deduplicated/no-case, and have no closeable disposition.
- [ ] 3. Add list/totals date params: `date_field` (`created_at|updated_at`), `date_from`, `date_to` and apply them exactly to `aisoc_cases`.
- [ ] 4. Include date params in `CaseFilters`, `casesApi.list()`, `casesApi.totals()`, cache keys, and returned totals model.
- [ ] 5. Add date-field and preset controls to `CasesView`, exact from/to datetime inputs, and saved-view snapshot fields.
- [ ] 6. Add a filter-aware amber triage-waiting stat card and ensure clear-filters resets date state.
- [ ] 7. Add API source/tenant/date/pending-count tests and Vitest UI/saved-view/date-control tests.
- [ ] 8. Run narrow API/Vitest suites, `git diff --check`, and `pnpm type-check` as applicable.

## Modified Files Log

- Pending implementation.

## Risks & Dependencies

- Date timezone: use ISO timestamps and PostgreSQL-bound timezone-aware values; UI sends exact local datetime values converted to ISO UTC.
- Pending count must not count already-cased, deduplicated, no_case, closeable FP/benign/BTP alerts.
- The 30-minute grace default must match `AISOC_CORRELATION_TRIAGE_GRACE_SECONDS`; keep 1800 seconds as fallback.
- Date filters apply to cases only, while pending count remains alert-level and tenant-scoped.
