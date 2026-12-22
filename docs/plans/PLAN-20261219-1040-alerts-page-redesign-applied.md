# PLAN-20261219-1040 — Alerts Page Redesign: Applied Items

Source brief: `docs/ahmadi/alerts-review/PLAN-alerts-page-default-views-and-filters.md`
Design reference: `docs/ahmadi/alerts-review/Alerts page default views and filters.html`
Scope constraint: `/alerts` only. No database migration. No change to case creation or Remove duplicates workflow.

## Goal

Implement the consultant/designer review of the `/alerts` page on the existing schema: honest header cards, default system views with live counts, multi-select filters, MITRE combobox, summary strip, two-line rows with context, AI-closed audit view with Reopen. Derived fields are computed at read time so no migration was needed.

## Files / Services Discovered

- `apps/web/src/app/(app)/alerts/page.tsx` — page shell (unchanged, renders `AlertsView`).
- `apps/web/src/components/alerts/AlertsView.tsx` — old alert grid (rewritten).
- `apps/web/src/components/alerts/CreateCaseModal.tsx` — existing case workflow modal (reused unchanged).
- `apps/web/src/components/saved-views/SavedViewsBar.tsx` — generic saved views bar (kept unchanged for other pages).
- `apps/web/src/lib/api.ts` — typed client, `Alert`, `AlertFilters`, `alertsApi`, `savedViewsApi`.
- `apps/web/src/lib/mitreCatalog.ts` — existing MITRE catalog hook.
- `services/api/app/api/v1/endpoints/alerts.py` — list/stats/update endpoint; new facets, view counts, reopen.
- `services/api/app/services/alert_views.py` — new shared filter/facet/context engine.
- `services/api/app/services/funnel_stages.py` — funnel stage constants.
- `services/api/app/models/alert.py` — existing columns used (`canonical_alert_id`, `occurrence_count`, `llm_payload`, `tags`, `funnel_stage`, `status`, `mitre_tactics`, `mitre_techniques`), no schema change.
- `services/api/app/api/v1/endpoints/mitre.py` — existing catalog endpoints used by the combobox.
- `services/api/app/api/v1/endpoints/saved_views.py` — existing per-user saved views (reused unchanged).

## Step-by-Step Plan

- [x] Add shared filter/facet/view-count/context engine in `services/api/app/services/alert_views.py`.
- [x] Extend `AlertResponse` with derived row fields: `canonical_alert_id`, `occurrence_count`, `context`, `dup_summary`, `resolved_by_type`, `ai_verdict` (no schema change).
- [x] Extend `GET /api/v1/alerts` with multi-select filters: `stage`, `statuses`, `severities`, `case`, `duplicates`, `group`, `dispositions`, `confidence`, `resolved_by`, `rule`, `mitre_technique`, `mitre_tactic`, `host`, `user`, `tag`, `assigned_to`, `signal`, `sort`.
- [x] Add `GET /api/v1/alerts/facets` (standard faceting per dimension, tenant-scoped).
- [x] Add `GET /api/v1/alerts/views/counts` (system view counts, header cards, summary strip) using the same filter engine as the list.
- [x] Add `POST /api/v1/alerts/{alert_id}/reopen` (sets `status=new`, clears `resolved_at`/`disposition`, removes AI closure tags, sets `reopened_by_human`, logs ledger event; leaves case link/dedupe pointers untouched).
- [x] Mark human resolutions in existing tags (`resolved_by:human`) on PATCH status resolved/closed/false_positive.
- [x] Extend frontend API client (`apps/web/src/lib/api.ts`) with row fields, filter params, `alertsApi.facets`, `alertsApi.viewCounts`, `alertsApi.reopen`.
- [x] Add static system view definitions in `apps/web/src/components/alerts/alertsSystemViews.ts` (Work and Audit groups, URL sync helpers).
- [x] Add shared MITRE filter combobox in `apps/web/src/components/mitre/MitreFilterCombobox.tsx` (tactic section with counts, kill-chain order, technique grouped under parent, search by ID/name, unknown IDs shown as not in catalog).
- [x] Add views bar in `apps/web/src/components/alerts/AlertsViewsBar.tsx` (Work/Audit chips with live counts, user saved views, Save current view, Clear to default).
- [x] Add filter bar in `apps/web/src/components/alerts/AlertsFilterBar.tsx` (search, Stage/Status/Severity multi-select, Case, AI verdict, MITRE, Duplicates, More popover, active chips, Clear, sort, density).
- [x] Rewrite `apps/web/src/components/alerts/AlertsView.tsx`: header cards, views bar, filter bar, summary strip, audit banner, duplicate group banner, two-line rows with single severity badge, ×N and variety badges, Signal badge, context line, AI verdict/Closed by AI/Reopen, case chip and existing Create/Attach case modal, URL state, pagination.
- [x] Verify: `pnpm type-check` in `apps/web` passed.
- [x] Verify: `poetry run pytest tests/test_alerts_tenant_isolation.py tests/test_workspaces.py tests/test_saved_views_endpoint.py` passed (84 tests).
- [x] Verify: `poetry run ruff check app/services/alert_views.py` passed; PostgreSQL dialect compile check of all new queries passed.

## Modified Files Log

- `services/api/app/services/alert_views.py` (new: filter engine, facets, view counts, context/verdict/dup-summary helpers, catalog helpers).
- `services/api/app/api/v1/endpoints/alerts.py` (modified: response fields, list filters/sort, `/facets`, `/views/counts`, `/{id}/reopen`, human marker tag on status update).
- `apps/web/src/lib/api.ts` (modified: Alert/AlertFilters/facets/view-counts types, new client methods).
- `apps/web/src/components/alerts/AlertsView.tsx` (rewritten).
- `apps/web/src/components/alerts/AlertsFilterBar.tsx` (new).
- `apps/web/src/components/alerts/AlertsViewsBar.tsx` (new).
- `apps/web/src/components/alerts/alertsSystemViews.ts` (new).
- `apps/web/src/components/mitre/MitreFilterCombobox.tsx` (new).
- `docs/plans/PLAN-20261219-1040-alerts-page-redesign-applied.md` (new).
- `docs/plans/PLAN-20261219-1040-alerts-page-redesign-remaining.md` (new, remaining items).

Not modified (by constraint): `apps/web/src/components/alerts/CreateCaseModal.tsx`, case creation/dedupe workflow, DB schema/migrations.

## Risks & Dependencies

- No browser/visual verification was done; UI must be checked in the running console with live Splunk data.
- Context/host/user/`resolved_by_type`/`dup_summary` are derived at read time from `llm_payload.alert_fields` and existing tags. This avoids a migration but is slower at large scale and heuristic for `resolved_by_type`.
- New filters use JSONB predicates and expression grouping; indexes from brief section 4.3 are not added (would require migration).
- `GET /alerts/facets` and `/alerts/views/counts` run multiple aggregate queries without caching; acceptable for current dataset size, should be cached/paginated for 100k+ rows.
- Rows for AI-closed alerts use existing tags (`false_positive`) and `status`; a true `resolved_by_type` column still needs a migration and backfill (see remaining plan).
