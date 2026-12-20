# PLAN-20261219-1040 — Alerts Page Redesign: Remaining Items

Source brief: `docs/ahmadi/alerts-review/PLAN-alerts-page-default-views-and-filters.md`
Related applied plan: `docs/plans/PLAN-20261219-1040-alerts-page-redesign-applied.md`
Status: pending — items not applied in this pass, either because the user required no migration/no workflow change, or because they need an owner decision before enforcement.

## Goal

Track the brief items that were deliberately deferred so they can be scheduled without changing the already-shipped `/alerts` page. Each item lists the reasons, target files, and the decision needed. Do not modify plan files from the review folder; this file is the working plan.

## Files / Services Discovered

- `services/api/app/models/alert.py` — needs additive columns (`resolved_by_type`, `resolved_by_id`, optional `dup_summary`).
- `services/api/migrations/` — migrations 115–135 are used; next migration would be 136+.
- `services/connectors/app/connectors/splunk.py` — builds `llm_payload.alert_fields`; candidate place to populate host/user columns on ingest.
- `services/fusion/` and `services/agents/` — AI closure / disposition logic and confidence threshold; guardrail policy lives here.
- `services/api/app/services/alert_views.py` — derived context/resolved_by/dup_summary logic added in applied pass.
- `services/api/app/api/v1/endpoints/alerts.py` — list/facets/views/reopen endpoints.
- `apps/web/src/components/cases/ManualCaseDialog.tsx` (and/or `CreateCaseModal.tsx`) — manual case modal behavior.
- `apps/web/src/components/alerts/AlertsView.tsx` — optional row badges and preview/bulk UI.
- `docs/openapi.yaml` — OpenAPI spec should be updated for new endpoints if required by CI gate.
- `tests/isolation/` — tenant-isolation gates for new tables/columns/cache keys.

## Step-by-Step Plan

- [ ] **P1 — Real `resolved_by_type` column + backfill.** Add `alerts.resolved_by_type` (`human`/`ai`/`system`/`rule`) and `resolved_by_id` nullable; set wherever status becomes `resolved` or stage `suppressed`; backfill current resolved alerts to `ai` unless a human audit event exists; switch read derivation to the column. Needs migration 136+ and owner approval.
- [ ] **P1 — Populate `affected_hosts` / `affected_users` columns at ingest + backfill.** Normalize short lower-case host + FQDN alias; extend `services/connectors`/fusion payload writer; provide backfill script with `--dry-run`, batching, tenant predicate and fill-rate report; add GIN index on `affected_users`. Do not touch case/correlation state. Needs migration.
- [ ] **P1 — Indexes from brief 4.3.** Partial index on `alerts (tenant_id, canonical_alert_id)` where not null; composite `(tenant_id, funnel_stage, status, severity)` and `(tenant_id, case_id)` if missing; GIN on `mitre_techniques` / `mitre_tactics`; verify `EXPLAIN (ANALYZE, BUFFERS)` at 641 / 20k / 100k rows. Needs migration.
- [ ] **P1 — AI auto-closure guardrails (product policy).** AI must not set `resolved`/`suppressed` below `AI_AUTOCLOSE_MIN_CONFIDENCE` (proposed 0.80); never auto-close Credential Access, Command and Control, Lateral Movement, Exfiltration or a never-auto-close rule list unless allowlisted; record rule/confidence/factors on closure. Requires changes to triage/fusion closure workflow and owner approval.
- [ ] **P1 — Stop misleading `false_positive` tag on AI closure.** Stop adding it automatically or rename to explicit `ai_closed` tag in triage/fusion; document migration. Changes closure workflow/tags.
- [ ] **P2 — Persist `dup_summary` on duplicate groups + "Rare in burst" view.** Add `alerts.dup_summary jsonb` maintained by dedupe code (`count`, first/last seen, distinct process/hash/user counts, rare members); backfill from existing `canonical_alert_id` groups; add `rare_in_burst` system view. Do NOT change dedupe key. Needs migration and touches dedupe write path (requires owner approval because Remove duplicates workflow must not change silently).
- [ ] **P2 — Row preview panel / split view.** Right-hand preview with evidence summary, timeline, entities, similar alerts, history, actions. New frontend component + possibly endpoint reuse.
- [ ] **P2 — Bulk actions.** Resolve with structured reason, Add to case, Create case, Assign, Reopen (single + bulk); needs backend bulk endpoint coverage and confirmation UX.
- [ ] **P2 — Manual case modal improvements.** Multi-host/time-range warning with host/user/rule counts and "One case per host"; default severity = highest selected severity; distinct host/user/process counts in left panel; record manual links as human links. Touches case creation UX/workflow — explicitly deferred by user instruction.
- [ ] **P3 — Priority sort "why" tooltip.** Server currently sorts priority with documented formula in SQL; add visible factor breakdown ("why") sourced from factors/confidence/severity.
- [ ] **P3 — Per-user "new since last visit".** Needs per-user seen-state storage (migration or user preference) and frontend indicator.
- [ ] **P3 — MSSP queue/SLA timers.** Reuse SLA service; UI timers on rows/views.
- [ ] **P3 — Cursor pagination + caching for facets/views.** Replace offset pagination with cursor contract; cache facets and view counts 30–60s per `(tenant, filter hash)` (Redis keys prefixed `tenant:{id}:`); target p95 < 300 ms at 100k alerts.
- [ ] **P3 — Update OpenAPI/CI artifacts.** Regenerate or update `docs/openapi.yaml` if the OpenAPI diff gate covers the new `/alerts/facets`, `/alerts/views/counts`, `/alerts/{id}/reopen` routes.
- [ ] **Verification — two-tenant isolation tests and integration tests on real Postgres.** Add tests from brief section 10 (default count 117, header cards, filter counts, reopen flow, system view immutability/duplicate, context line no GUID/empty segment) against a fixture with the same shape as the dev dump.

## Modified Files Log

- `docs/plans/PLAN-20261219-1040-alerts-page-redesign-remaining.md` (new). No application code modified by this plan.

## Risks & Dependencies

- Migration items (136+) must follow repository migration conventions and be additive/idempotent; old DB is planned to be rebuilt, so coordinate ordering.
- Guardrail/tag items change AI closure and dedupe write paths; they need explicit owner approval and regression tests on case/correlation behavior.
- Derived `resolved_by_type` is a heuristic (tags) until the P1 column/backfill ships; any manual PATCH status changes before that are marked with `resolved_by:human`.
- Reopen currently resets status/disposition/tags and stage only for suppressed/ingested/deduplicated; behavior for alerts inside cases (whether to detach or keep case link) needs product decision.
- Manual case modal changes were explicitly out of scope for the applied pass and wait for the user's decision.
- Facet/view count endpoints are uncached; scale work is required before the 100k-alert performance target.
