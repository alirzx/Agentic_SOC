# Correlation Dedup Witness Analysis Implementation Plan

> **For agentic workers:** Follow this plan task-by-task. Preserve tenant scoping and canonical-only Case membership.

**Goal:** Include soft-deduplicated alerts as supporting correlation evidence in normal processing and rebuild, regardless of whether dedup ran before or after Case creation, while retaining the canonical-winner/witness storage contract.

**Architecture:** Broaden evidence/context and rebuild cohorts, not independent ownership claims. Existing canonicalization maps known losers to witnesses; the Case write path continues to accept canonical members only. Keep the Hide dedup control client-side and view-only.

**Tech Stack:** Python 3.11, asyncpg, PostgreSQL, pytest, Markdown/MDX.

**Spec:** User-approved request in the conversation dated 2026-12-20.

## Global Constraints

- Do not change service, database, or Neo4j runtime processes as part of verification.
- Do not add schema or migration changes unless existing storage proves insufficient.
- Keep tenant scoping on all database queries.
- Dedup losers remain witnesses/occurrences, never independent Case members.
- Preserve independent-claim safeguards that prevent a loser from being reclaimed as a new alert.

## Goal

Make correlation analysis and rebuild examine relevant loser evidence independent of dedup timing. Keep durable Case membership canonical-only and preserve the witness relation.

## Files / Services Discovered

- `services/correlation/app/services/engine.py` — claim/context loading, observation persistence, canonical/witness partition, and Case membership projections.
- `services/correlation/app/services/rebuild_phases.py` — archive, reset, count, seed, and witness-finalization phases.
- `services/api/app/services/correlation_rebuild.py` — rebuild preview/eligible count, snapshots, reset scope, and seed creation.
- `services/correlation/app/worker.py` and `services/correlation/app/services/reassessment_queue.py` — independent work discovery and retry selection; preserve their no-independent-claim behavior unless evidence flow requires a narrowly-scoped adjustment.
- `services/correlation/tests/test_case_entity_projection.py` — currently asserts dedup IDs are excluded from observation unions.
- `services/correlation/tests/test_engine_db.py` — includes the guard that dedup losers are not independently claimed.
- `services/correlation/tests/test_rebuild_worker_contract.py` — rebuild worker/phase contract.
- `docs/architecture/correlation-engine.md`, `docs/architecture/case-lifecycle.md`, and `apps/docs/docs/concepts/cases.md` — current statements that dedup losers are excluded from correlation evidence.
- `apps/web/src/components/correlation/CorrelationInspectModal.tsx` — Hide dedup is local display filtering only; no behavior change is planned there.

## Step-by-Step Plan

| Step | File or service | Work | Status |
| --- | --- | --- | --- |
| 1 | `services/correlation/app/services/engine.py` | Include known dedup losers in eligible context and durable observation unions; retain independent claim guards, canonicalization, and canonical-only Case membership. Add an explanatory comment at the selection boundary. | [ ] pending |
| 2 | `services/api/app/services/correlation_rebuild.py` | Align eligible counts, pre-reset snapshots, reset cohort, and rebuild item seeding so dedup rows are not omitted from one phase. | [ ] pending |
| 3 | `services/correlation/app/services/rebuild_phases.py` | Align worker archive/count/reset/seed phases with the API cohort and keep final witness attachment idempotent. | [ ] pending |
| 4 | `services/correlation/tests/test_case_entity_projection.py` | Replace the old exclusion assertion with coverage for loser evidence persistence while canonical membership projection remains filtered. | [ ] pending |
| 5 | `services/correlation/tests/test_engine_db.py` | Preserve the independent-claim regression test and add/adjust coverage that a dedup loser may be analysis context without being claimed independently. | [ ] pending |
| 6 | `services/correlation/tests/test_rebuild_worker_contract.py` | Assert rebuild phases include dedup rows consistently and retain witness finalization. | [ ] pending |
| 7 | `docs/architecture/correlation-engine.md` | Document that dedup status does not exclude supporting evidence from correlation; canonical winners alone become Case members and losers remain witnesses. | [ ] pending |
| 8 | `docs/architecture/case-lifecycle.md` | Clarify analysis evidence versus Case membership and witness behavior before/after manual dedup. | [ ] pending |
| 9 | `apps/docs/docs/concepts/cases.md` | Align the user-facing explanation of dedup occurrences, evidence, and the Hide dedup view toggle. | [ ] pending |
| 10 | Focused tests | Run the DB-free correlation/rebuild contract tests; run DB-dependent tests only if their disposable database is already available. | [ ] pending |

## Modified Files Log

- None yet.

## Risks & Dependencies

- Removing the filters from `_claim` would reintroduce a regression where a dedup loser is claimed as a new independent alert; that guard must remain.
- Rebuild API and worker cohort calculations must match, or progress totals, resume behavior, and seeded item counts can diverge.
- Observation evidence may include loser IDs, while `case_observation_members`, `aisoc_cases.alert_ids`, and Case API membership must remain canonical-only.
- A loser marked after a Case is already created is not ordinarily reclaimed because it still has Case ownership/terminal state; the existing dedupe operation must preserve or attach its witness relation.
- The Hide dedup toggle only filters already-returned payload data in the browser; it cannot create missing witness records or change scores.

## Modified Files Log

- None yet.
