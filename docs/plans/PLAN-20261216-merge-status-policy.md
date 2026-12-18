# Merge Status Policy Implementation Plan

**Goal:** Apply the active-state-first merge status policy and show clear status impact before and after merge confirmation.

**Architecture:** Candidate cards already carry source/target status. The API merge transaction computes one canonical target status from both statuses and persists it with source/target status in the merge snapshot. The UI renders status badges and a confirmation preview.

**Tech Stack:** FastAPI, asyncpg, PostgreSQL, Next.js, React, TypeScript, pytest, Vitest.

## Status policy

Active-state-first ranking:
- closed = 0
- resolved = 1
- contained = 2
- investigating = 3
- triaged = 4
- new = 5

The merged target status is the more active status between source and target. Closed + open => open; closed + investigating => investigating; resolved + investigating => investigating; pending/triaged + investigating => investigating; closed + closed => closed.

## Files

- Modify: `services/api/app/services/case_merge/merge.py`
- Modify: `services/api/app/services/case_merge/candidates.py`
- Modify: `services/api/app/api/v1/endpoints/case_merge.py`
- Modify: `apps/web/src/lib/caseMerge.ts`
- Modify: `apps/web/src/components/cases/MergeTab.tsx`
- Test: `services/api/tests/test_case_merge_metrics.py`
- Test: `services/api/tests/test_case_merge_family_scoring.py`
- Test: `apps/web/src/components/cases/MergeTab.test.tsx`

## Tasks

- [x] Add pure `merged_case_status(source_status, target_status)` and tests for all status combinations.
- [x] Update target status and snapshot fields in merge transaction.
- [x] Add status badges to source/target rows and right detail cards.
- [x] Add status preview to merge confirmation dialog.
- [x] Run focused API and UI tests.
