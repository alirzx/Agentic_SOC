# Correlation Triage Grace Implementation Plan

> **For agentic workers:** Implement this plan task-by-task. Use checkbox syntax for tracking.

**Goal:** Prevent untriaged alerts younger than 30 minutes from entering correlation, while allowing alerts to correlate immediately after a disposition is persisted or after the configurable grace window expires.

**Architecture:** PostgreSQL alert state remains authoritative. The correlation worker exposes an environment-configurable grace window; all claim/context/pending/backfill SQL paths apply the same age+disposition rule. No migration is required because `alerts.created_at` and `alerts.disposition` already exist.

**Tech Stack:** Python 3.11/3.13, FastAPI, asyncpg, Pydantic, pytest, PostgreSQL.

## Global Constraints

- Grace default is 1800 seconds (30 minutes).
- Triage complete is defined by a non-empty canonical `alerts.disposition` persisted by Agents.
- Alerts with `disposition` in `false_positive`, `benign`, `benign_true_positive` never enter correlation, even after grace expires.
- Alerts with no disposition younger than grace are neither claimed nor loaded as context.
- Alerts with no disposition older than grace become final correlation candidates and are not required to have triage completed.
- Alerts with any non-closeable disposition (for example `needs_review`, `true_positive`, `likely_tp`) enter correlation immediately.
- Tenant isolation remains mandatory.
- Do not restart local application or database services for validation.

## Task 1: Add Configurable Triage Grace

**Files:**
- Modify: `services/correlation/app/core/config.py`
- Modify: `services/correlation/tests/test_config_streaming.py`

**Implementation:**
- Add `triage_grace_seconds: int = Field(default=1800, alias="AISOC_CORRELATION_TRIAGE_GRACE_SECONDS")`.
- Reject negative values.
- Add `triage_grace_seconds` to `runtime_case_config()`.

**Validation:**
- `poetry run pytest tests/test_config_streaming.py -q`

## Task 2: Apply Grace to Claim and Context SQL

**Files:**
- Modify: `services/correlation/app/services/engine.py`
- Modify: `services/correlation/tests/test_engine_db.py`

**Implementation:**
- `_claim()` accepts only alerts that meet both constraints:
  - disposition is non-empty, OR
  - `created_at <= now() - make_interval(secs => triage_grace_seconds)`.
- `_load_context()` uses the same rule.
- `_backfill_missing_observations()` excludes untriaged young alerts.
- `_run_reassessment_lane()` remains tenant-scoped and may reconsider historical alerts, but does not use untriaged young alerts in ordinary claimed work.

**Validation:**
- Fresh DB-backed narrow test for triaged, untriaged young, untriaged expired, and auto-closeable dispositions.

## Task 3: Apply Grace to Worker Pending Poll

**Files:**
- Modify: `services/correlation/app/worker.py`
- Modify: `services/correlation/tests/test_worker_status.py` or a new narrow source-contract test.

**Implementation:**
- Worker pending-work poll must include the same age+disposition predicate, so it does not busy-loop on young untriaged alerts.
- Runtime heartbeat continues to expose `triage_grace_seconds`.

**Validation:**
- Worker narrow tests/source contract.

## Task 4: Documentation and Local Starter

**Files:**
- Modify: `docs/deployment/env-vars.md`
- Modify: `docs/ahmadi/start-dev-local.ps1`
- Optionally modify `apps/docs/docs/deployment/env-vars.md` if it mirrors source env docs.

**Implementation:**
- Document `AISOC_CORRELATION_TRIAGE_GRACE_SECONDS=1800`.
- Set the env in correlation direct and detached startup blocks consistently.

**Validation:**
- Text/source contract; no service restart.

## Final Validation

- Run correlation config, DB, worker, and source contract tests.
- Run `git diff --check`.
- Run `pnpm type-check` only if TypeScript files change.
- Do not start/restart local services for validation.
