# Correlation Multi-Workspace Routing Fix Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the local correlation engine create cases in the actual workspace that owns the alerts when `start-dev-local.ps1` predates workspace creation or Docker runs more than one tenant.

**Architecture:** The correlation engine already emits `tenant_id_hint` in its case payload. The case HTTP client will copy this hint into the existing `X-Tenant-Id` header. The API auth dependency will accept that header only for unauthenticated development requests after verifying that the tenant exists and is active. API-key and JWT authentication remain authoritative and cannot be overridden.

**Tech Stack:** FastAPI, Pydantic, asyncpg/PostgreSQL, httpx, pytest, PowerShell, Docker Compose

**Spec:** `docs/architecture/correlation-engine.md`

**Global Constraints:**
- Tenant isolation is mandatory: authenticated API-key/JWT tenant identity must never be overridden by `X-Tenant-Id`.
- Development fallback only: the tenant hint is honored only outside production-family environments.
- Empty `AISOC_CORRELATION_API_TOKEN` remains valid in development.
- The local startup script must not seed or pin an obsolete demo tenant as the correlation target.
- The minimal Compose file is infrastructure only and needs no application correlation section.
- Do not restart or relaunch local services after code edits.

---

### Task 1: Add failing tenant-routing tests

**Files:**
- Modify: `services/correlation/tests/test_case_client.py`
- Modify: `services/api/tests/test_workspaces.py`
- Test: `services/api/tests/test_cases_from_correlation.py`

**Interfaces:**
- Consumes: `_build_payload()` field `tenant_id_hint`.
- Produces: `X-Tenant-Id: <tenant_uuid>` on correlation case requests.
- API auth consumes the header only when credentials are absent and the environment is development.

- [ ] **Step 1: Capture headers in the correlation test client**

Update `SequenceClient.post()` to accept and record HTTP headers, then add an assertion that `tenant_id_hint` becomes `X-Tenant-Id`.

Run:

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\correlation'; poetry run pytest tests/test_case_client.py -q; Pop-Location
```

Expected: FAIL before implementation because the header is not sent.

- [ ] **Step 2: Add development tenant-resolution coverage**

Add tests for a valid active tenant hint, missing hint fallback to the demo tenant, invalid UUID fallback, and inactive/missing tenant fallback. Add a guard test that production never resolves a tenant hint.

Run:

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\api'; poetry run pytest tests/test_workspaces.py tests/test_cases_from_correlation.py -q; Pop-Location
```

Expected: FAIL before implementation because `get_current_user` does not read tenant headers.

### Task 2: Send the correlation tenant hint

**Files:**
- Modify: `services/correlation/app/services/case_client.py`
- Test: `services/correlation/tests/test_case_client.py`

- [ ] **Step 1: Send `tenant_id_hint` as `X-Tenant-Id`**

Keep API-key/JWT behavior unchanged: the HTTP header is supplemental only and authenticated API branches must ignore or validate it against their own tenant, never use it to widen scope.

- [ ] **Step 2: Run focused correlation tests**

Run:

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\correlation'; poetry run pytest tests/test_case_client.py -q; Pop-Location
```

Expected: PASS.

### Task 3: Resolve the hint in development auth

**Files:**
- Modify: `services/api/app/api/v1/deps.py`
- Test: `services/api/tests/test_workspaces.py`

- [ ] **Step 1: Extend unauthenticated development fallback**

Accept `X-Tenant-Id` as a FastAPI header parameter, parse a UUID, verify `Tenant.is_active` and existence, and set the dev `CurrentUser.tenant_id` to the hint. Missing, malformed, or inactive hints fall back to `DEMO_TENANT_ID`.

- [ ] **Step 2: Preserve authenticated identity**

Leave API-key resolution and JWT workspace membership logic unchanged. The header must not override either authenticated branch.

- [ ] **Step 3: Run focused API tests**

Run:

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\api'; poetry run pytest tests/test_workspaces.py tests/test_cases_from_correlation.py -q; Pop-Location
```

Expected: PASS.

### Task 4: Repair local startup configuration

**Files:**
- Modify: `docs/ahmadi/start-dev-local.ps1`
- Check: `docker-compose.yml`
- Check: `infra/compose/docker-compose.demo.yml`
- Check: `docs/ahmadi/docker-compose.minimal.yml`

- [ ] **Step 1: Correct correlation/API startup documentation**

Keep both API and correlation on `ENVIRONMENT=development`, keep `AISOC_CORRELATION_API_TOKEN=''` supported for local unauthenticated fallback, and clarify that tenant selection comes from each correlation payload rather than a hardcoded demo tenant.

- [ ] **Step 2: Check all Compose correlation blocks**

Ensure the root Compose and demo Compose pass `ENVIRONMENT` and `AISOC_CORRELATION_API_TOKEN`; do not add demo-only tenant variables or restart infrastructure. Confirm the minimal Compose file contains only infrastructure and does not require application-service tenant settings.

### Task 5: Final verification and progress tracking

**Files:**
- Create: `PROGRESS-correlation-workspace.md`

- [ ] **Step 1: Run narrow Python tests**

```powershell
Push-Location 'd:\Programming\Agentic_SOC\services\correlation'; poetry run pytest tests/test_case_client.py -q; Pop-Location
Push-Location 'd:\Programming\Agentic_SOC\services\api'; poetry run pytest tests/test_workspaces.py tests/test_cases_from_correlation.py -q; Pop-Location
```

- [ ] **Step 2: Run Pylance diagnostics or focused lint/compile checks**

Use available narrow diagnostics and run `python -m compileall` for touched Python files if no Pylance executable check is available.

- [ ] **Step 3: Record final status**

Document root cause, changed files, tests, and the fact that local services must remain running under hot reload and must not be restarted.
