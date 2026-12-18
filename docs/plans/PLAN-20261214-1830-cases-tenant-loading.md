# Cases Tenant Loading Fix Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Prevent the Cases page from rendering demo-tenant counts before revalidating the analyst's active workspace.

**Architecture:** Remove tenant-dependent server prefetching from the Cases route and render an unscoped loading state until the client resolves `getActiveTenantId()`. Add the active tenant UUID to every Cases SWR key so switching workspaces cannot reuse cached rows or totals from the previous workspace. Keep the API request headers and endpoint tenant scope unchanged.

**Tech Stack:** Next.js App Router, React, SWR, TypeScript, Vitest

**Spec:** `apps/web/src/app/(app)/cases/page.tsx`, `apps/web/src/components/cases/CasesView.tsx`, `apps/web/src/lib/api.ts`

**Global Constraints:**
- Never display demo-tenant counts as the active workspace.
- Preserve tenant isolation in every API request.
- Add active tenant identity to cache keys where tenant-scoped server data is fetched.
- Do not restart or relaunch local application services; existing hot reload applies source changes.
- Keep edits limited to the Cases page, Cases view, and focused tests.

---

### Task 1: Remove demo-tenant SSR prefetch

**Files:**
- Modify: `apps/web/src/app/(app)/cases/page.tsx`
- Modify: `apps/web/src/components/cases/CasesView.tsx`

- [ ] **Step 1: Simplify the Cases route**

Keep the route dynamic and render `CasesView` without `initialCases`. Do not call `/api/v1/cases` server-side with `NEXT_PUBLIC_TENANT_ID`, because that value is the demo fallback and can paint counts for the wrong workspace.

- [ ] **Step 2: Remove tenant-dependent fallback**

Set `fallbackData` only to `undefined` or an explicitly empty client-side shape so stale SSR data cannot appear. The existing loading state must cover the first client fetch.

- [ ] **Step 3: Run the focused source test**

Use the existing Cases source test or add a narrow test asserting the route has no tenant-dependent server prefetch.

### Task 2: Scope Cases SWR cache by tenant

**Files:**
- Modify: `apps/web/src/components/cases/CasesView.tsx`
- Modify: `apps/web/src/lib/api.ts` only if a reusable tenant key export is needed

- [ ] **Step 1: Resolve active tenant at render**

Import `getActiveTenantId` in `CasesView` and add the result to the main Cases SWR key. This prevents cache reuse across workspace switches and makes the key change immediately on an active tenant change.

- [ ] **Step 2: Optional tenant-switch event revalidation**

Existing workspace switching reloads the page, so the SWR key change is sufficient for normal switch behavior. Do not add a separate event listener unless the implementation exposes a tenant switch without reload.

- [ ] **Step 3: Run focused SWR/source tests**

Assert the Cases SWR key contains `tenantId` and that API requests continue to use `X-Tenant-Id`.

### Task 3: Add tenant-loading regression coverage

**Files:**
- Create or modify: `apps/web/src/components/cases/CasesView.tenant.test.tsx`
- Test: `apps/web/src/app/(app)/cases/page.tsx`

- [ ] **Step 1: Add source-level regression assertions**

Verify:
- Cases page does not fetch `/api/v1/cases` with `NEXT_PUBLIC_TENANT_ID` during SSR.
- Cases SWR key includes `tenantId`.
- `fallbackData` is not initialized from tenant-dependent SSR counts.

- [ ] **Step 2: Run focused Vitest coverage**

```powershell
Push-Location 'd:\Programming\Agentic_SOC'; pnpm --filter @aisoc/web test -- src/components/cases/CasesView.correlation.test.tsx src/components/cases/CasesView.tenant.test.tsx; Pop-Location
```

Expected: PASS.

### Task 4: Final validation

**Files:**
- No additional production files.

- [ ] **Step 1: Run TypeScript validation**

```powershell
Push-Location 'd:\Programming\Agentic_SOC'; pnpm type-check; Pop-Location
```

- [ ] **Step 2: Update progress log**

Record the SSR tenant mismatch, implementation, tests, and no-service-restart constraint.
