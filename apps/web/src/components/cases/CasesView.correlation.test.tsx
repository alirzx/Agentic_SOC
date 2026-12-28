import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';

import { normalizeCasesResponse } from '@/lib/api';
import { getCorrelationStatusPresentation } from './CasesView';


describe('Cases triage waiting and date filters', () => {
  it('shows pending-triage count and created/updated date controls', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/cases/CasesView.tsx'), 'utf8');

    expect(source).toContain('Triage Waiting');
    expect(source).toContain('dateField');
    expect(source).toContain('datePreset');
    expect(source).toContain('datetime-local');
    expect(source).toContain("useState<'created_at' | 'updated_at'>('created_at')");
    expect(source).toContain("useState<'asc' | 'desc'>('desc')");
    expect(source).toContain("useState<FilterStatus>('all')");
    expect(source).toContain("useState<Case['severity'] | 'all'>('all')");
    expect(source).toContain("useState<CreationFilter>('all')");
    expect(source).toContain("useState<CaseDatePreset>('all')");
  });
});


describe('Cases rebuild presentation', () => {
  it('does not expose a baselining or cold-policy rebuild phase', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/cases/CasesView.tsx'), 'utf8');

    expect(source).not.toContain('baselining');
    expect(source).not.toContain('baseline_maturity');
    expect(source).not.toContain('policy_profile');
  });
});


describe('Cases pagination layout', () => {
  it('debounces search for 800 ms and does not title-filter server results', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/cases/CasesView.tsx'), 'utf8');

    expect(source).toContain('800');
    expect(source).not.toContain("if (search && !c.title.toLowerCase().includes(search.toLowerCase())) return false;");
  });

  it('keeps pagination clear of the fixed Copilot launcher', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/cases/CasesView.tsx'), 'utf8');

    expect(source).toContain("<div className=\"space-y-5 pb-24\">");
    expect(source).toContain("pr-44 text-xs text-gray-500");
  });

  it('normalizes and renders aggregate alert and rule totals', () => {
    const response = normalizeCasesResponse({
      cases: [],
      total: 0,
      alert_total: 37,
      rule_total: 9,
    });
    const source = readFileSync(resolve(process.cwd(), 'src/components/cases/CasesView.tsx'), 'utf8');

    expect(response.alertTotal).toBe(37);
    expect(response.ruleTotal).toBe(9);
    expect(source).toContain('Linked Alerts');
    expect(source).toContain('Unique Rules');
  });

  it('wires the New Case action to the manual case dialog', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/cases/CasesView.tsx'), 'utf8');

    expect(source).toContain('ManualCaseDialog');
    expect(source).toContain('setManualCaseOpen(true)');
    expect(source).not.toContain('Case creation wizard is planned for v1.1');
  });
});


describe('Cases totals separation', () => {
  it('uses a filter-only totals SWR key instead of pagination and sort state', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/cases/CasesView.tsx'), 'utf8');

    expect(source).toContain('cases-totals');
    expect(source).toContain('casesApi.totals');
    expect(source).toContain('search: searchQuery || undefined');
    expect(source).toContain('dedupingInterval: 0');
    expect(source).toContain('revalidateOnFocus: true');
    expect(source).not.toContain("['cases-totals', tenantId, page,");
  });
});


describe('Cases totals fallback', () => {
  it('does not treat an empty statusTotals object as valid counters', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/cases/CasesView.tsx'), 'utf8');

    expect(source).toContain('totalsStatusEntries.length > 0');
    expect(source).toContain('casesData?.total ?? liveCases.length');
  });
});


describe('Cases tenant loading', () => {
  it('does not prefetch demo-tenant cases during SSR', () => {
    const pageSource = readFileSync(resolve(process.cwd(), 'src/app/(app)/cases/page.tsx'), 'utf8');

    expect(pageSource).not.toContain('loadInitialCases');
    expect(pageSource).not.toContain('NEXT_PUBLIC_TENANT_ID');
    expect(pageSource).toContain('<CasesView />');
  });

  it('includes active tenant in the Cases SWR cache key', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/cases/CasesView.tsx'), 'utf8');

    expect(source).toContain('getActiveTenantId');
    expect(source).toContain('tenantId');
  });
});


describe('getCorrelationStatusPresentation', () => {
  it('renders a healthy fresh worker as green', () => {
    const presentation = getCorrelationStatusPresentation('green', {
      worker_status: 'healthy',
      last_success_at: '2026-12-04T22:00:00Z',
      last_error: null,
    });

    expect(presentation.label).toBe('Correlation healthy');
    expect(presentation.tone).toBe('green');
  });

  it('renders stale alert claims as a recovery warning', () => {
    const presentation = getCorrelationStatusPresentation('yellow', {
      worker_status: 'healthy',
      last_success_at: '2026-12-04T22:00:00Z',
      last_error: null,
      stale_claim_count: 12,
    });

    expect(presentation.label).toBe('Correlation recovering');
    expect(presentation.detail).toContain('12');
  });

  it('renders a restarted worker with a prior success as running', () => {
    const presentation = getCorrelationStatusPresentation('yellow', {
      worker_status: 'started',
      last_success_at: '2026-12-04T22:00:00Z',
      last_error: null,
    });

    expect(presentation.label).toBe('Correlation running');
    expect(presentation.detail).toContain('cycle in progress');
    expect(presentation.tone).toBe('yellow');
  });

  it('renders a first startup without prior success as starting', () => {
    const presentation = getCorrelationStatusPresentation('yellow', {
      worker_status: 'started',
      last_success_at: null,
      last_error: null,
    });

    expect(presentation.label).toBe('Correlation starting');
    expect(presentation.detail).toContain('first completed cycle');
    expect(presentation.tone).toBe('yellow');
  });

  it('renders degraded and stopped workers as unavailable', () => {
    expect(
      getCorrelationStatusPresentation('red', {
        worker_status: 'degraded',
        last_success_at: null,
        last_error: 'pool acquire exhausted',
      }).tone
    ).toBe('red');

    expect(
      getCorrelationStatusPresentation('red', {
        worker_status: 'stopped',
        last_success_at: null,
        last_error: null,
      }).label
    ).toBe('Correlation unavailable');
  });

  it('shows the applied case-building configuration in the tooltip', () => {
    const presentation = getCorrelationStatusPresentation('green', {
      worker_status: 'healthy',
      last_success_at: '2026-12-04T22:00:00Z',
      last_error: null,
      runtime_config: {
        streaming_mode: 'enforce',
        theta: 3,
        attach_threshold: 4,
        attach_min_evidence_groups: 2,
        attach_ambiguity_margin: 2,
        lookback_hours: 72,
        max_alerts_per_cycle: 500,
        normalizer_version: '2.4.3',
      },
    });

    expect(presentation.detail).toContain('Mode: enforce');
    expect(presentation.detail).toContain('Thresholds: theta=3, attach=4');
    expect(presentation.detail).toContain('Normalizer: v2.4.3');
  });

  it('never paints green when pipeline data is unavailable', () => {
    const presentation = getCorrelationStatusPresentation('unknown', undefined);

    expect(presentation.label).toBe('Correlation status unknown');
    expect(presentation.tone).toBe('unknown');
  });
});
