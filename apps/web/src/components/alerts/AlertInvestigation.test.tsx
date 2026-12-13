import { act, render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import type { AgentInvestigation } from '@/lib/api';

import { AIInvestigation } from './AlertDetailView';

const api = vi.hoisted(() => ({
  workspace: 'workspace-a',
  get: vi.fn(),
  start: vi.fn(),
  save: vi.fn(),
}));

vi.mock('@/components/layout/TenantProvider', () => ({
  useTenant: () => ({ current: { id: api.workspace } }),
}));
vi.mock('@/components/cases/TkgKnowledgePanel', () => ({
  TkgCoverage: () => null,
  TkgRunHistory: () => null,
}));
vi.mock('@/lib/api', async (importOriginal) => {
  const original = await importOriginal<typeof import('@/lib/api')>();
  return {
    ...original,
    agentsApi: { ...original.agentsApi, getInvestigation: api.get, investigate: api.start },
    alertsApi: { ...original.alertsApi, saveInvestigationReport: api.save },
  };
});
vi.mock('@/lib/investigationPolling', async (importOriginal) => {
  return {
    ...await importOriginal<typeof import('@/lib/investigationPolling')>(),
    useInvestigationPolling: () => ({ interval_ms: 1000, slow_interval_ms: 15000, slow_after_ms: 300000 }),
  };
});

function fixture(stage: string, overrides: Partial<AgentInvestigation> = {}): AgentInvestigation {
  return {
    id: 'run-a', alertId: 'alert', status: 'running', stage, startedAt: new Date(Date.now() - 360000).toISOString(),
    ...overrides,
  };
}

describe('Alert investigation progress and polling', () => {
  beforeEach(() => {
    vi.useFakeTimers();
    api.workspace = 'workspace-a';
    api.get.mockReset();
    api.start.mockReset();
    api.save.mockReset().mockResolvedValue({});
    window.sessionStorage.clear();
  });

  afterEach(() => vi.useRealTimers());

  it('shows verified tool status, result counts and a linked reassessment', async () => {
    window.sessionStorage.setItem('aisoc.alert.invRun:workspace-a/alert', 'run-a');
    api.get.mockResolvedValueOnce(fixture('done', { status: 'completed', knowledge: 'pending',
      reassessment_id: 'child', reassessment_status: 'waiting',
      activity: [{ schema_version: 1, sequence: 1, timestamp: new Date().toISOString(),
        stage: 'recon', operation: 'resolve_entity', event_type: 'tool_completed', outcome: 'ambiguous', result_count: 2 }],
    }));
    render(<AIInvestigation alertId="alert" />);
    await act(async () => {});
    expect(screen.getByText(/ambiguous.*2 identity candidates/)).toBeInTheDocument();
    expect(screen.getByText(/View reassessment/)).toBeInTheDocument();
    expect(api.start).not.toHaveBeenCalled();
  });

  it('restores a scoped run and keeps reporting progress past five minutes until terminal status', async () => {
    window.sessionStorage.setItem('aisoc.alert.invRun:workspace-a/alert', 'run-a');
    api.get.mockResolvedValueOnce(fixture('forensic'))
      .mockResolvedValueOnce(fixture('report'))
      .mockResolvedValueOnce(fixture('done', { status: 'completed' }));
    render(<AIInvestigation alertId="alert" />);
    await act(async () => {});
    expect(screen.getByRole('status')).toHaveTextContent('Forensic');
    expect(api.get).toHaveBeenCalledWith('run-a', expect.objectContaining({ headers: { 'X-Tenant-Id': 'workspace-a' } }));
    expect(api.start).not.toHaveBeenCalled();

    await act(async () => { await vi.advanceTimersByTimeAsync(14999); });
    expect(api.get).toHaveBeenCalledTimes(1);
    await act(async () => { await vi.advanceTimersByTimeAsync(1); });
    expect(screen.getByRole('status')).toHaveTextContent('writing findings');
    expect(screen.getByRole('button', { name: 'Re-investigate' })).toBeDisabled();
    await act(async () => { await vi.advanceTimersByTimeAsync(15000); });
    expect(screen.getByText('completed')).toBeInTheDocument();
    await act(async () => { await vi.advanceTimersByTimeAsync(45000); });
    expect(api.get).toHaveBeenCalledTimes(3);
  });

  it('aborts a pending old-workspace read and ignores its late response', async () => {
    window.sessionStorage.setItem('aisoc.alert.invRun:workspace-a/alert', 'run-a');
    window.sessionStorage.setItem('aisoc.alert.invRun:workspace-b/alert', 'run-b');
    let resolveOld: (value: AgentInvestigation) => void = () => {};
    api.get.mockReturnValueOnce(new Promise<AgentInvestigation>((resolve) => { resolveOld = resolve; }))
      .mockResolvedValueOnce(fixture('recon', { id: 'run-b' }));
    const view = render(<AIInvestigation alertId="alert" />);
    const firstSignal = api.get.mock.calls[0]?.[1].signal as AbortSignal;
    api.workspace = 'workspace-b';
    view.rerender(<AIInvestigation alertId="alert" />);
    await act(async () => {});
    expect(firstSignal.aborted).toBe(true);
    expect(screen.getByRole('status')).toHaveTextContent('Recon');
    await act(async () => { resolveOld(fixture('done', { status: 'completed', findings: 'Old workspace only' })); });
    expect(screen.queryByText('Old workspace only')).not.toBeInTheDocument();
    expect(api.save).not.toHaveBeenCalled();
  });
});
