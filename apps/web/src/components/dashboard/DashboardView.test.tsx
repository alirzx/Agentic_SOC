import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, expect, it, vi } from 'vitest';
import { useSWRConfig } from 'swr';
import { DashboardView } from './DashboardView';
import { hourly, modelSpend, percent } from './dashboardVisuals';

const api = vi.hoisted(() => ({
  current: { id: 'one' }, getDashboard: vi.fn(), getFunnel: vi.fn(), getSOC: vi.fn(),
  getPipelineHealth: vi.fn(), getCostAggregate: vi.fn(),
}));
vi.mock('@/lib/api', () => ({ metricsApi: api, investigationsApi: api, AUTH_SESSION_EVENT: 'session', AUTH_TOKEN_KEY: 'test' }));
vi.mock('@/components/layout/TenantProvider', () => ({ useTenant: () => api }));
vi.mock('@/components/theme/ThemeProvider', () => ({ useTheme: () => ({ resolved: 'light' }) }));
vi.mock('@/lib/realtime', () => ({ useRealtimeChannel: () => ({ status: 'closed' }) }));
vi.mock('next/dynamic', () => ({ default: () => () => null }));
vi.mock('recharts', () => ({ ResponsiveContainer: () => null }));
vi.mock('./DashboardWelcome', () => ({
  DashboardWelcome: () => {
    const { mutate } = useSWRConfig();
    return <button onClick={() => void mutate('dashboard-metrics')}>Refresh summary</button>;
  },
}));

beforeEach(() => {
  localStorage.clear();
  vi.resetAllMocks();
  api.current = { id: 'one' };
  api.getDashboard.mockResolvedValue({ alerts: { critical: 12345, high: 12345, total: 34567 }, sources: [] });
  api.getFunnel.mockResolvedValue({});
  api.getSOC.mockResolvedValue({ kpis: {}, calibration_curve: [{ sample_count: 0, actual_tp_rate: 0 }] });
  api.getPipelineHealth.mockResolvedValue({ stages: [] });
  api.getCostAggregate.mockResolvedValue({ totals: { runs: 1, total_cost_usd: 0 }, by_model: [{ model: 'Local', total_cost_usd: 0 }] });
});

it('clears metrics on workspace and session changes while sharing the funnel request', async () => {
  const view = render(<DashboardView />);
  await screen.findByText('34,567');
  expect(screen.getByText('24,690')).toBeVisible();
  expect(screen.getAllByText(/50.0%/)).toHaveLength(2);
  expect(api.getFunnel).toHaveBeenCalledTimes(1);
  api.current = { id: 'two' };
  api.getDashboard.mockResolvedValue({ alerts: { total: 78901 } });
  view.rerender(<DashboardView />);
  expect(screen.queryByText('34,567')).toBeNull();
  await screen.findByText('78,901');
  for (const fetch of [api.getSOC, api.getFunnel, api.getCostAggregate]) expect(fetch).toHaveBeenCalledTimes(2);
  api.getDashboard.mockRejectedValue(new Error('offline'));
  act(() => { window.dispatchEvent(new Event('session')); });
  expect(screen.queryByText('78,901')).toBeNull();
  await screen.findByText('Dashboard metrics unavailable');
});

it('preserves successful results after failure and distinguishes empty, partial and zero data', async () => {
  api.getDashboard.mockResolvedValueOnce({ alerts: { total: 0, critical: 0, high: Infinity }, sources: [], alertsTrend: [], topMitre: [] });
  const { container } = render(<DashboardView />);
  await screen.findByText('0 reported alerts');
  expect(screen.getByText('No usable labeled samples.')).toBeVisible();
  expect(container.textContent).not.toMatch(/NaN|Infinity|vs yesterday|vs last week|Invalid Date/);
  api.getDashboard.mockRejectedValue(new Error('offline'));
  fireEvent.click(screen.getByText('Refresh summary'));
  await screen.findByText(/Showing last successful data/);
  expect(screen.getByText('0 reported alerts')).toBeVisible();
});

it('persists widget order across remounts', async () => {
  const view = render(<DashboardView />);
  await screen.findByText('34,567');
  const volume = screen.getByLabelText('Dashboard widget: charts-row');
  const triage = screen.getByLabelText('Dashboard widget: top-metrics');
  fireEvent.dragStart(volume);
  fireEvent.dragOver(triage);
  fireEvent.drop(triage);
  view.unmount();
  render(<DashboardView />);
  await waitFor(() => expect(screen.getAllByLabelText(/^Dashboard widget/)[1]).toHaveAccessibleName('Dashboard widget: charts-row'));
});

it('combines severities per returned hour and skips invalid samples without filling gaps', () => {
  const row = { timestamp: '2026-12-01T04:00Z', count: 2, severity: 'high' };
  expect(hourly([row, { ...row, timestamp: 'bad' }, { ...row, count: Infinity },
    { ...row, timestamp: '2026-12-01T01:00Z' }, { ...row, severity: 'low' }]).map(p => p.count)).toEqual([2,4]);
});

it('sorts a copy and divides by aggregate spend, with no percentage for zero spend', () => {
  const row = { model: 'small', runs: 1, calls: 1, total_prompt_tokens: 4, total_completion_tokens: 1,
    total_latency_ms: 20, avg_latency_per_call_ms: 20, avg_cost_per_run: 1, total_cost_usd: 1 };
  const data = { totals: { ...row, total_cost_usd: 4 }, window_days: 30, by_model: [row, { ...row, model: 'large', total_cost_usd: 3 }] };
  expect(modelSpend(data).map(m => percent(m.share))).toEqual(['75.0%', '25.0%']);
  expect(data.by_model[0]).toBe(row);
  data.totals.total_cost_usd = 0;
  expect(percent(modelSpend(data)[0].share)).toBe('—');
});
