import type { DashboardMetrics, CostAggregate } from '@/lib/api';

export const palette = {
  light: {
    critical: '#B91C1C', high: '#C2410C', medium: '#A16207', low: '#0E7490', info: '#475569',
    healthy: '#047857', warning: '#B45309', reference: '#52647A', volume: '#2563AB',
    correlation: '#6545A4', mitre: '#BE185D', infrastructure: '#087F8C', cost: '#4338CA',
  },
  dark: {
    critical: '#F87171', high: '#FB923C', medium: '#FACC60', low: '#56C5D5', info: '#94A3B8',
    healthy: '#34D399', warning: '#FBBF24', reference: '#94A3B8', volume: '#60A5E8',
    correlation: '#AC91ED', mitre: '#F472B6', infrastructure: '#36C4D5', cost: '#9295F5',
  },
};

export function valid(n: unknown): n is number {
  return typeof n === 'number' && Number.isFinite(n) && n >= 0;
}

export const count = (n: unknown) => valid(n) ? n.toLocaleString('en-US') : '—';
export const percent = (n: number | undefined) => valid(n) && n <= 1 ? (100 * n).toFixed(1) + '%' : '—';

export function hourly(rows: DashboardMetrics['alertsTrend']) {
  const sums = new Map<number, number>();
  for (const row of rows) {
    const time = Date.parse(row?.timestamp);
    if (Number.isFinite(time) && Number.isSafeInteger(row?.count) && valid(row.count))
      sums.set(time, (sums.get(time) ?? 0) + row.count);
  }
  return [...sums].filter(([, n]) => Number.isSafeInteger(n))
    .sort(([a], [b]) => a - b).map(([time, count]) => ({ time, count }));
}

export function modelSpend(data?: CostAggregate) {
  const total = data?.totals?.total_cost_usd;
  return (Array.isArray(data?.by_model) ? data.by_model : []).filter(Boolean)
    .map(row => ({ ...row, share: valid(total) && total > 0 && valid(row.total_cost_usd) && row.total_cost_usd <= total
      ? row.total_cost_usd / total : undefined }))
    .sort((a, b) => (valid(b.total_cost_usd) ? b.total_cost_usd : -1) - (valid(a.total_cost_usd) ? a.total_cost_usd : -1));
}
