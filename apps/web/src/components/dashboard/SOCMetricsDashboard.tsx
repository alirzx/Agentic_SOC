"use client";

import { useCallback, type ReactNode } from "react";
import useSWR from "swr";
import { RefreshCw } from "lucide-react";

import {
  metricsApi,
  investigationsApi,
  type SOCMetrics,
  type AttackHeatmapCell,
  type CalibrationBucket,
  type CostAggregate,
} from "@/lib/api";
import { Card, CardHeader, SectionHeading, StatTile, type Tone } from "./ui";

import { ScatterChart, Scatter, ReferenceLine, ResponsiveContainer, XAxis, YAxis, Tooltip, CartesianGrid } from 'recharts';
import { useTheme } from '@/components/theme/ThemeProvider';
import { palette, valid, modelSpend, count, percent } from './dashboardVisuals';

function formatUsd(n: number): string {
  if (!valid(n)) return "—";
  if (n >= 100) return `$${n.toFixed(0)}`;
  if (n >= 1) return `$${n.toFixed(2)}`;
  return `$${n.toFixed(4)}`;
}

function formatTokens(n: number): string {
  if (!valid(n)) return "—";
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return `${n}`;
}

/** Threshold state -> design tone (good = teal, warn = amber, bad = red). */
function tone(value: number | undefined, warnAbove: number, badAbove: number): Tone {
  if (!valid(value)) return "neutral";
  return value > badAbove ? "bad" : value > warnAbove ? "warn" : "good";
}

function KpiCard({
  label,
  value,
  unit,
  color,
}: {
  label: string;
  value: string | number;
  unit?: string;
  color?: Tone;
}) {
  const tint = color === 'good' ? 'healthy' : color === 'warn' ? 'warning' : color === 'bad' ? 'critical' : null;
  return <StatTile label={label} value={tint ? <span style={{ color: 'var(--dash-' + tint + ')' }}>{value}</span> : value} unit={unit} />;
}

function AttackHeatmap({ cells }: { cells: AttackHeatmapCell[] }) {
  const hex = palette[useTheme().resolved].mitre;
  const tacticGroups: Record<string, AttackHeatmapCell[]> = Object.create(null);
  for (const cell of cells) {
    if (!tacticGroups[cell.tactic]) tacticGroups[cell.tactic] = [];
    tacticGroups[cell.tactic].push(cell);
  }

  const maxCount = cells.reduce((max, cell) => Math.max(max, cell.count), 0);

  if (cells.length === 0) {
    return (
      <div className="text-fg-muted text-sm flex items-center justify-center h-32">
        No ATT&amp;CK data in the selected period.
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-1 text-xs text-fg-secondary">0 {[0, 10, 20, 30].map(level =>
        <span key={level} className="h-3 w-6 rounded" style={{ background: `color-mix(in srgb, ${hex} ${level}%, transparent)` }} />)} {maxCount} alerts</div>
      {Object.entries(tacticGroups).map(([tactic, techniques]) => (
        <div key={tactic}>
          <div className="text-xs text-fg-muted mb-2">
            {tactic}
          </div>
          <div className="flex flex-wrap gap-2">
            {techniques.map((cell) => {
              const intensity = maxCount ? cell.count / maxCount : 0;

              return (
                <div
                  key={cell.technique}
                  aria-label={`${tactic} · ${cell.technique} · ${cell.count} alerts`} title={`${cell.technique}: ${cell.count} alerts`}
                  className="border rounded-md px-2 py-1 text-xs text-fg-primary cursor-default"
                  style={{ backgroundColor: `color-mix(in srgb, ${hex} ${30 * intensity}%, transparent)`, borderColor: hex }}
                >
                  {cell.technique}
                  <span className="ml-1">({cell.count})</span>
                </div>
              );
            })}
          </div>
        </div>
      ))}
    </div>
  );
}

export function SOCMetricsDashboard({
  topTactics,
}: {
  /** Optional "Top tactics" card rendered beside the technique heatmap. */
  topTactics?: ReactNode;
} = {}) {
  const { data, error, mutate, isLoading, isValidating } = useSWR<SOCMetrics>(
    // Opaque cache key — `metricsApi.getSOC()` routes through the
    // tenant- and auth-aware `request()` helper, which attaches
    // `X-Tenant-Id` and `Authorization` headers and is bound to the
    // same-origin proxy in `next.config.*` rewrites.
    "soc-metrics",
    () => metricsApi.getSOC(),
    {
      refreshInterval: 60_000,
      shouldRetryOnError: true,
      errorRetryCount: 3,
      errorRetryInterval: 4000,
      revalidateOnMount: true,
      revalidateOnFocus: false,
    }
  );

  const refresh = useCallback(() => mutate(), [mutate]);

  const kpis = data?.kpis;
  const heatmap = Array.isArray(data?.attack_heatmap) ? data.attack_heatmap.filter(c =>
    valid(c?.count) && typeof c.tactic === 'string' && typeof c.technique === 'string') : null;
  const missing = isLoading ? 'Loading SOC metrics…' : 'Data unavailable.';

  return (
    <div className="space-y-6">
      {!!error && (
        <div className="rounded border border-red-900/60 bg-surface-card px-3 py-2 text-xs text-fg-primary">
          <span className="font-semibold">SOC metrics unavailable:</span>{" "}
          {data ? 'Showing last successful data.' : 'Retry when the service recovers.'}
        </div>
      )}

      {isValidating && data && <p role="status">Refreshing SOC metrics…</p>}
      {/* Threat coverage: top tactics + ATT&CK heatmap */}
      <section>
        <SectionHeading>Threat coverage (MITRE ATT&amp;CK)</SectionHeading>
        <div className={topTactics ? "grid grid-cols-1 lg:grid-cols-2 gap-4" : undefined}>
          {topTactics}
          <Card className="p-6">
            <CardHeader
              title="ATT&CK Technique Heatmap"
              subtitle="Technique ID (alert count) by tactic; stronger colour means more alerts"
              className="mb-5"
            />
            {heatmap ? <AttackHeatmap cells={heatmap} /> : missing}
          </Card>
        </div>
      </section>

      {/* KPI Grid */}
      <section>
        <SectionHeading
          action={
            <button
              onClick={refresh}
              className="inline-flex items-center gap-1.5 text-xs text-fg-muted hover:text-fg-primary px-3 py-1.5 border border-surface-border bg-surface-card rounded-full transition-colors"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden />
              Refresh
            </button>
          }
        >
          SOC Performance
        </SectionHeading>
        <div className="grid grid-cols-1 min-[480px]:grid-cols-2 lg:grid-cols-4 gap-4">
          <KpiCard
            label="MTTD"
            value={valid(kpis?.mttd_hours) ? kpis.mttd_hours.toFixed(1) : "—"}
            unit="hrs"
            color={tone(kpis?.mttd_hours, 2, 4)}
          />
          <KpiCard
            label="MTTR"
            value={valid(kpis?.mttr_hours) ? kpis.mttr_hours.toFixed(1) : "—"}
            unit="hrs"
            color={tone(kpis?.mttr_hours, 8, 24)}
          />
          <KpiCard
            label="MTTC"
            value={valid(kpis?.mttc_hours) ? kpis.mttc_hours.toFixed(1) : "—"}
            unit="hrs"
            color={tone(kpis?.mttc_hours, 8, 24)}
          />
          <KpiCard
            label="Escalation rate"
            value={
              percent(kpis?.escalation_rate)
            }
            color={tone(kpis?.escalation_rate, 0.25, 0.5)}
          />
          <KpiCard
            label="False positive rate"
            value={percent(kpis?.false_positive_rate)}
            color={tone(kpis?.false_positive_rate, 0.15, 0.3)}
          />
          <KpiCard
            label="Alert volume (7d)"
            value={count(kpis?.alert_volume_7d)}
          />
          <KpiCard
            label="Cases opened (7d)"
            value={count(kpis?.cases_opened_7d)}
          />
          <KpiCard
            label="Cases closed (7d)"
            value={count(kpis?.cases_closed_7d)}
            color="good"
          />
        </div>
      </section>

      {/* Confidence Calibration Curve */}
      <section>
        <SectionHeading>AI agent quality</SectionHeading>
        <Card className="p-6">
          <CardHeader
            title="Agent Confidence Calibration (7d)"
            subtitle="Observed true-positive rate vs. bin midpoint. The diagonal is an approximate reference using bucket midpoints, not mean predictions."
            action={
              <span className="shrink-0 text-xs text-fg-muted">
                Analyst overrides (7d):{" "}
                <span className="font-gilroy-semibold text-teal-20">
                  {count(kpis?.analyst_overrides_7d)}
                </span>
              </span>
            }
            className="mb-6 flex-wrap"
          />
          {Array.isArray(data?.calibration_curve) ? <CalibrationCurve buckets={data.calibration_curve} /> : missing}
        </Card>
      </section>

      {/* Investigation Cost Telemetry */}
      <CostTelemetryPanel />
    </div>
  );
}

function CostTelemetryPanel() {
  const { data, error, isLoading, isValidating } = useSWR<CostAggregate>(
    "cost-aggregate:30",
    () => investigationsApi.getCostAggregate(30),
    {
      refreshInterval: 60_000,
      shouldRetryOnError: true,
      errorRetryCount: 3,
      errorRetryInterval: 4000,
      revalidateOnMount: true,
      revalidateOnFocus: false,
    },
  );

  const totals = data?.totals;
  const byModel = modelSpend(data);
  const color = palette[useTheme().resolved].cost;

  return (
    <section>
      <SectionHeading>Investigation cost (30d)</SectionHeading>
      <p className="-mt-2 mb-4 text-xs text-fg-muted">
        Tokens · Latency · Spend per model, aggregated across runs. Per-run
        breakdowns are available on each investigation detail view.
      </p>

      {!!error && (
        <div className="mb-3 rounded border border-red-900/60 bg-surface-card px-3 py-2 text-xs text-fg-primary">
          <span className="font-semibold">Cost telemetry unavailable:</span>{" "}
          {data ? 'Showing last successful data.' : 'No totals available.'}
        </div>
      )}

      {isValidating && data && <p role="status">Refreshing cost telemetry…</p>}
      {isLoading && !data ? (
        <p role="status">Loading cost telemetry…</p>
      ) : !totals && !(data?.totals === null && Array.isArray(data.by_model) && data.by_model.length === 0) ? (
        <p>Cost data unavailable.</p>
      ) : !totals || totals.runs === 0 ? (
        <Card className="text-fg-muted text-sm flex items-center justify-center h-24">
          No investigation runs with cost telemetry in the last 30 days.
        </Card>
      ) : (
        <div className="space-y-4">
          {/* Totals strip */}
          <div className="grid grid-cols-1 min-[480px]:grid-cols-2 lg:grid-cols-5 gap-4">
            <KpiCard
              label="Total spend"
              value={formatUsd(totals.total_cost_usd)}
              color={tone(totals.total_cost_usd, 25, 100)}
            />
            <KpiCard label="Runs" value={count(totals.runs)} />
            <KpiCard label="LLM calls" value={count(totals.calls)} />
            <KpiCard
              label="Avg $/run"
              value={totals.runs > 0 ? formatUsd(totals.avg_cost_per_run) : '—'}
            />
            <KpiCard
              label="Avg latency/call"
              value={valid(totals.avg_latency_per_call_ms) && totals.calls > 0 ? (totals.avg_latency_per_call_ms / 1000).toFixed(2) : '—'}
              unit="s"
              color={tone(totals.avg_latency_per_call_ms, 5_000, 10_000)}
            />
          </div>

          {/* Per-model breakdown */}
          {!byModel.length && <p>Model breakdown unavailable.</p>}
          {byModel.length > 0 && <Card className="min-w-0 overflow-x-auto px-6 py-3">
            <table className="min-w-full text-sm tabular-nums">
              <thead>
                <tr className="text-fg-muted border-b border-surface-border">
                  <th className="text-left py-3 pr-4 font-normal">Model</th>
                  <th className="text-right py-3 pr-4 font-normal">Runs</th>
                  <th className="text-right py-3 pr-4 font-normal">Calls</th>
                  <th className="text-right py-3 pr-4 font-normal">Prompt tokens</th>
                  <th className="text-right py-3 pr-4 font-normal">Completion tokens</th>
                  <th className="text-right py-3 pr-4 font-normal">Spend</th>
                  <th className="text-left py-3 font-normal">Share of spend</th>
                </tr>
              </thead>
              <tbody>
                {byModel.map((row, i) => {
                  const sharePct = percent(row.share);
                  return (
                    <tr
                      key={row.model || i}
                      className="border-b border-surface-border last:border-0"
                    >
                      <td className="py-3 pr-4 text-fg-secondary min-w-32 max-w-64 break-all">
                        {row.model || 'Unknown model'}
                      </td>
                      <td className="py-3 pr-4 text-right text-fg-secondary tabular-nums">
                        {count(row.runs)}
                      </td>
                      <td className="py-3 pr-4 text-right text-fg-secondary tabular-nums">
                        {count(row.calls)}
                      </td>
                      <td className="py-3 pr-4 text-right text-fg-secondary tabular-nums">
                        {formatTokens(row.total_prompt_tokens)}
                      </td>
                      <td className="py-3 pr-4 text-right text-fg-secondary tabular-nums">
                        {formatTokens(row.total_completion_tokens)}
                      </td>
                      <td className="py-3 pr-4 text-right text-fg-primary tabular-nums">
                        {formatUsd(row.total_cost_usd)}
                      </td>
                      <td className="py-3 min-w-[120px]">
                        {sharePct}
                        <div className="h-1.5 bg-surface-border rounded-full overflow-hidden">
                          <div
                            className="h-full bg-teal-20 rounded-full"
                            style={{ width: valid(row.share) ? sharePct : 0, background: color }}
                          />
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </Card>}
        </div>
      )}
    </section>
  );
}

function CalibrationCurve({ buckets }: { buckets: CalibrationBucket[] }) {
  const colors = palette[useTheme().resolved];
  const points = buckets.filter(b => valid(b?.sample_count) && b.sample_count > 0 &&
    valid(b.actual_tp_rate) && b.actual_tp_rate <= 1 && valid(b.predicted_lower) &&
    valid(b.predicted_upper) && b.predicted_lower <= b.predicted_upper && b.predicted_upper <= 1).map(b => ({
      x: 50 * (b.predicted_lower + b.predicted_upper), y: b.actual_tp_rate * 100,
      interval: percent(b.predicted_lower) + '–' + percent(b.predicted_upper), samples: b.sample_count,
    }));
  const axis = { type: 'number' as const, domain: [0, 100], unit: '%', tick: { fontSize: 12, fill: colors.info } };
  return <>
    {points.length ? <ResponsiveContainer width="100%" height={240}>
      <ScatterChart margin={{ right: 24, bottom: 20 }}>
        <CartesianGrid stroke="var(--surface-border)" />
        <XAxis {...axis} dataKey="x" name="Bin midpoint" label={{ value: 'Confidence bin midpoint', position: 'bottom', fill: colors.info }} />
        <YAxis {...axis} dataKey="y" name="Observed TP rate" />
        <ReferenceLine segment={[{ x: 0, y: 0 }, { x: 100, y: 100 }]} stroke={colors.reference} strokeDasharray="4 4" />
        <Tooltip content={({ payload }) => {
          const point = payload?.[0]?.payload;
          return point ? <div className="rounded border border-surface-border bg-surface-card p-2 text-xs">
            {point.interval} · TP {point.y.toFixed(1)}% · {point.samples} samples</div> : null;
        }} />
        <Scatter data={points} fill={colors.correlation} isAnimationActive={false} />
      </ScatterChart>
    </ResponsiveContainer> : <p>No usable labeled samples.</p>}
    <details className="mt-3 text-sm"><summary>Bucket details</summary>
      <table className="w-full text-left tabular-nums"><thead><tr><th>Confidence</th><th>Samples</th><th>TP rate</th></tr></thead>
        <tbody>{buckets.map((b, i) => <tr key={i}><td>{percent(b?.predicted_lower)}–{percent(b?.predicted_upper)}</td>
          <td>{count(b?.sample_count)}</td><td>{b?.sample_count > 0 ? percent(b.actual_tp_rate) : '—'}</td></tr>)}</tbody>
      </table>
    </details>
  </>;
}
