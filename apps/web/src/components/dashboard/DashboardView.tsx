'use client';

/**
 * DashboardView
 * =============
 * Main SOC dashboard with live metrics, charts, and source activity.
 *
 * WS-F3: Drag-and-drop widget reordering.
 * Each major section (DashboardWelcome, Alert triage, Alert volume, Live feed +
 * severity, Pipeline & efficiency, SOC Performance) is a draggable "widget".
 * The user can grab the ⠿ handle in the widget's header and drop it anywhere in
 * the layout. Order is persisted to localStorage so it survives page refreshes.
 *
 * Author: Beenu <beenu@cyble.com>
 */

import React, { Component, Suspense, type ErrorInfo, type ReactNode, useState, useEffect, useRef, useCallback } from 'react';
import { useTenant } from '@/components/layout/TenantProvider';
import { palette, count, hourly, valid, percent } from './dashboardVisuals';
import useSWR, { SWRConfig } from 'swr';
import { metricsApi, AUTH_SESSION_EVENT, AUTH_TOKEN_KEY } from '@/lib/api';
import { clsx } from 'clsx';
import dynamic from 'next/dynamic';
import { format } from 'date-fns';
import { Bell, Building2 } from 'lucide-react';
import { useTheme } from '@/components/theme/ThemeProvider';
import { LiveFeedPanel } from './LiveFeedPanel';
import { SOCMetricsDashboard } from './SOCMetricsDashboard';
import { DashboardWelcome } from './DashboardWelcome';
import { FunnelKpiBar } from './FunnelKpiBar';
import { EfficiencyReport } from './EfficiencyReport';
import { PipelineHealth } from './PipelineHealth';
import { Card, CardHeader, IconBadge, Pill, SectionHeading, type AccentName } from './ui';

/** Theme-aware chart chrome (grid lines, axis ticks, tooltip, slice gaps). */
function useChartChrome() {
  const { resolved } = useTheme();
  return resolved === 'light'
    ? { ...palette.light, grid: '#D1D5DB', axis: '#9CA3AF', tick: '#374151', card: '#FFFFFF' }
    : { ...palette.dark, grid: '#2A3142', axis: '#374151', tick: '#9CA3AF', card: '#181E2D' };
}

type ChartChrome = ReturnType<typeof useChartChrome>;

const RechartsLine = dynamic(
  () => import('recharts').then((m) => {
    const { LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } = m;
    function RechartsLineInner(props: { data: { time: number; count: number }[]; chrome: ChartChrome }) {
      const { chrome } = props;
      return (
        <ResponsiveContainer width="100%" height={260}>
          <LineChart data={props.data} margin={{ top: 10, right: 12, left: -8, bottom: 0 }}>
            <CartesianGrid vertical={false} strokeDasharray="2 3" stroke={chrome.grid} />
            <XAxis
              dataKey="time" type="number" domain={['dataMin', 'dataMax']}
              ticks={props.data.map(row => row.time)}
              tickFormatter={time => format(time, 'HH:mm')}
              tick={{ fill: chrome.tick, fontSize: 12 }}
              tickLine={false}
              axisLine={{ stroke: chrome.axis }}
              interval="preserveStartEnd"
              minTickGap={18}
            />
            <YAxis allowDecimals={false} width={76} tick={{ fill: chrome.tick, fontSize: 12 }} tickLine={false} axisLine={{ stroke: chrome.axis }} />
            <Tooltip content={<CustomTooltip />} cursor={{ stroke: chrome.grid }} />
            <Line
              type="linear"
              dataKey="count"
              stroke={chrome.volume}
              strokeWidth={2}
              name="Alerts"
              isAnimationActive={false}
              dot={props.data.length === 1}
              activeDot={{ r: 5, fill: chrome.volume, stroke: chrome.card, strokeWidth: 2 }}
            />
          </LineChart>
        </ResponsiveContainer>
      );
    }
    return RechartsLineInner;
  }),
  { ssr: false, loading: () => <div className="h-[260px] bg-dark-20/30 animate-pulse rounded" /> },
);

const RechartsPie = dynamic(
  () => import('recharts').then((m) => {
    const { PieChart, Pie, Cell, Tooltip, ResponsiveContainer } = m;
    function RechartsPieInner(props: { data: { name: string; value: number; color: string }[]; chrome: ChartChrome }) {
      return (
        <ResponsiveContainer width="100%" height={240}>
          <PieChart>
            <Pie
              data={props.data}
              cx="50%"
              cy="50%"
              isAnimationActive={false} innerRadius="60%"
              outerRadius="92%"
              dataKey="value"
              stroke={props.chrome.card}
              strokeWidth={3}
              cornerRadius={4}
            >
              {props.data.map((entry, i) => (
                <Cell key={i} fill={entry.color} />
              ))}
            </Pie>
            <Tooltip content={<CustomTooltip />} />
          </PieChart>
        </ResponsiveContainer>
      );
    }
    return RechartsPieInner;
  }),
  { ssr: false, loading: () => <div className="h-[240px] bg-dark-20/30 animate-pulse rounded" /> },
);

const RechartsBar = dynamic(
  () => import('recharts').then((m) => {
    const { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer } = m;
    function RechartsBarInner(props: { color: string; data: { tactic: string; count: number }[]; chrome: ChartChrome }) {
      const { chrome } = props;
      return (
        <ResponsiveContainer width="100%" height={props.data.length * 38 + 40}>
          <BarChart data={props.data} layout="vertical" margin={{ top: 4, right: 72, left: 0, bottom: 0 }}>
            <CartesianGrid horizontal={false} strokeDasharray="2 3" stroke={chrome.grid} />
            <XAxis allowDecimals={false} type="number" tick={{ fill: chrome.tick, fontSize: 12 }} tickLine={false} axisLine={false} />
            <YAxis
              type="category"
              dataKey="tactic"
              tick={{ fill: chrome.tick, fontSize: 12 }}
              tickLine={false}
              axisLine={{ stroke: chrome.tick }}
              width={104} interval={0}
              tickFormatter={name => name.length > 14 ? name.slice(0, 13) + '…' : name}
            />
            <Tooltip content={<CustomTooltip />} cursor={{ fill: chrome.grid, fillOpacity: 0.25 }} />
            <Bar dataKey="count" fill={props.color} isAnimationActive={false} label={{ position: 'right', fill: chrome.tick, fontSize: 12 }} maxBarSize={18} name="Alerts" />
          </BarChart>
        </ResponsiveContainer>
      );
    }
    return RechartsBarInner;
  }),
  { ssr: false, loading: () => <div className="h-[300px] bg-dark-20/30 animate-pulse rounded" /> },
);

class DashboardErrorBoundary extends Component<{ children: ReactNode }, { hasError: boolean }> {
  state = { hasError: false };
  static getDerivedStateFromError() { return { hasError: true }; }
  componentDidCatch(error: Error, info: ErrorInfo) { console.error('[DashboardView] render error:', error, info); }
  render() {
    if (this.state.hasError) {
      return (
        <div className="p-6 text-center text-gray-400">
          <p className="text-sm">Dashboard encountered an error. Please refresh.</p>
          <button onClick={() => this.setState({ hasError: false })} className="mt-2 text-xs text-brand-400 underline">Retry</button>
        </div>
      );
    }
    return this.props.children;
  }
}

/** API returns MTTR in hours; never show a negative duration. */
function formatMttrHours(hours?: number): string {
  if (!valid(hours)) return '—';
  const h = hours;
  if (h < 1) return `${Math.round(h * 60)}m`;
  if (h < 48) return `${h.toFixed(1)}h`;
  return `${(h / 24).toFixed(1)}d`;
}

interface MetricCardProps {
  label: string;
  value: string | number;
  sub?: string;
  accent: AccentName;
  icon?: ReactNode;
  color?: string;
}

function MetricCard({ label, value, sub, accent, icon, color }: MetricCardProps) {
  return (
    <Card className="p-5">
      <div className="flex items-center gap-3">
        <IconBadge accent={accent}>{icon ?? <Bell className="h-4 w-4" strokeWidth={1.75} />}</IconBadge>
        <p className="text-sm text-fg-secondary">{label}</p>
      </div>
      <p style={{ color }} className="mt-4 break-words text-[26px] font-gilroy-semibold text-fg-primary tabular-nums">
        {typeof value === 'number' ? value.toLocaleString('en-US') : value}
      </p>
      {sub && <p className="text-xs text-fg-muted mt-2">{sub}</p>}
    </Card>
  );
}

// ─── Chart tooltip ────────────────────────────────────────────────────────────

function CustomTooltip({ active, payload, label }: any) {
  if (!active || !payload?.length) return null;
  return (
    <div className="bg-surface-card border border-surface-border rounded-lg px-3 py-2 text-xs shadow-sm">
      {label != null && <p className="max-w-48 break-all mb-1">{typeof label === 'number' ? new Date(label).toISOString() : label}</p>}
      {payload.map((p: any, i: number) => (
        <p key={i}  className="font-medium">
          {p.name}: {p.value}
        </p>
      ))}
    </div>
  );
}

// ─── Drag-and-Drop Widget Layout (WS-F3) ──────────────────────────────────────

const WIDGET_ORDER_KEY = 'aisoc:dashboard:widget-order';

type WidgetId =
  | 'welcome'
  | 'funnel-kpis'
  | 'efficiency-and-pipeline'
  | 'top-metrics'
  | 'charts-row'
  | 'bottom-row'
  | 'soc-performance';

const DEFAULT_WIDGET_ORDER: WidgetId[] = [
  'welcome',
  'top-metrics',
  'charts-row',
  'bottom-row',
  'funnel-kpis',
  'efficiency-and-pipeline',
  'soc-performance',
];

function loadWidgetOrder(): WidgetId[] {
  if (typeof window === 'undefined') return DEFAULT_WIDGET_ORDER;
  try {
    const raw = localStorage.getItem(WIDGET_ORDER_KEY);
    if (!raw) return DEFAULT_WIDGET_ORDER;
    const parsed = JSON.parse(raw) as WidgetId[];
    // Guard against stale storage with missing or extra IDs
    if (
      Array.isArray(parsed) &&
      parsed.length === DEFAULT_WIDGET_ORDER.length &&
      DEFAULT_WIDGET_ORDER.every((id) => parsed.includes(id))
    ) {
      return parsed;
    }
  } catch {}
  return DEFAULT_WIDGET_ORDER;
}

/** Drag state kept in a ref so re-renders stay minimal during the drag gesture. */
interface DragState {
  dragId: WidgetId | null;
  overId: WidgetId | null;
}

interface DraggableWidgetProps {
  id: WidgetId;
  dragState: DragState;
  onDragStart: (id: WidgetId) => void;
  onDragOver: (id: WidgetId) => void;
  onDrop: () => void;
  children: ReactNode;
}

/**
 * Thin drag-and-drop shell around each dashboard section.
 * The ⠿ handle (aria-label "Drag to reorder") is the only interactive target;
 * clicking anywhere else in the widget works normally.
 */
function DraggableWidget({ id, dragState, onDragStart, onDragOver, onDrop, children }: DraggableWidgetProps) {
  const isDragging = dragState.dragId === id;
  const isOver = dragState.overId === id && dragState.dragId !== id;

  return (
    <div
      draggable
      onDragStart={() => onDragStart(id)}
      onDragOver={(e) => { e.preventDefault(); onDragOver(id); }}
      onDrop={(e) => { e.preventDefault(); onDrop(); }}
      onDragEnd={onDrop}
      className={clsx(
        'relative group transition-opacity',
        isDragging && 'opacity-40',
        isOver && 'ring-2 ring-brand-500/60 ring-offset-4 ring-offset-surface-base rounded-2xl',
      )}
      aria-label={`Dashboard widget: ${id}`}
    >
      {/* Drag handle — visible on hover */}
      <button
        aria-label="Drag to reorder"
        title="Drag to reorder"
        className={clsx(
          'absolute -top-1 right-0 z-10 cursor-grab active:cursor-grabbing',
          'px-1.5 py-0.5 rounded text-fg-subtle hover:text-fg-muted',
          'opacity-0 group-hover:opacity-100 transition-opacity',
          'select-none text-base leading-none',
        )}
        // Pointer-down on the handle initiates the native drag
        onPointerDown={(e) => {
          // We rely on the parent div's draggable; just prevent focus loss
          e.currentTarget.closest('[draggable]')?.dispatchEvent(
            new DragEvent('dragstart', { bubbles: true })
          );
        }}
        tabIndex={-1}
      >
        ⠿
      </button>
      {children}
    </div>
  );
}

/** Persist + manage the ordered list of widget IDs. */
function useDashboardLayout() {
  const [order, setOrder] = useState<WidgetId[]>(loadWidgetOrder);
  const dragState = useRef<DragState>({ dragId: null, overId: null });
  const [drag, setDrag] = useState<DragState>({ dragId: null, overId: null });


  const handleDragStart = useCallback((id: WidgetId) => {
    dragState.current = { dragId: id, overId: null };
    setDrag(dragState.current);
  }, []);

  const handleDragOver = useCallback((id: WidgetId) => {
    if (dragState.current.overId !== id) {
      dragState.current = { ...dragState.current, overId: id };
      setDrag(dragState.current);
    }
  }, []);

  const handleDrop = useCallback(() => {
    const { dragId, overId } = dragState.current;
    dragState.current = { dragId: null, overId: null };
    setDrag(dragState.current);

    if (!dragId || !overId || dragId === overId) return;

    setOrder((prev) => {
      const next = [...prev];
      const from = next.indexOf(dragId);
      const to = next.indexOf(overId);
      if (from === -1 || to === -1) return prev;
      next.splice(from, 1);
      next.splice(to, 0, dragId);
      try { localStorage.setItem(WIDGET_ORDER_KEY, JSON.stringify(next)); } catch {}
      return next;
    });
  }, []);

  return { order, dragState: drag, handleDragStart, handleDragOver, handleDrop };
}

// ─── Main Dashboard ───────────────────────────────────────────────────────────

const dashboardCache = { provider: () => new Map() };

export function DashboardView() {
  const { current, loading } = useTenant();
  const [session, setSession] = useState(0);
  useEffect(() => {
    const reset = () => setSession(n => n + 1);
    const storage = (e: StorageEvent) => { if (!e.key || e.key === AUTH_TOKEN_KEY) reset(); };
    window.addEventListener(AUTH_SESSION_EVENT, reset);
    window.addEventListener('storage', storage);
    return () => {
      window.removeEventListener(AUTH_SESSION_EVENT, reset);
      window.removeEventListener('storage', storage);
    };
  }, []);
  if (!current || loading) return <p role="status">{loading ? 'Loading workspace…' : 'Select a workspace.'}</p>;
  return <SWRConfig key={JSON.stringify([current.id, session])} value={dashboardCache}>
    <DashboardContent />
  </SWRConfig>;
}

function DashboardContent() {
  const chrome = useChartChrome();
  const { data, error, isValidating } = useSWR(
    'dashboard-metrics',
    async () => ({ metrics: await metricsApi.getDashboard(), received: Date.now() }),
    {
      refreshInterval: 60000,
      revalidateOnMount: true,
      revalidateOnFocus: false,
      shouldRetryOnError: true,
      errorRetryCount: 3,
      errorRetryInterval: 4000,
    }
  );

  const metrics = data?.metrics;
  const alerts = metrics?.alerts;
  const sources = Array.isArray(metrics?.sources) ? metrics.sources.filter(s => typeof s?.name === 'string') : undefined;
  const activeSourceCount = sources && sources.length === metrics?.sources?.length && sources.every(s => s.status) ? sources.filter(s => s.status === 'active').length : undefined;
  const trendData = hourly(Array.isArray(metrics?.alertsTrend) ? metrics.alertsTrend : []);
  const total = trendData.reduce((sum, row) => sum + row.count, 0);
  const peak = trendData.reduce((best, row) => row.count > best.count ? row : best, trendData[0]);
  const severity = (['critical', 'high', 'medium', 'low', 'info'] as const).flatMap(key => {
    const value = alerts?.[key];
    return valid(value) && Number.isSafeInteger(value) ? [{ name: key[0].toUpperCase() + key.slice(1), value, color: chrome[key] }] : [];
  });
  const severityTotal = severity.reduce((sum, row) => sum + row.value, 0);
  const empty = (rows: unknown) => !data && !error ? 'Loading…' :
    Array.isArray(rows) && !rows.length ? 'No records returned.' : 'Data unavailable.';
  const bars = (rows: { tactic: string; count: number }[] | undefined, color: string) => {
    const items = Array.isArray(rows) ? rows.filter(r => typeof r?.tactic === 'string' && valid(r.count) && Number.isSafeInteger(r.count)).sort((a,b) => b.count - a.count) : [];
    if (!items.length) return empty(rows);
    return <>
      <RechartsBar data={items} chrome={chrome} color={color} />
      <details className="text-xs text-fg-secondary"><summary>Full names and counts</summary>
        {items.map(item => <p key={item.tactic} className="mt-1 break-all">{item.tactic} · {count(item.count)}</p>)}
      </details>
    </>;
  };
  const { order, dragState, handleDragStart, handleDragOver, handleDrop } = useDashboardLayout();

  /** Map each widget ID to its rendered section. */
  const widgetContent: Record<WidgetId, ReactNode> = {
    welcome: <Suspense fallback={null}><DashboardWelcome /></Suspense>,

    'top-metrics': (
      <section>
        <SectionHeading>Alert triage</SectionHeading>
        <div className="grid grid-cols-1 min-[440px]:grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-4">
          <MetricCard
            label="Critical"
            color={chrome.critical} value={count(alerts?.critical)}
            sub="All statuses"
            accent="red"
          />
          <MetricCard
            label="Total alerts"
            color={chrome.volume} value={count(alerts?.total)}
            sub={`${count(alerts?.new)} in new status`}
            accent="green"
          />
          <MetricCard
            label="Open cases"
            value={count(metrics?.cases?.open)}
            sub={`${count(metrics?.cases?.inProgress)} in progress`}
            accent="orange"
          />
          <MetricCard
            label="MTTR"
            value={formatMttrHours(alerts?.mttr)}
            sub="Mean time to resolve"
            accent="violet"
          />
          <MetricCard
            label="Connected sources"
            value={count(activeSourceCount)}
            sub="Active connectors"
            accent="blue"
          />
        </div>
      </section>
    ),

    'charts-row': (
      <section>
        <SectionHeading>Alert volume</SectionHeading>
        <Card className="p-6">
          <CardHeader
            title="Alert volume (24h)"
            subtitle="Hourly counts across severities · returned intervals only"
            action={<Pill>Last 24h</Pill>}
            className="mb-5"
          />
          {peak ? <>
            <p className="mb-3 text-sm text-fg-secondary tabular-nums">
              Total {count(total)} · Peak {count(peak.count)} at {format(peak.time, 'MMM d HH:mm')} · Average {count(total / trendData.length)} per interval
            </p>
            <RechartsLine data={trendData} chrome={chrome} />
          </> : empty(metrics?.alertsTrend)}
        </Card>
      </section>
    ),

    'bottom-row': (
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <LiveFeedPanel />
        <Card className="p-6">
          <CardHeader title="Severity breakdown" subtitle="Share of reported severity buckets" />
          <div className="mt-2 flex flex-col sm:flex-row items-center gap-4">
            <div className="relative w-full sm:w-1/2">
              {severityTotal > 0 ? <>
                <RechartsPie data={severity} chrome={chrome} />
                <span className="pointer-events-none absolute inset-0 grid place-items-center text-sm tabular-nums font-gilroy-semibold">{count(severityTotal)}</span>
              </> : severity.length ? '0 reported alerts' : empty(alerts)}
            </div>
            <div className="w-full sm:w-1/2 space-y-3">
              {severity.map((d) => (
                <div key={d.name} className="grid grid-cols-[1fr_auto] items-center gap-4 text-xs">
                  <div className="flex items-center gap-2.5">
                    <span className="w-2 h-2 rounded-full" style={{ background: d.color }} />
                    <span className="text-fg-secondary">{d.name}</span>
                  </div>
                  <span className="text-fg-secondary tabular-nums min-w-[4rem]">{count(d.value)} · {percent(d.value / severityTotal)}</span>
                </div>
              ))}
            </div>
          </div>
        </Card>
      </div>
    ),

    // PR-3 / W1: Six-tile funnel KPI strip (events → correlations → alerts +
    // signal/noise, MTTD, analyst queue) backed by /api/v1/metrics/funnel.
    'funnel-kpis': (
      <section>
        <SectionHeading>Pipeline &amp; efficiency</SectionHeading>
        <FunnelKpiBar period="24h" />
      </section>
    ),

    // PR-3 / W1+W9: Per-stage pipeline health, then efficiency ratios
    // (correlation efficiency, alert yield, MITRE coverage) beside the
    // connector status and tenant alert counts.
    'efficiency-and-pipeline': (
      <div className="space-y-4">
        <PipelineHealth />
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <EfficiencyReport period="24h" />
          <Card className="p-6">
            <CardHeader
              title="Connected sources"
              subtitle={`${count(activeSourceCount)} active · connector status`}
              action={<IconBadge accent="blue" size={32}><Building2 className="h-4 w-4" strokeWidth={1.75} /></IconBadge>}
              className="mb-5"
            />
            <div className="space-y-5">
              {!sources?.length ? empty(sources) : sources.map((src, i) => (
                <div key={i} className="flex justify-between gap-2 text-sm">
                  <span className="break-all">{src.name}</span>
                  <span className="shrink-0" style={{ color: src.status === 'active' ? chrome.healthy : src.status === 'error' ? chrome.critical : chrome.reference }}>{src.status || 'Unknown'}</span>
                </div>
              ))}
            </div>
          </Card>
        </div>
        {Array.isArray(metrics?.threatsBySource) && metrics.threatsBySource.length > 0 && <Card className="p-5">
          <CardHeader title="Alerts by connector type" subtitle="All alerts with a recorded connector type" />
          {bars(metrics.threatsBySource.map(row => ({ tactic: row?.source, count: row?.count })), chrome.infrastructure)}
        </Card>}
      </div>
    ),

    'soc-performance': (
      <SOCMetricsDashboard
        topTactics={
          <Card className="p-6 h-full">
            <CardHeader title="Top tactics" subtitle="Alerts per tactic" className="mb-4" />
            {bars(metrics?.topMitre, chrome.mitre)}
          </Card>
        }
      />
    ),
  };

  return (
    <DashboardErrorBoundary>
      <div className="space-y-6 min-w-0 [overflow-wrap:anywhere]" style={Object.fromEntries(
        Object.entries(chrome).map(([key, color]) => ['--dash-' + key, color])) as React.CSSProperties}>
        <p role="status" className="text-sm text-fg-secondary">
          {error ? (data ? 'Alert summary refresh failed · Showing last successful data' : 'Dashboard metrics unavailable')
            : !data ? 'Loading dashboard…' : !metrics ? 'Dashboard metrics unavailable' : isValidating ? 'Refreshing alert summary…' : 'Alert summary updated'}
          {data && <time dateTime={new Date(data.received).toISOString()}> · {new Date(data.received).toLocaleString()}</time>}
        </p>
        {order.map((id) => (
          <DraggableWidget
            key={id}
            id={id}
            dragState={dragState}
            onDragStart={handleDragStart}
            onDragOver={handleDragOver}
            onDrop={handleDrop}
          >
            {widgetContent[id]}
          </DraggableWidget>
        ))}
      </div>
    </DashboardErrorBoundary>
  );
}
