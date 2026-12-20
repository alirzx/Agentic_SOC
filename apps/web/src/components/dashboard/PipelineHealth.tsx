'use client';

/**
 * PipelineHealth
 * ==============
 * Five-stage pipeline health strip (ingest → normalize → fuse → correlate → alert).
 * Each stage shows backlog, p95 latency, error rate, and an at-a-glance status
 * ({@link Status}). Mirrors the reference SOC console's pipeline-health rail.
 *
 * Data source: `GET /api/v1/health/pipeline` ({@link metricsApi.getPipelineHealth}).
 * Polls every 30 s; ignores SWR retries (the endpoint never throws under nominal
 * conditions — failures are reported in the row).
 *
 * Author: Beenu Arora <beenu@cyble.com>
 */

import useSWR from 'swr';

import {
  metricsApi,
  type PipelineHealth as PipelineHealthData,
  type PipelineStage,
} from '@/lib/api';
import { Card, CardHeader, Pill } from './ui';

type Status = PipelineStage['status'];

const STAGE_LABELS: Record<PipelineStage['stage'], string> = {
  ingest: 'Ingest',
  normalize: 'Normalize',
  fuse: 'Fuse',
  correlate: 'Correlate',
  alert: 'Alert',
};

const STAGE_DESCRIPTIONS: Record<PipelineStage['stage'], string> = {
  ingest: 'Connector → raw events',
  normalize: 'OCSF mapping',
  fuse: 'Alert fusion',
  correlate: 'Cross-source correlation',
  alert: 'Final alert emission',
};

const STAGE_ORDER: PipelineStage['stage'][] = [
  'ingest',
  'normalize',
  'fuse',
  'correlate',
  'alert',
];

function statusStyles(status: Status) {
  switch (status) {
    case 'green': return ['Healthy', 'var(--dash-healthy)'];
    case 'yellow': return ['Warning', 'var(--dash-warning)'];
    case 'red': return ['Critical', 'var(--dash-critical)'];
    default: return ['Unknown', 'var(--dash-reference)'];
  }
}

function formatLatency(ms: number): string {
  if (!Number.isFinite(ms) || ms < 0) return '—';
  if (ms < 1) return '< 1 ms';
  if (ms < 1000) return `${Math.round(ms)} ms`;
  if (ms < 60_000) return `${(ms / 1000).toFixed(1).replace(/\.0$/, '')} s`;
  return `${(ms / 60_000).toFixed(1).replace(/\.0$/, '')} m`;
}

function formatBacklog(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '—';
  if (n >= 1_000_000)
    return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, '')}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1).replace(/\.0$/, '')}k`;
  return String(Math.round(n));
}

function formatErrorRate(ratio: number): string {
  if (!Number.isFinite(ratio) || ratio < 0 || ratio > 1) return '—';
  if (ratio === 0) return '0%';
  if (ratio < 0.001) return '< 0.1%';
  return `${(ratio * 100).toFixed(2).replace(/\.?0+$/, '')}%`;
}

function StageCard({ stage }: { stage: PipelineStage }) {
  const [label, color] = statusStyles(stage.status);
  return (
    <div className="rounded-2xl border border-surface-border bg-surface-card p-5 min-w-0">
      <div className="flex flex-wrap items-baseline justify-between gap-1 mb-2">
        <p className="text-base font-gilroy-semibold text-fg-primary">
          {STAGE_LABELS[stage.stage]}
        </p>
        <span className="text-xs" style={{ color }}>● {label}</span>
      </div>
      <p className="text-xs text-fg-muted">
        {STAGE_DESCRIPTIONS[stage.stage]}
      </p>

      <dl className="mt-3 space-y-1.5">
        <div className="grid grid-cols-2 gap-2 text-xs">
          <dt className="text-fg-secondary">Backlog</dt>
          <dd className="text-fg-secondary tabular-nums">
            {formatBacklog(stage.backlog)}
          </dd>
        </div>
        <div className="grid grid-cols-2 gap-2 text-xs">
          <dt className="text-fg-secondary">p95</dt>
          <dd className="text-fg-secondary tabular-nums">
            {formatLatency(stage.p95_latency_ms)}
          </dd>
        </div>
        <div className="grid grid-cols-2 gap-2 text-xs">
          <dt className="text-fg-secondary">Errors</dt>
          <dd className="tabular-nums" style={{ color }}>
            {formatErrorRate(stage.error_rate)}
          </dd>
        </div>
      </dl>
    </div>
  );
}

function LoadingStage({ stage }: { stage: PipelineStage['stage'] }) {
  return (
    <div className="rounded-2xl border border-surface-border bg-surface-card p-5 min-w-0">
      <div className="flex flex-wrap items-baseline justify-between gap-1 mb-2">
        <p className="text-base font-gilroy-semibold text-fg-primary">
          {STAGE_LABELS[stage]}
        </p>
        <span className="mt-1.5 h-2 w-2 rounded-full bg-gray-500 ring-4 ring-gray-500/25 animate-pulse" />
      </div>
      <p className="text-xs text-fg-muted">
        {STAGE_DESCRIPTIONS[stage]}
      </p>
      <div className="mt-3 space-y-2">
        <div className="h-3 w-full rounded bg-dark-20/60 animate-pulse" />
        <div className="h-3 w-full rounded bg-dark-20/60 animate-pulse" />
        <div className="h-3 w-2/3 rounded bg-dark-20/60 animate-pulse" />
      </div>
    </div>
  );
}

export function PipelineHealth() {
  const { data, error, isLoading } = useSWR<PipelineHealthData>(
    'pipeline-health',
    () => metricsApi.getPipelineHealth(),
    {
      refreshInterval: 30_000,
      revalidateOnFocus: false,
      shouldRetryOnError: false,
    },
  );

  // Build a stage→data map and render in canonical order so the UI never
  // re-orders mid-flight even if the API ever changes its ordering.
  const stagesByName: Partial<Record<PipelineStage['stage'], PipelineStage>> = {};
  if (Array.isArray(data?.stages)) for (const s of data.stages) if (s) stagesByName[s.stage] = s;

  return (
    <Card className="p-6">
      <CardHeader
        title="Pipeline Health"
        subtitle="Ingest → normalize → fuse → correlate → alert"
        action={
          error ? (
            <Pill>{data ? 'Refresh failed · last results' : 'unavailable'}</Pill>
          ) : (
            <Pill>{isLoading ? 'Loading…' : STAGE_ORDER.every(name => stagesByName[name]) ? 'Live' : 'Incomplete'}</Pill>
          )
        }
        className="mb-5"
      />

      <div className="grid grid-cols-1 min-[480px]:grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-4">
        {STAGE_ORDER.map((name) => {
          const stage = stagesByName[name];
          if (isLoading) return <LoadingStage key={name} stage={name} />;
          if (!stage) return <p key={name}>{STAGE_LABELS[name]} · Unavailable</p>;
          return <StageCard key={name} stage={stage} />;
        })}
      </div>
    </Card>
  );
}

export default PipelineHealth;
