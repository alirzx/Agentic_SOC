'use client';

import { useEffect, useState } from 'react';
import useSWR from 'swr';
import Link from 'next/link';
import toast from 'react-hot-toast';
import { ArrowUp, ArrowDown, ChevronLeft, ChevronRight } from 'lucide-react';
import {
  casesApi,
  metricsApi,
  type Case,
  type CaseCreationMethod,
  type PipelineHealth,
  type PipelineStage,
  type CasesTotalsResponse,
  type CorrelationRebuildPreview,
  correlationRebuildApi,
  getActiveTenantId,
  type CorrelationRebuildHistoryItem,
  type CorrelationRebuildProgress,
} from '@/lib/api';
import { clsx } from 'clsx';
import { format } from 'date-fns';
import { EmptyState, EmptyStateIcons } from '@/components/ui/EmptyState';
import { SavedViewsBar } from '@/components/saved-views/SavedViewsBar';
import { CandidatesList } from '@/components/candidates';
import { MergeTab } from './MergeTab';
import { ManualCaseDialog } from './ManualCaseDialog';
import type { AlertScope } from '@/hooks/useCaseCandidates';

// WS-F3 — the saved-views API stores an opaque filter blob per view, so we
// flatten the three filter slices Cases tracks today into a single shape the
// bar can snapshot and replay. Nothing else in the view consumes this — it's
// purely the wire format between the bar and the local state setters.
type CaseFilterSnapshot = {
  status: Case['status'] | 'all';
  severity: Case['severity'] | 'all';
  creationMethod: CreationFilter;
  search: string;
  dateField?: 'created_at' | 'updated_at';
  datePreset?: CaseDatePreset;
  dateFrom?: string | null;
  dateTo?: string | null;
};

// ─── Helpers ──────────────────────────────────────────────────────────────────

export type CorrelationStatusPresentation = {
  label: string;
  tone: 'green' | 'yellow' | 'red' | 'unknown';
  detail: string;
};

function appendCorrelationRuntimeConfig(
  detail: string,
  config: PipelineStage['runtime_config']
): string {
  if (!config) return detail;

  const lines = [detail];
  if (config.streaming_mode) {
    lines.push(`Mode: ${config.streaming_mode}`);
    lines.push(
      config.streaming_mode === 'enforce'
        ? 'Behavior: STRONG decisions mutate Case membership; WEAK/AMBIGUOUS remain candidates.'
        : 'Behavior: decisions are recorded only; Case and alert membership are unchanged.'
    );
  }
  if (config.theta !== undefined || config.attach_threshold !== undefined) {
    lines.push(
      `Thresholds: theta=${config.theta ?? 'n/a'}, attach=${config.attach_threshold ?? 'n/a'}`
    );
  }
  if (
    config.attach_min_evidence_groups !== undefined
    || config.attach_ambiguity_margin !== undefined
  ) {
    lines.push(
      `Attach guard: groups=${config.attach_min_evidence_groups ?? 'n/a'}, margin=${config.attach_ambiguity_margin ?? 'n/a'}`
    );
  }
  if (
    config.attach_age_tier_1_days !== undefined
    || config.attach_age_tier_2_days !== undefined
  ) {
    lines.push(
      `Age tiers: ${config.attach_age_tier_1_days ?? 'n/a'}d / ${config.attach_age_tier_2_days ?? 'n/a'}d (confidence only)`
    );
  }
  lines.push(
    `Workload: lookback=${config.lookback_hours ?? 'n/a'}h, new=${config.max_alerts_per_cycle ?? 'n/a'}/cycle`
  );
  if (
    config.active_case_max_candidates !== undefined
    || config.active_case_max_anchors !== undefined
  ) {
    lines.push(
      `Active cases: cases=${config.active_case_max_candidates ?? 'n/a'}, anchors=${config.active_case_max_anchors ?? 'n/a'}`
    );
  }
  if (
    config.reassessment_max_alerts_per_cycle !== undefined
    || config.reassessment_max_historical_candidates !== undefined
  ) {
    lines.push(
      `Reassessment: alerts=${config.reassessment_max_alerts_per_cycle ?? 'n/a'}/cycle, candidates=${config.reassessment_max_historical_candidates ?? 'n/a'}/trigger`
    );
  }
  if (config.normalizer_version) {
    lines.push(`Normalizer: v${config.normalizer_version}`);
  }
  if (config.neo4j_candidate_mode) {
    lines.push(`Neo4j candidates: ${config.neo4j_candidate_mode}`);
  }
  return lines.join('\n');
}

export function getCorrelationStatusPresentation(
  status: PipelineStage['status'],
  stage?: Pick<PipelineStage, 'worker_status' | 'last_success_at' | 'last_error' | 'stale_claim_count' | 'runtime_config'>
): CorrelationStatusPresentation {
  if (status === 'green' && stage?.worker_status === 'healthy') {
    return {
      label: 'Correlation healthy',
      tone: 'green',
      detail: appendCorrelationRuntimeConfig(
        stage.last_success_at
          ? `Last success ${format(new Date(stage.last_success_at), 'MMM dd, HH:mm')}`
          : 'Worker heartbeat is healthy',
        stage.runtime_config
      ),
    };
  }

  if (status === 'yellow') {
    if ((stage?.stale_claim_count ?? 0) > 0) {
      return {
        label: 'Correlation recovering',
        tone: 'yellow',
        detail: appendCorrelationRuntimeConfig(
          `${stage?.stale_claim_count} stale alert claim(s) are being released`,
          stage?.runtime_config
        ),
      };
    }
    if (stage?.worker_status === 'started') {
      if (stage.last_success_at) {
        return {
          label: 'Correlation running',
          tone: 'yellow',
          detail: appendCorrelationRuntimeConfig(
            'Worker heartbeat active; correlation cycle in progress',
            stage.runtime_config
          ),
        };
      }
      return {
        label: 'Correlation starting',
        tone: 'yellow',
        detail: appendCorrelationRuntimeConfig(
          'Waiting for the first completed cycle',
          stage.runtime_config
        ),
      };
    }
    return {
      label: 'Correlation degraded',
      tone: 'yellow',
      detail: appendCorrelationRuntimeConfig(
        stage?.last_error || 'The worker heartbeat is not fully healthy',
        stage?.runtime_config
      ),
    };
  }

  if (status === 'red') {
    return {
      label: 'Correlation unavailable',
      tone: 'red',
      detail: appendCorrelationRuntimeConfig(
        stage?.last_error
          || (stage?.worker_status === 'disabled'
            ? 'The correlation worker is intentionally disabled'
            : 'Worker heartbeat is stale or stopped'),
        stage?.runtime_config
      ),
    };
  }

  return {
    label: 'Correlation status unknown',
    tone: 'unknown',
    detail: 'Pipeline health data is unavailable',
  };
}

// ─── Case origin ────────────────────────────────────────────────────────────
//
// Two case-creation engines run in parallel (the v2.0 graph correlation engine
// and the legacy agentic-funnel promoter), so every case has to say which one
// produced it. `creation_method` is set by the writer and indexed by
// `(tenant_id, creation_method)` on the backend, so this table doubles as the
// vocabulary for both the badge and the filter below.
const CREATION_CONFIG: Record<
  CaseCreationMethod,
  { label: string; description: string; className: string; dot: string }
> = {
  graph_correlation: {
    label: 'Graph engine',
    description: 'Created by the v2.0 graph correlation engine',
    className: 'text-teal-300 bg-teal-500/10 border-teal-500/25',
    dot: 'bg-teal-400',
  },
  graph_correlation_manual: {
    label: 'Graph (edited)',
    description: 'Graph correlation candidate accepted and edited by an analyst',
    className: 'text-teal-200 bg-teal-500/5 border-teal-500/20',
    dot: 'bg-teal-300',
  },
  agentic_funnel: {
    label: 'Legacy funnel',
    description: 'Created by the legacy agentic-funnel case promoter',
    className: 'text-indigo-300 bg-indigo-500/10 border-indigo-500/25',
    dot: 'bg-indigo-400',
  },
  manual: {
    label: 'Manual',
    description: 'Created by an analyst',
    className: 'text-gray-300 bg-gray-500/10 border-gray-500/25',
    dot: 'bg-gray-400',
  },
  manual_split: {
    label: 'Split child',
    description: 'Created from an analyst-confirmed case split',
    className: 'text-amber-300 bg-amber-500/10 border-amber-500/25',
    dot: 'bg-amber-400',
  },
  system: {
    label: 'System',
    description: 'Created by seeding/automation',
    className: 'text-slate-300 bg-slate-500/10 border-slate-500/25',
    dot: 'bg-slate-400',
  },
};

type CreationFilter = CaseCreationMethod | 'all';
type CaseDateField = 'created_at' | 'updated_at';
type CaseDatePreset = 'all' | '24h' | '7d' | '14d' | '30d' | '90d' | 'custom';

const CASE_DATE_PRESETS: ReadonlyArray<{ value: CaseDatePreset; label: string; ms?: number }> = [
  { value: 'all', label: 'Any time' },
  { value: '24h', label: 'Past 24 hours', ms: 24 * 60 * 60 * 1000 },
  { value: '7d', label: 'Past 7 days', ms: 7 * 24 * 60 * 60 * 1000 },
  { value: '14d', label: 'Past 14 days', ms: 14 * 24 * 60 * 60 * 1000 },
  { value: '30d', label: 'Past 30 days', ms: 30 * 24 * 60 * 60 * 1000 },
  { value: '90d', label: 'Past 90 days', ms: 90 * 24 * 60 * 60 * 1000 },
  { value: 'custom', label: 'Exact range' },
];

function toLocalInput(iso: string | null): string {
  if (!iso) return '';
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '';
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function fromLocalInput(value: string): string | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toISOString();
}

function presetDateRange(preset: CaseDatePreset): { dateFrom: string | null; dateTo: string | null } {
  if (preset === 'all' || preset === 'custom') return { dateFrom: null, dateTo: null };
  const option = CASE_DATE_PRESETS.find((item) => item.value === preset);
  if (!option?.ms) return { dateFrom: null, dateTo: null };
  const now = new Date();
  return {
    dateFrom: new Date(now.getTime() - option.ms).toISOString(),
    dateTo: now.toISOString(),
  };
}

const CREATION_FILTER_OPTIONS: ReadonlyArray<{
  value: CreationFilter;
  label: string;
}> = [
  { value: 'all', label: 'All origins' },
  { value: 'graph_correlation', label: 'Graph engine (new)' },
  { value: 'graph_correlation_manual', label: 'Graph engine (edited)' },
  { value: 'agentic_funnel', label: 'Legacy funnel' },
  { value: 'manual', label: 'Manual' },
  { value: 'manual_split', label: 'Split child' },
  { value: 'system', label: 'System' },
];

const SEVERITY_CONFIG = {
  critical: { label: 'Critical', className: 'text-red-400 bg-red-500/10 border-red-500/20' },
  high: { label: 'High', className: 'text-orange-400 bg-orange-500/10 border-orange-500/20' },
  medium: { label: 'Medium', className: 'text-yellow-400 bg-yellow-500/10 border-yellow-500/20' },
  low: { label: 'Low', className: 'text-brand-400 bg-brand-500/10 border-brand-500/20' },
};

const STATUS_CONFIG: Record<
  Case['status'],
  { label: string; className: string; dot: string }
> = {
  open: { label: 'Open', className: 'text-gray-300 bg-gray-700/50 border-gray-600/50', dot: 'bg-gray-400' },
  in_progress: { label: 'In Progress', className: 'text-brand-300 bg-brand-500/10 border-brand-500/20', dot: 'bg-brand-400 animate-pulse' },
  pending: { label: 'Pending', className: 'text-amber-300 bg-amber-500/10 border-amber-500/20', dot: 'bg-amber-400' },
  resolved: { label: 'Resolved', className: 'text-green-300 bg-green-500/10 border-green-500/20', dot: 'bg-green-400' },
  closed: { label: 'Closed', className: 'text-gray-500 bg-dark-20/50 border-[#333A47]/50', dot: 'bg-gray-600' },
};

// ─── Case Card ────────────────────────────────────────────────────────────────

function CaseCard({ c }: { c: Case }) {
  const sev = SEVERITY_CONFIG[c.severity] ?? SEVERITY_CONFIG.medium;
  // Defensive: if normalization missed an unexpected status string, fall back
  // to "open" styling so the entire list never blanks the page.
  const sts = STATUS_CONFIG[c.status] ?? STATUS_CONFIG.open;
  const creation = c.creationMethod ? CREATION_CONFIG[c.creationMethod] : undefined;
  const displayId = c.caseNumber ?? `${c.id ?? ''}`.slice(-6);
  const detailHref = `/cases/${encodeURIComponent(c.caseNumber ?? c.id)}`;

  return (
    <Link href={detailHref} className="block">
      <div className="bg-dark-60 border border-[#374151]/60 rounded-xl p-5 hover:border-[#333A47] hover:bg-dark-70/80 transition-all group">
        <div className="flex items-start justify-between gap-3">
          <div className="flex-1 min-w-0">
            <div className="flex items-center gap-2 mb-2">
              <span className={clsx('text-xs font-medium px-2 py-0.5 rounded border', sev.className)}>
                {sev.label}
              </span>
              <span className={clsx('flex items-center gap-1 text-xs font-medium px-2 py-0.5 rounded border', sts.className)}>
                <span className={clsx('w-1.5 h-1.5 rounded-full', sts.dot)} />
                {sts.label}
              </span>
              {creation && (
                <span
                  title={creation.description}
                  className={clsx(
                    'flex items-center gap-1 text-xs font-medium px-2 py-0.5 rounded border',
                    creation.className
                  )}
                >
                  <span className={clsx('w-1.5 h-1.5 rounded-full', creation.dot)} />
                  {creation.label}
                </span>
              )}
            </div>
            <h3 className="text-sm font-medium text-gray-200 group-hover:text-white truncate">{c.title}</h3>
            <div className="flex items-center gap-3 mt-2">
              <span className="text-xs text-gray-500">#{displayId}</span>
              <span className="text-xs text-gray-500">·</span>
              <span className="text-xs text-gray-500">{c.alertCount ?? 0} alerts</span>
              {c.rules && Object.keys(c.rules).length > 0 && (
                <>
                  <span className="text-xs text-gray-500">·</span>
                  <span className="text-xs text-gray-500">{Object.keys(c.rules).length} rules</span>
                </>
              )}
              {c.assignee && (
                <>
                  <span className="text-xs text-gray-500">·</span>
                  <span className="text-xs text-gray-400">{c.assignee.split('@')[0]}</span>
                </>
              )}
            </div>
          </div>
          <div className="text-right shrink-0 flex flex-col items-end gap-2">
            <p className="text-xs text-gray-500" suppressHydrationWarning>{format(new Date(c.createdAt), 'MMM dd, HH:mm')}</p>
            {c.tags && c.tags.length > 0 && (
              <div className="flex flex-wrap gap-1 justify-end">
                {c.tags.slice(0, 2).map((tag) => (
                  <span key={tag} className="text-xs text-gray-500 bg-dark-20 px-1.5 py-0.5 rounded">
                    {tag}
                  </span>
                ))}
              </div>
            )}
            <button
              onClick={(e) => {
                e.preventDefault();
                toast.success('Incident report generated — downloading PDF');
              }}
              className="flex items-center gap-1 text-xs text-gray-500 hover:text-brand-400 transition-colors opacity-0 group-hover:opacity-100"
            >
              <svg className="w-3.5 h-3.5" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 10v6m0 0l-3-3m3 3l3-3m2 8H7a2 2 0 01-2-2V5a2 2 0 012-2h5.586a1 1 0 01.707.293l5.414 5.414a1 1 0 01.293.707V19a2 2 0 01-2 2z" />
              </svg>
              Export Report
            </button>
          </div>
        </div>
      </div>
    </Link>
  );
}

// ─── Main View ────────────────────────────────────────────────────────────────

type FilterStatus = Case['status'] | 'all';

export function CasesView() {
  const [activeTab, setActiveTab] = useState<'cases' | 'candidates' | 'merge'>('cases');
  const [statusFilter, setStatusFilter] = useState<FilterStatus>('all');
  const [severityFilter, setSeverityFilter] = useState<Case['severity'] | 'all'>('all');
  const [creationFilter, setCreationFilter] = useState<CreationFilter>('all');
  const [search, setSearch] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(20);
  const [sortField, setSortField] = useState<'created_at' | 'updated_at'>('created_at');
  const [sortDirection, setSortDirection] = useState<'asc' | 'desc'>('desc');
  const [dateField, setDateField] = useState<CaseDateField>('created_at');
  const [datePreset, setDatePreset] = useState<CaseDatePreset>('all');
  const [dateFrom, setDateFrom] = useState<string | null>(null);
  const [dateTo, setDateTo] = useState<string | null>(null);
  const [rebuildPreview, setRebuildPreview] = useState<CorrelationRebuildPreview | null>(null);
  const [rebuildPhrase, setRebuildPhrase] = useState('');
  const [rebuildWorking, setRebuildWorking] = useState(false);
  const [showRebuildHistory, setShowRebuildHistory] = useState(false);
  const [manualCaseOpen, setManualCaseOpen] = useState(false);

  useEffect(() => {
    const timeoutId = window.setTimeout(() => {
      setSearchQuery(search.trim());
    }, 800);

    return () => window.clearTimeout(timeoutId);
  }, [search]);

  const tenantId = getActiveTenantId();

  const { data: casesData, isLoading, error: casesError, mutate: mutateCases } = useSWR(
    ['cases', tenantId, statusFilter, severityFilter, creationFilter, searchQuery, page, pageSize, sortField, sortDirection, dateField, datePreset, dateFrom, dateTo],
    () =>
      casesApi.list({
        status: statusFilter !== 'all' ? statusFilter : undefined,
        severity: severityFilter !== 'all' ? severityFilter : undefined,
        // Server-side filter: indexed on (tenant_id, creation_method).
        creation_method: creationFilter !== 'all' ? creationFilter : undefined,
        pageSize,
        page,
        search: searchQuery || undefined,
        sort_field: sortField,
        sort_direction: sortDirection,
        date_field: datePreset === 'all' ? undefined : dateField,
        date_from: datePreset === 'all' ? undefined : dateFrom ?? undefined,
        date_to: datePreset === 'all' ? undefined : dateTo ?? undefined,
      }),
    {
      shouldRetryOnError: true,
    }
  );

  const { data: totalsData } = useSWR<CasesTotalsResponse>(
    ['cases-totals', tenantId, severityFilter, creationFilter, searchQuery, dateField, datePreset, dateFrom, dateTo],
    () => casesApi.totals({
      severity: severityFilter !== 'all' ? severityFilter : undefined,
      creation_method: creationFilter !== 'all' ? creationFilter : undefined,
      search: searchQuery || undefined,
      date_field: datePreset === 'all' ? undefined : dateField,
      date_from: datePreset === 'all' ? undefined : dateFrom ?? undefined,
      date_to: datePreset === 'all' ? undefined : dateTo ?? undefined,
    }),
    {
      dedupingInterval: 0,
      revalidateOnFocus: true,
      revalidateOnReconnect: true,
      shouldRetryOnError: true,
    }
  );

  const { data: pipelineHealth } = useSWR<PipelineHealth>(
    ['cases-correlation-health', tenantId],
    () => metricsApi.getPipelineHealth(),
    {
      refreshInterval: 30_000,
      revalidateOnFocus: true,
      shouldRetryOnError: true,
    }
  );

  const correlationStage = pipelineHealth?.stages.find((stage) => stage.stage === 'correlate');
  const correlationPresentation = getCorrelationStatusPresentation(
    correlationStage?.status ?? 'unknown',
    correlationStage
  );
  const rebuildPhaseLabels: Record<string, string> = {
    pausing: 'Pausing normal correlation',
    archiving: 'Archiving cases and alert state',
    detaching: 'Detaching alerts from old cases',
    deleting: 'Removing obsolete cases',
    seeding: 'Queuing alerts in event-time order',
    normalizing: 'Normalizing observations',
    building: 'Rebuilding correlation cases',
    consolidating: 'Consolidating rebuilt cases',
    finalizing: 'Finalizing and resuming streaming',
    recovery_required: 'Recovery required',
    done: 'Complete',
  };
  const rebuildStateLabels: Record<string, string> = {
    queued: 'Queued',
    running: 'Running',
    paused: 'Paused',
    completed: 'Completed',
    completed_with_warnings: 'Completed with warnings',
    failed: 'Failed',
    cancelled: 'Cancelled',
    cancelled_after_reset: 'Cancelled after reset',
  };
  const rebuildScopeLabels: Record<string, string> = {
    all_cases: 'All cases',
    engine_untouched_only: 'Engine-untouched only',
  };

  const { data: rebuildProgress, mutate: mutateRebuild } = useSWR<CorrelationRebuildProgress | null>(
    ['cases-correlation-rebuild-active', tenantId],
    () => correlationRebuildApi.active(),
    {
      refreshInterval: rebuildProgress =>
        rebuildProgress && ['queued', 'running'].includes(rebuildProgress.state) ? 2_000 : 30_000,
      revalidateOnFocus: true,
    }
  );

  const { data: rebuildHistory = [], mutate: mutateRebuildHistory } = useSWR<CorrelationRebuildHistoryItem[]>(
    ['cases-correlation-rebuild-history', tenantId],
    () => correlationRebuildApi.history(),
    {
      refreshInterval: rebuildProgress && ['queued', 'running'].includes(rebuildProgress.state) ? 5_000 : 30_000,
      revalidateOnFocus: true,
    }
  );

  const toggleSort = (field: 'created_at' | 'updated_at') => {
    if (sortField === field) {
      setSortDirection((current) => (current === 'desc' ? 'asc' : 'desc'));
    } else {
      setSortField(field);
      setSortDirection('desc');
    }
    setPage(1);
  };

  const cases = (casesData?.cases || []).filter((c) => {
    if (severityFilter !== 'all' && c.severity !== severityFilter) return false;
    // Defense-in-depth: keep the client-side view aligned with the server filter.
    if (creationFilter !== 'all' && c.creationMethod !== creationFilter) return false;
    return true;
  });

  const totalCases = casesData?.total ?? cases.length;
  const pageCount = Math.max(1, Math.ceil(totalCases / pageSize));

  // Prefer API totals — page length used to hard-cap the chips at 50.
  const liveCases = casesData?.cases ?? [];
  const totalsStatusEntries = totalsData?.statusTotals
    ? Object.entries(totalsData.statusTotals)
    : [];
  const statusTotals = totalsStatusEntries.length > 0
    ? totalsData?.statusTotals
    : undefined;
  const mapBackendTotals = (keys: string[]): number =>
    keys.reduce((sum, key) => sum + (statusTotals?.[key] ?? 0), 0);
  const statCounts = statusTotals
    ? {
        all: Object.values(statusTotals).reduce((sum, n) => sum + n, 0),
        open: mapBackendTotals(['new', 'open']),
        in_progress: mapBackendTotals(['investigating', 'in_progress', 'contained']),
        resolved: mapBackendTotals(['resolved']),
        closed: mapBackendTotals(['closed']),
      }
    : {
        all: casesData?.total ?? liveCases.length,
        open: liveCases.filter((c) => c.status === 'open').length,
        in_progress: liveCases.filter((c) => c.status === 'in_progress').length,
        resolved: liveCases.filter((c) => c.status === 'resolved').length,
        closed: liveCases.filter((c) => c.status === 'closed').length,
      };
  const alertTotal = totalsData?.alertTotal ?? casesData?.alertTotal ?? 0;
  const ruleTotal = totalsData?.ruleTotal ?? casesData?.ruleTotal ?? 0;
  const triagePendingAlertTotal = totalsData?.triagePendingAlertTotal ?? 0;

  /**
   * Promote a discovered candidate into a case.
   *
   * The endpoint re-runs discovery server-side and hands the member alerts to
   * the correlation case writer, so this is one call — no client-side alert
   * list assembly, no chance of promoting a stale member set.
   */
  const promoteCandidate = async (
    candidateKey: string,
    theme: string,
    scope?: AlertScope | null
  ): Promise<{ ok: boolean; message?: string }> => {
    const toastId = toast.loading(`Creating a case from ${theme}…`);
    const scoped =
      !!scope && (scope.excluded_alert_ids.length > 0 || scope.filters.length > 0);
    try {
      const response = await fetch(
        `/api/v1/cases/candidates/${encodeURIComponent(candidateKey)}/create`,
        {
          method: 'POST',
          headers: scoped ? { 'Content-Type': 'application/json' } : undefined,
          // The server drops these alerts before claiming any of them, so the
          // noisy ones never become case evidence in the first place.
          body: scoped
            ? JSON.stringify({
                excluded_alert_ids: scope!.excluded_alert_ids,
                filters: scope!.filters,
              })
            : undefined,
        }
      );
      if (!response.ok) {
        const payload = await response.json().catch(() => null);
        const detail = payload?.detail;
        const code =
          typeof detail === 'string' ? detail : detail?.error ?? `HTTP ${response.status}`;
        // The API returns machine codes; analysts need a sentence.
        const reasons: Record<string, string> = {
          no_eligible_alerts:
            'every alert in this candidate is already deduplicated into another case',
          candidate_not_found:
            'this candidate no longer exists — refresh the list and pick another',
          candidate_has_no_alerts: 'this candidate has no linked alerts',
          unknown_or_foreign_alert_ids:
            'some alerts belong to another tenant or were deleted',
        };
        throw new Error(reasons[String(code)] ?? String(code));
      }
      const created = await response.json();
      toast.success(
        created?.case_number
          ? `Case ${created.case_number} created`
          : `Case created from ${theme}`,
        { id: toastId }
      );
      await mutateCases();
      setActiveTab('cases');
      return { ok: true };
    } catch (error) {
      const message = (error as Error).message;
      toast.error(`Could not create the case: ${message}`, { id: toastId });
      // Also returned, because toasts are easy to miss (and are not rendered in
      // every shell) — the inspect modal shows this inline.
      return { ok: false, message };
    }
  };

  return (
    <div className="space-y-5">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-xl font-semibold text-gray-100">Cases</h1>
          <p className="text-sm text-gray-500 mt-0.5">Manage security investigations and incidents</p>
        </div>
        <div className="flex items-center gap-2">
          <span
            role="status"
            aria-live="polite"
            title={correlationPresentation.detail}
            className={clsx(
              'flex h-8 items-center gap-1.5 rounded-full border px-2.5 text-xs font-medium whitespace-nowrap',
              correlationPresentation.tone === 'green' && 'border-emerald-500/30 bg-emerald-500/5 text-emerald-700',
              correlationPresentation.tone === 'yellow' && 'border-amber-500/30 bg-amber-500/5 text-amber-700',
              correlationPresentation.tone === 'red' && 'border-red-500/30 bg-red-500/5 text-red-700',
              correlationPresentation.tone === 'unknown' && 'border-gray-500/25 bg-gray-500/5 text-gray-600'
            )}
          >
            <span
              className={clsx(
                'h-2 w-2 shrink-0 rounded-full',
                correlationPresentation.tone === 'green' && 'bg-emerald-400',
                correlationPresentation.tone === 'yellow' && 'bg-amber-400',
                correlationPresentation.tone === 'red' && 'bg-red-400',
                correlationPresentation.tone === 'unknown' && 'bg-gray-500'
              )}
            />
            {correlationPresentation.label}
          </span>
          <button
            type="button"
            onClick={() => setShowRebuildHistory((current) => !current)}
            className="h-8 rounded-md border border-gray-600 px-3 text-xs font-medium text-gray-300 hover:bg-dark-50"
            aria-expanded={showRebuildHistory}
          >
            Reset history{rebuildHistory.length > 0 ? ` (${rebuildHistory.length})` : ''}
          </button>
          <button
            type="button"
            onClick={async () => {
              try {
                const preview = await correlationRebuildApi.preview('all_cases');
                setRebuildPreview(preview);
                setRebuildPhrase('');
              } catch (error) {
                toast.error(error instanceof Error ? error.message : 'Could not preview rebuild');
              }
            }}
            className="h-8 rounded-md border border-red-500/30 bg-red-500/5 px-3 text-xs font-medium text-red-400 hover:bg-red-500/10"
          >
            Reset correlation
          </button>
          {activeTab === 'cases' && (
            <button
              type="button"
              onClick={() => setManualCaseOpen(true)}
              className="flex h-8 items-center gap-2 rounded-md bg-brand-600 px-4 text-sm font-medium text-white hover:bg-brand-500"
            >
              <svg className="w-4 h-4" fill="none" viewBox="0 0 24 24" stroke="currentColor">
                <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M12 4v16m8-8H4" />
              </svg>
              New Case
            </button>
          )}
        </div>
      </div>

      {rebuildProgress && (
        <section aria-live="polite" className="border border-amber-500/25 bg-amber-500/5 px-4 py-3 rounded-lg">
          <div className="flex items-start justify-between gap-4">
            <div className="min-w-0">
              <div className="flex flex-wrap items-center gap-2 text-sm font-medium text-gray-200">
                <span>Correlation rebuild</span>
                {!['queued', 'running'].includes(rebuildProgress.state) && (
                  <span className="rounded border border-gray-600 bg-dark-50 px-2 py-0.5 text-[11px] text-gray-300">
                    {rebuildStateLabels[rebuildProgress.state] ?? rebuildProgress.state.replaceAll('_', ' ')}
                  </span>
                )}
                <span className={clsx(
                  'rounded border px-2 py-0.5 text-[11px]',
                  rebuildProgress.worker_paused
                    ? 'border-amber-500/40 bg-amber-500/10 text-amber-600'
                    : 'border-emerald-500/40 bg-emerald-500/10 text-emerald-600'
                )}>
                  {rebuildProgress.worker_paused ? 'Streaming paused' : 'Streaming resumed'}
                </span>
              </div>
              <div className="mt-1 text-xs font-medium text-amber-700">
                Step {Math.min(rebuildProgress.phase_index, rebuildProgress.phase_count)} of{' '}
                {rebuildProgress.phase_count}:{' '}
                {rebuildPhaseLabels[rebuildProgress.phase] ?? rebuildProgress.phase.replaceAll('_', ' ')}
              </div>
              <div className="mt-1 text-xs text-gray-500">
                {rebuildProgress.processed_items} / {rebuildProgress.total_items} rebuild items
                {' · '}{rebuildProgress.progress_percent}%
                {rebuildProgress.current_batch > 0 && ` · batch ${rebuildProgress.current_batch}`}
                {rebuildProgress.eta_seconds != null && ` · ETA ${rebuildProgress.eta_seconds}s`}
              </div>
              {rebuildProgress.last_error && (
                <div className="mt-2 text-xs text-red-500">{rebuildProgress.last_error}</div>
              )}
            </div>
            {['queued', 'running'].includes(rebuildProgress.state) && (
              <button
                type="button"
                onClick={async () => {
                  try {
                    await correlationRebuildApi.cancel(rebuildProgress.job_id);
                    await Promise.all([mutateRebuild(), mutateRebuildHistory()]);
                    toast.success('Rebuild cancellation requested');
                  } catch (error) {
                    toast.error(error instanceof Error ? error.message : 'Could not cancel rebuild');
                  }
                }}
                className="h-8 shrink-0 rounded-md border border-gray-600 px-3 text-xs text-gray-300 hover:bg-dark-50"
              >
                Cancel
              </button>
            )}
          </div>
          <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-dark-40">
            <div
              className="h-full bg-amber-400 transition-[width]"
              style={{ width: `${Math.max(0, Math.min(100, rebuildProgress.progress_percent))}%` }}
            />
          </div>
        </section>
      )}

      {showRebuildHistory && (
        <section
          aria-live="polite"
          className="rounded-lg border border-[#374151]/60 bg-dark-60"
          data-testid="correlation-reset-history"
        >
          <div className="flex items-center justify-between gap-3 border-b border-[#374151]/60 px-4 py-2.5">
            <div>
              <h2 className="text-sm font-medium text-gray-200">Correlation reset history</h2>
              <p className="text-[11px] text-gray-500">
                Past reset and rebuild jobs for this tenant. Case snapshots are archived for 90 days.
              </p>
            </div>
            <button
              type="button"
              onClick={() => void mutateRebuildHistory()}
              className="h-7 shrink-0 rounded-md border border-gray-600 px-2.5 text-[11px] text-gray-300 hover:bg-dark-50"
            >
              Refresh
            </button>
          </div>
          {rebuildHistory.length === 0 ? (
            <p className="px-4 py-4 text-xs text-gray-500">No correlation reset operations yet.</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-left">
                <thead>
                  <tr className="text-[11px] uppercase tracking-wide text-gray-500">
                    <th className="px-4 py-2 font-medium">Started</th>
                    <th className="px-4 py-2 font-medium">Scope</th>
                    <th className="px-4 py-2 font-medium">Status</th>
                    <th className="px-4 py-2 font-medium">Cases</th>
                    <th className="px-4 py-2 font-medium">Alerts</th>
                  </tr>
                </thead>
                <tbody>
                  {rebuildHistory.map((job) => (
                    <tr key={job.job_id} className="border-t border-[#374151]/40 align-top">
                      <td className="whitespace-nowrap px-4 py-2.5 text-xs text-gray-300">
                        <div>{format(new Date(job.created_at), 'yyyy-MM-dd HH:mm')}</div>
                        <div className="font-mono text-[11px] text-gray-500">{job.job_id.slice(0, 8)}</div>
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-xs text-gray-400">
                        {rebuildScopeLabels[job.scope] ?? job.scope}
                      </td>
                      <td className="px-4 py-2.5 text-xs">
                        <span
                          className={clsx(
                            'inline-flex rounded border px-2 py-0.5 text-[11px]',
                            ['completed'].includes(job.state) && 'border-emerald-500/40 bg-emerald-500/10 text-emerald-400',
                            ['completed_with_warnings', 'cancelled', 'cancelled_after_reset'].includes(job.state) && 'border-amber-500/40 bg-amber-500/10 text-amber-400',
                            job.state === 'failed' && 'border-red-500/40 bg-red-500/10 text-red-400',
                            ['queued', 'running', 'paused'].includes(job.state) && 'border-sky-500/40 bg-sky-500/10 text-sky-400'
                          )}
                        >
                          {rebuildStateLabels[job.state] ?? job.state.replaceAll('_', ' ')}
                        </span>
                        {job.error && (
                          <div
                            className="mt-1 max-w-[280px] truncate text-[11px] text-red-400"
                            title={job.error}
                          >
                            {job.error}
                          </div>
                        )}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-xs text-gray-400">
                        {job.deleted_case_count.toLocaleString()} deleted
                        {' · '}{job.cases_created.toLocaleString()} created
                        {job.cases_reused > 0 && ` · ${job.cases_reused.toLocaleString()} reused`}
                      </td>
                      <td className="whitespace-nowrap px-4 py-2.5 text-xs text-gray-400">
                        {job.processed_items.toLocaleString()} / {job.total_items.toLocaleString()} processed
                        {job.cased_items > 0 && ` · ${job.cased_items.toLocaleString()} cased`}
                        {job.failed_items > 0 && ` · ${job.failed_items.toLocaleString()} failed`}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}

      <ManualCaseDialog
        open={manualCaseOpen}
        onClose={() => setManualCaseOpen(false)}
        onCreated={() => {
          setActiveTab('cases');
          void mutateCases();
        }}
      />

      {rebuildPreview && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4" role="dialog" aria-modal="true">
          <div className="w-full max-w-lg border border-[#374151] bg-dark-70 p-5 rounded-lg shadow-xl">
            <h2 className="text-base font-semibold text-gray-100">Reset tenant correlation</h2>
            <p className="mt-2 text-sm text-gray-400">
              {rebuildPreview.case_count} cases and {rebuildPreview.alert_count} alerts are in scope.
              {' '}{rebuildPreview.human_constraint_count} human constraints will be preserved.
            </p>
            {rebuildPreview.warnings.length > 0 && (
              <ul className="mt-3 list-disc pl-5 text-xs text-amber-300">
                {rebuildPreview.warnings.map(warning => <li key={warning}>{warning}</li>)}
              </ul>
            )}
            <label className="mt-4 block text-xs font-medium text-gray-300">
              Type: <span className="font-mono text-red-300">{rebuildPreview.confirmation_phrase}</span>
              <input
                value={rebuildPhrase}
                onChange={event => setRebuildPhrase(event.target.value)}
                className="mt-2 w-full rounded-md border border-[#374151] bg-dark-50 px-3 py-2 text-sm text-gray-100"
              />
            </label>
            <div className="mt-5 flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setRebuildPreview(null)}
                className="h-9 rounded-md border border-gray-600 px-3 text-sm text-gray-300"
              >
                Keep rebuild
              </button>
              <button
                type="button"
                disabled={rebuildWorking || rebuildPhrase !== rebuildPreview.confirmation_phrase}
                onClick={async () => {
                  setRebuildWorking(true);
                  try {
                    await correlationRebuildApi.execute({
                      job_id: rebuildPreview.job_id,
                      confirmation_token: rebuildPreview.confirmation_token,
                      confirmation_phrase: rebuildPhrase,
                      acknowledge_external_state: true,
                      acknowledge_analyst_work: rebuildPreview.human_constraint_count === 0,
                    });
                    setRebuildPreview(null);
                    await Promise.all([mutateRebuild(), mutateRebuildHistory(), mutateCases()]);
                    toast.success('Tenant correlation rebuild started');
                  } catch (error) {
                    toast.error(error instanceof Error ? error.message : 'Could not start rebuild');
                  } finally {
                    setRebuildWorking(false);
                  }
                }}
                className="h-9 rounded-md bg-red-600 px-3 text-sm font-medium text-white disabled:cursor-not-allowed disabled:opacity-50"
              >
                {rebuildWorking ? 'Starting...' : 'Start reset'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Tab Navigation */}
      <div className="border-b border-[#374151]/60">
        <div className="flex gap-6">
          <button
            onClick={() => setActiveTab('cases')}
            className={clsx(
              'px-1 py-3 text-sm font-medium border-b-2 transition-colors',
              activeTab === 'cases'
                ? 'border-brand-500 text-gray-100'
                : 'border-transparent text-gray-500 hover:text-gray-400'
            )}
          >
            Cases
          </button>
          <button
            onClick={() => setActiveTab('candidates')}
            className={clsx(
              'px-1 py-3 text-sm font-medium border-b-2 transition-colors',
              activeTab === 'candidates'
                ? 'border-brand-500 text-gray-100'
                : 'border-transparent text-gray-500 hover:text-gray-400'
            )}
          >
            Candidates
          </button>
          <button
            onClick={() => setActiveTab('merge')}
            className={clsx(
              'px-1 py-3 text-sm font-medium border-b-2 transition-colors',
              activeTab === 'merge'
                ? 'border-brand-500 text-gray-100'
                : 'border-transparent text-gray-500 hover:text-gray-400'
            )}
          >
            Merge / Split
          </button>
        </div>
      </div>

      {/* Cases Tab */}
      {activeTab === 'cases' && (
        <div className="space-y-5 pb-24">
          {/* Stats */}
          <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-8">
            {(['all', 'open', 'in_progress', 'resolved', 'closed'] as const).map((s) => {
              return (
                <button
                  key={s}
                  onClick={() => {
                    setStatusFilter(s);
                    setPage(1);
                  }}
                  className={clsx(
                    'bg-dark-60 border rounded-xl p-4 text-left transition-all',
                    statusFilter === s ? 'border-brand-500/50 bg-brand-500/5' : 'border-[#374151]/60 hover:border-[#333A47]'
                  )}
                >
                  <p className="text-2xl font-bold text-gray-100">{statCounts[s]}</p>
                  <p className="text-xs text-gray-500 mt-0.5 capitalize">
                    {s === 'all' ? 'All Cases' : s.replace('_', ' ')}
                  </p>
                </button>
              );
            })}
            <div
              className="bg-dark-60 border border-[#374151]/60 rounded-xl p-4"
              title="Canonical alerts linked to cases in the current filtered set"
            >
              <p className="text-2xl font-bold text-gray-100">{alertTotal}</p>
              <p className="text-xs text-gray-500 mt-0.5">Linked Alerts</p>
            </div>
            <div
              className="bg-dark-60 border border-[#374151]/60 rounded-xl p-4"
              title="Distinct detection rules represented by the current filtered cases"
            >
              <p className="text-2xl font-bold text-gray-100">{ruleTotal}</p>
              <p className="text-xs text-gray-500 mt-0.5">Unique Rules</p>
            </div>
            <div
              className="bg-dark-60 border border-amber-500/25 rounded-xl p-4"
              title="Alerts with no persisted disposition that are still inside the correlation triage grace window"
            >
              <p className="text-2xl font-bold text-amber-300">{triagePendingAlertTotal}</p>
              <p className="text-xs text-amber-400/70 mt-0.5">Triage Waiting</p>
            </div>
          </div>

      {/*
        WS-F3 — saved views. Cases keeps three slices of filter state, so we
        synthesize a single object for the bar and unpack it on apply. We
        spread defaults to be defensive against older saved-view payloads
        that might be missing newer keys.
      */}
      <SavedViewsBar<CaseFilterSnapshot>
        viewType="cases"
        filters={{
          status: statusFilter,
          severity: severityFilter,
          creationMethod: creationFilter,
          search,
          dateField,
          datePreset,
          dateFrom,
          dateTo,
        }}
        onApply={(applied) => {
          setStatusFilter(applied.status ?? 'all');
          setSeverityFilter(applied.severity ?? 'all');
          setCreationFilter(applied.creationMethod ?? 'all');
          setSearch(applied.search ?? '');
          setDateField(applied.dateField ?? 'created_at');
          setDatePreset(applied.datePreset ?? 'all');
          setDateFrom(applied.dateFrom ?? null);
          setDateTo(applied.dateTo ?? null);
          setPage(1);
        }}
      />

      {/* Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 max-w-sm">
          <svg className="absolute left-3 top-1/2 -translate-y-1/2 w-4 h-4 text-gray-500" fill="none" viewBox="0 0 24 24" stroke="currentColor">
            <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M21 21l-6-6m2-5a7 7 0 11-14 0 7 7 0 0114 0z" />
          </svg>
          <input
            type="text"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              setPage(1);
            }}
            placeholder="Search cases…"
            className="w-full pl-9 pr-4 py-2 bg-dark-60 border border-[#374151] rounded-lg text-sm text-gray-300 placeholder-gray-600 focus:outline-none focus:border-brand-500/50"
          />
        </div>

        <select
          value={severityFilter}
          onChange={(e) => {
            setSeverityFilter(e.target.value as Case['severity'] | 'all');
            setPage(1);
          }}
          className="bg-dark-60 border border-[#374151] rounded-lg text-sm text-gray-400 px-3 py-2 focus:outline-none focus:border-brand-500/50"
        >
          <option value="all">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          value={creationFilter}
          onChange={(e) => {
            setCreationFilter(e.target.value as CreationFilter);
            setPage(1);
          }}
          aria-label="Filter cases by creation origin"
          title="Which engine or actor created the case"
          className={clsx(
            'bg-dark-60 border rounded-lg text-sm px-3 py-2 focus:outline-none focus:border-brand-500/50',
            creationFilter === 'all'
              ? 'border-[#374151] text-gray-400'
              : 'border-teal-500/40 text-teal-200'
          )}
        >
          {CREATION_FILTER_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          value={dateField}
          onChange={(event) => {
            setDateField(event.target.value as CaseDateField);
            setPage(1);
          }}
          aria-label="Filter cases by date field"
          className="bg-dark-60 border border-[#374151] rounded-lg text-sm text-gray-400 px-3 py-2 focus:outline-none focus:border-brand-500/50"
        >
          <option value="created_at">Created at</option>
          <option value="updated_at">Updated at</option>
        </select>

        <select
          value={datePreset}
          onChange={(event) => {
            const preset = event.target.value as CaseDatePreset;
            setDatePreset(preset);
            if (preset === 'all') {
              setDateFrom(null);
              setDateTo(null);
            } else if (preset !== 'custom') {
              const range = presetDateRange(preset);
              setDateFrom(range.dateFrom);
              setDateTo(range.dateTo);
            }
            setPage(1);
          }}
          aria-label="Filter cases by date preset"
          className="bg-dark-60 border border-[#374151] rounded-lg text-sm text-gray-400 px-3 py-2 focus:outline-none focus:border-brand-500/50"
        >
          {CASE_DATE_PRESETS.map((option) => (
            <option key={option.value} value={option.value}>{option.label}</option>
          ))}
        </select>

        {datePreset === 'custom' && (
          <div className="flex items-center gap-2">
            <input
              type="datetime-local"
              aria-label="Case date from"
              value={toLocalInput(dateFrom)}
              onChange={(event) => {
                setDateFrom(fromLocalInput(event.target.value));
                setPage(1);
              }}
              className="rounded-lg border border-[#374151] bg-dark-60 px-2 py-2 text-xs text-gray-200 focus:border-brand-500/50 focus:outline-none"
            />
            <span className="text-xs text-gray-500">→</span>
            <input
              type="datetime-local"
              aria-label="Case date to"
              value={toLocalInput(dateTo)}
              onChange={(event) => {
                setDateTo(fromLocalInput(event.target.value));
                setPage(1);
              }}
              className="rounded-lg border border-[#374151] bg-dark-60 px-2 py-2 text-xs text-gray-200 focus:border-brand-500/50 focus:outline-none"
            />
          </div>
        )}

        <span className="text-xs text-gray-500">
          {cases.length}
          {casesData?.total != null && casesData.total > cases.length
            ? ` of ${casesData.total}`
            : ''}{' '}
          cases
        </span>
      </div>

      {/* Cases List */}
      {isLoading ? (
        <div className="flex items-center justify-center h-48">
          <div className="w-6 h-6 border-2 border-brand-500/30 border-t-blue-500 rounded-full animate-spin" />
        </div>
      ) : casesError && liveCases.length === 0 ? (
        <EmptyState
          icon={EmptyStateIcons.case}
          title="Could not load cases"
          description="The API request for /api/v1/cases failed. Sign in again, then refresh. Synthetic case-1000 placeholders are no longer shown."
        />
      ) : cases.length === 0 ? (
        // WS-F5 — distinguish "filter miss" from "no cases ever". The former
        // gets a "clear filters" CTA; the latter explains what cases are and
        // where they come from so a brand-new tenant doesn't think it's broken.
        statusFilter !== 'all' || severityFilter !== 'all' || creationFilter !== 'all' || datePreset !== 'all' || search ? (
          <EmptyState
            icon={EmptyStateIcons.search}
            title="No cases match these filters"              description="Try clearing the status, severity, origin, or search filter to widen the view."
            action={
              <button
                onClick={() => {
                  setStatusFilter('all');
                  setSeverityFilter('all');
                  setCreationFilter('all');
                  setSearch('');
                  setDateField('created_at');
                  setSortField('created_at');
                  setSortDirection('desc');
                  setDatePreset('all');
                  setDateFrom(null);
                  setDateTo(null);
                }}
                className="text-xs px-3 py-1.5 rounded-md border border-brand-500/40 bg-brand-500/10 text-brand-300 hover:bg-brand-500/20 transition-colors"
              >
                Clear filters
              </button>
            }
          />
        ) : (
          <EmptyState
            icon={EmptyStateIcons.case}
            title="No cases yet"
            description="Cases bundle related alerts, evidence, and analyst notes into a single investigation. Promote alerts to a case from the Alerts tab, or click ‘New Case’ to start a manual investigation."
          />
        )
      ) : (
        <div className="space-y-3">
          <div className="overflow-x-auto rounded-lg border border-[#374151]/60">
            <table className="w-full min-w-[900px] text-left">
              <thead className="bg-dark-60 text-xs uppercase text-gray-500">
                <tr>
                  <th className="px-4 py-3 font-medium">Case</th>
                  <th className="px-3 py-3 text-right font-medium">Alerts</th>
                  <th className="px-3 py-3 text-right font-medium">Rules</th>
                  <th className="px-3 py-3 font-medium">Severity</th>
                  <th className="px-3 py-3 font-medium">Status</th>
                  <th className="px-3 py-3 font-medium">Origin</th>
                  <th className="px-3 py-3 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort('created_at')}
                      className={`inline-flex cursor-pointer items-center gap-1 ${
                        sortField === 'created_at' ? 'text-brand-300 hover:text-brand-200' : 'hover:text-gray-300'
                      }`}
                    >
                      Created
                      {sortField === 'created_at' && (sortDirection === 'desc' ? <ArrowDown className="h-3 w-3" /> : <ArrowUp className="h-3 w-3" />)}
                    </button>
                  </th>
                  <th className="px-3 py-3 font-medium">
                    <button
                      type="button"
                      onClick={() => toggleSort('updated_at')}
                      className={`inline-flex cursor-pointer items-center gap-1 ${
                        sortField === 'updated_at' ? 'text-brand-300 hover:text-brand-200' : 'hover:text-gray-300'
                      }`}
                    >
                      Updated
                      {sortField === 'updated_at' && (sortDirection === 'desc' ? <ArrowDown className="h-3 w-3" /> : <ArrowUp className="h-3 w-3" />)}
                    </button>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#374151]/50">
                {cases.map((c) => {
                  const sev = SEVERITY_CONFIG[c.severity] ?? SEVERITY_CONFIG.medium;
                  const sts = STATUS_CONFIG[c.status] ?? STATUS_CONFIG.open;
                  const creation = c.creationMethod ? CREATION_CONFIG[c.creationMethod] : undefined;
                  const displayId = c.caseNumber ?? `${c.id ?? ''}`.slice(-6);
                  return (
                    <tr key={c.id} className="transition-colors hover:bg-dark-20/40">
                      <td className="px-4 py-3">
                        <Link
                          href={`/cases/${encodeURIComponent(c.caseNumber ?? c.id)}`}
                          className="flex max-w-[460px] items-baseline gap-x-3"
                        >
                          <span className="shrink-0 text-xs text-gray-500">#{displayId}</span>
                          <span
                            title={c.title}
                            className="line-clamp-2 break-words text-sm font-medium leading-snug text-gray-200"
                          >
                            {c.title}
                          </span>
                        </Link>
                      </td>
                      <td className="px-3 py-3 text-right text-xs text-gray-300">{c.alertCount ?? c.occurrenceCount ?? 0}</td>
                      <td className="px-3 py-3 text-right text-xs text-gray-300">{c.rules ? Object.keys(c.rules).length : 0}</td>
                      <td className="px-3 py-3"><span className={clsx('text-xs font-medium px-2 py-0.5 rounded border', sev.className)}>{sev.label}</span></td>
                      <td className="px-3 py-3"><span className={clsx('inline-flex items-center gap-1 text-xs font-medium px-2 py-0.5 rounded border', sts.className)}><span className={clsx('w-1.5 h-1.5 rounded-full', sts.dot)} />{sts.label}</span></td>
                      <td className="px-3 py-3">
                        {creation ? <span className={clsx('inline-flex items-center gap-1 text-xs px-2 py-0.5 rounded border', creation.className)}><span className={clsx('w-1.5 h-1.5 rounded-full', creation.dot)} />{creation.label}</span> : <span className="text-xs text-gray-500">Unknown</span>}
                      </td>
                      <td className="px-3 py-3 text-xs text-gray-400 whitespace-nowrap">{format(new Date(c.createdAt), 'MMM dd, yyyy HH:mm')}</td>
                      <td className="px-3 py-3 text-xs text-gray-300 whitespace-nowrap">{format(new Date(c.updatedAt), 'MMM dd, yyyy HH:mm')}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#374151]/50 pt-3 pr-44 text-xs text-gray-500">
            <span>
              Showing {totalCases === 0 ? 0 : (page - 1) * pageSize + 1}–{Math.min(page * pageSize, totalCases)} of {totalCases.toLocaleString()}
            </span>
            <div className="flex items-center gap-2">
              <label htmlFor="cases-page-size">Per page</label>
              <select
                id="cases-page-size"
                value={pageSize}
                onChange={(event) => {
                  setPageSize(Number(event.target.value));
                  setPage(1);
                }}
                className="h-8 rounded-md border border-[#374151] bg-dark-60 px-2 text-xs text-gray-300"
              >
                {[10, 20, 50, 100].map((size) => <option key={size} value={size}>{size}</option>)}
              </select>
              <button type="button" aria-label="Previous page" disabled={page <= 1} onClick={() => setPage((current) => Math.max(1, current - 1))} className="rounded-md border border-[#374151] p-1.5 disabled:opacity-40">
                <ChevronLeft className="h-3.5 w-3.5" />
              </button>
              <span className="px-1">{page} / {pageCount}</span>
              <button type="button" aria-label="Next page" disabled={page >= pageCount} onClick={() => setPage((current) => Math.min(pageCount, current + 1))} className="rounded-md border border-[#374151] p-1.5 disabled:opacity-40">
                <ChevronRight className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        </div>
      )}
      {/* End Cases Tab */}
        </div>
      )}

      {/* Candidates Tab */}
      {activeTab === 'candidates' && (
        <CandidatesList onCreateCase={promoteCandidate} />
      )}

      {activeTab === 'merge' && (
        <MergeTab onApplied={() => { void mutateCases(); }} />
      )}
      {/* End Candidates Tab */}
    </div>
  );
}
