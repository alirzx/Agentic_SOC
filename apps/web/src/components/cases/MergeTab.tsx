'use client';

import { useMemo, useState } from 'react';
import useSWR from 'swr';
import { format } from 'date-fns';
import toast from 'react-hot-toast';
import {
  AlertTriangle,
  ArrowRight,
  BrainCircuit,
  Check,
  Clock3,
  ExternalLink,
  GitMerge,
  LoaderCircle,
  RefreshCw,
  Split,
  X,
} from 'lucide-react';
import { InfoTip } from '@/components/candidates/InfoTip';
import {
  caseMergeApi,
  type AssessmentJob,
  type MergeCandidate,
  type ScoreChanges,
} from '@/lib/caseMerge';
import { SplitDialog } from './SplitDialog';

interface MergeTabProps {
  onApplied?: () => void;
  initialCaseId?: string;
}

function caseLabel(candidate: MergeCandidate['left']): string {
  return candidate.case_number ?? candidate.id.slice(0, 8);
}

function caseHref(candidate: MergeCandidate['left']): string {
  return `/cases/${encodeURIComponent(candidate.case_number ?? candidate.id)}`;
}

function caseWindow(candidate: MergeCandidate['left']): string {
  if (!candidate.time_first || !candidate.time_last) return 'Time window unavailable';
  const first = new Date(candidate.time_first);
  const last = new Date(candidate.time_last);
  const firstLabel = format(first, 'MMM d, HH:mm');
  const lastLabel = format(last, first.toDateString() === last.toDateString() ? 'HH:mm' : 'MMM d, HH:mm');
  return `${firstLabel} to ${lastLabel}`;
}

function actionableScore(score: MergeCandidate['score']): number {
  return typeof score.actionable_total === 'number' ? score.actionable_total : score.total;
}

function scoreTone(score: number): string {
  if (score >= 70) return 'bg-emerald-400';
  if (score >= 45) return 'bg-amber-400';
  return 'bg-rose-400';
}

type ProjectedMetric = 'case_count' | 'purity' | 'cohesion';

const SCORE_HELP =
  'Evidence-fit score, not a probability. It combines shared entities (30%), time continuity (25%), TKG graph paths (20%), ATT&CK overlap (15%), shared rules (10%), and conflict penalties. Local-only mode has no graph-path contribution.';
const PROJECTED_HELP =
  'These values are hypothetical. They are recalculated as if the proposed operation were applied; they are not a measured post-operation result.';
const ESTIMATED_HELP =
  'The operation has not run. Values can change if case membership changes before you confirm.';
const METRIC_HELP: Record<ProjectedMetric, string> = {
  case_count:
    'Number of cases involved. For a merge, 2 to 1 means one fewer case; the source case remains as a reversible audit-visible tombstone.',
  purity:
    'Share of alerts in the largest rule-and-host cluster. Higher purity means the case is more focused on one behaviour. Values are percentages.',
  cohesion:
    'Average alert-pair relationship based on shared host, rule, and time proximity. Higher cohesion means the alerts fit together more strongly.',
};
const COLUMN_HELP = {
  before: 'The current state before the proposed operation.',
  after: 'The recalculated state if the proposed operation is applied to the same alerts.',
  delta: 'After minus before. Purity and cohesion deltas are percentage points; case count is the change in number of cases.',
};

function formatProjectedMetric(metric: ProjectedMetric, value: number | undefined): string {
  if (value === undefined || !Number.isFinite(value)) return '-';
  if (metric === 'case_count') return Number.isInteger(value) ? String(value) : value.toFixed(1);
  const percentage = Math.round(value * 1000) / 10;
  return `${Number.isInteger(percentage) ? percentage.toFixed(0) : percentage.toFixed(1)}%`;
}

function formatProjectedDelta(metric: ProjectedMetric, value: number | undefined): string {
  if (value === undefined || !Number.isFinite(value)) return '-';
  const normalized = metric === 'case_count' ? value : Math.round(value * 1000) / 10;
  const sign = normalized > 0 ? '+' : '';
  const number = Number.isInteger(normalized) ? normalized.toFixed(0) : normalized.toFixed(1);
  return metric === 'case_count' ? `${sign}${number}` : `${sign}${number} pts`;
}

function verdictLabel(verdict: MergeCandidate['verdict']): string {
  if (verdict === 'merge') return 'Merge suggested';
  if (verdict === 'hold') return 'Hold for review';
  if (verdict === 'reject') return 'Keep separate';
  return String(verdict).replaceAll('_', ' ');
}

const MERGE_STATUS_RANK: Record<string, number> = {
  investigating: 0,
  in_progress: 0,
  contained: 1,
  triaged: 2,
  pending: 2,
  new: 3,
  open: 3,
  resolved: 4,
};

function normalizeCaseStatus(status: string | undefined): string {
  const value = String(status || 'new').toLowerCase();
  if (value === 'pending') return 'triaged';
  if (value === 'open') return 'new';
  if (value === 'in_progress') return 'investigating';
  return value;
}

export function mergedCaseStatus(sourceStatus: string | undefined, targetStatus: string | undefined): string {
  const source = normalizeCaseStatus(sourceStatus);
  const target = normalizeCaseStatus(targetStatus);
  if (source === 'closed' && target === 'closed') return 'closed';
  if (source === 'closed') return target;
  if (target === 'closed') return source;
  return (MERGE_STATUS_RANK[source] ?? 3) < (MERGE_STATUS_RANK[target] ?? 3) ? source : target;
}

function formatCaseStatus(status: string): string {
  const normalized = normalizeCaseStatus(status);
  if (normalized === 'new') return 'Open';
  if (normalized === 'triaged') return 'Pending';
  if (normalized === 'investigating') return 'In progress';
  return normalized.charAt(0).toUpperCase() + normalized.slice(1);
}

function verdictHelp(verdict: MergeCandidate['verdict']): string {
  if (verdict === 'merge') {
    return 'The available evidence passes the merge recommendation threshold. It is still advisory and requires analyst confirmation.';
  }
  if (verdict === 'hold') {
    return 'The evidence is useful but incomplete or mixed. Inspect both cases, resolve conflicts, or run the TKG assessment before merging.';
  }
  if (verdict === 'reject') {
    return 'The evidence is below the merge threshold. Keeping the cases separate is safer unless the analyst finds a stronger direct link.';
  }
  return 'Advisory case-pair state. Review the evidence before taking action.';
}

function deltaTone(metric: ProjectedMetric, delta: number): string {
  if (metric === 'case_count' && delta < 0) return 'text-emerald-300';
  if (delta > 0) return 'text-emerald-300';
  if (delta < 0) return 'text-rose-300';
  return 'text-slate-500';
}

function AssessmentNotice({ job }: { job: AssessmentJob | undefined }) {
  if (!job) return null;
  if (job.state === 'queued' || job.state === 'running') {
    return (
      <div className="mt-2 border border-indigo-500/25 bg-indigo-500/5 px-3 py-2 text-xs text-indigo-200" role="status" aria-live="polite">
        Reading TKG: {job.stage}. Local evidence remains visible while the graph check runs.
      </div>
    );
  }
  if (job.state === 'failed') {
    return (
      <div className="mt-2 border border-rose-500/30 bg-rose-500/5 px-3 py-2 text-xs text-rose-200" role="alert">
        TKG assessment failed: {job.error || 'unknown error'}
      </div>
    );
  }
  const result = job.result;
  if (!result) return null;
  const status = result.assessment_status || String(result.data_quality.tkg_status || 'assessment_complete');
  const titleByStatus: Record<string, string> = {
    tkg_graph_evidence: 'TKG evidence found',
    tkg_partial: 'TKG evidence is partial',
    tkg_no_resolved_anchors: 'No selected alert resolved in TKG',
    tkg_graph_empty: 'TKG graph is empty',
    tkg_not_configured: 'TKG is not configured',
    tkg_unavailable: 'TKG is unavailable',
    tkg_not_requested: 'TKG skipped for control run',
  };
  const isSuccess = status === 'tkg_graph_evidence';
  const isControl = status === 'tkg_not_requested';
  const sampled = Number(result.data_quality.anchors_sampled ?? result.data_quality.alerts_sampled ?? 0);
  const resolved = Number(result.data_quality.anchors_resolved ?? result.data_quality.alerts_resolved ?? 0);
  const graphNodes = Number(result.data_quality.graph_nodes ?? 0);
  return (
    <div
      className={isSuccess
        ? 'mt-2 border border-emerald-500/30 bg-emerald-500/5 px-3 py-2 text-xs text-emerald-200'
        : isControl
          ? 'mt-2 border border-slate-700/70 bg-slate-900/50 px-3 py-2 text-xs text-slate-300'
          : 'mt-2 border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-amber-100'}
      role="status"
      aria-live="polite"
    >
      <p className="font-semibold">{titleByStatus[status] ?? 'TKG assessment complete'}</p>
      <p className="mt-1 leading-5 opacity-90">
        {result.assessment_message || String(result.data_quality.tkg_message || 'Assessment complete.')}
      </p>
      {status !== 'tkg_not_requested' && (
        <p className="mt-1 text-[10px] opacity-70">
          {resolved}/{sampled} anchors resolved · {graphNodes} graph node{graphNodes === 1 ? '' : 's'} · {result.graph_links.length} path check{result.graph_links.length === 1 ? '' : 's'}
        </p>
      )}
    </div>
  );
}

function ScoreDelta({ changes }: { changes: ScoreChanges }) {
  const metrics = [
    ['Case count', 'case_count'],
    ['Purity', 'purity'],
    ['Cohesion', 'cohesion'],
  ] as const;
  return (
    <section className="border-t border-slate-800/70 pt-3">
      <div className="mb-2 flex items-center justify-between text-xs">
        <InfoTip label={PROJECTED_HELP}>
          <span className="font-medium text-slate-300">Projected outcome</span>
        </InfoTip>
        <InfoTip label={ESTIMATED_HELP} align="right">
          <span className="rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-200">
            estimated
          </span>
        </InfoTip>
      </div>
      <div className="grid grid-cols-[minmax(0,1fr)_56px_56px_66px] gap-2 text-[11px]">
        <span className="text-slate-600">Metric</span>
        <InfoTip label={COLUMN_HELP.before} align="right" className="justify-self-end">
          <span className="text-slate-600">Before</span>
        </InfoTip>
        <InfoTip label={COLUMN_HELP.after} align="right" className="justify-self-end">
          <span className="text-slate-600">After</span>
        </InfoTip>
        <InfoTip label={COLUMN_HELP.delta} align="right" className="justify-self-end">
          <span className="text-slate-600">Delta</span>
        </InfoTip>
        {metrics.map(([label, key]) => {
          const before = changes.before[key];
          const after = changes.after[key];
          const delta = changes.delta[key] ?? 0;
          const meaning = METRIC_HELP[key];
          return (
            <div className="contents" key={key}>
              <InfoTip label={meaning}>
                <span className="min-w-0 border-t border-slate-800/60 py-1.5 text-slate-400">{label}</span>
              </InfoTip>
              <span
                className="border-t border-slate-800/60 py-1.5 text-right text-slate-300"
                title={`${label} before: ${formatProjectedMetric(key, before)}. ${meaning}`}
              >
                {formatProjectedMetric(key, before)}
              </span>
              <span
                className="border-t border-slate-800/60 py-1.5 text-right text-slate-300"
                title={`${label} after: ${formatProjectedMetric(key, after)}. ${meaning}`}
              >
                {formatProjectedMetric(key, after)}
              </span>
              <span
                className={`border-t border-slate-800/60 py-1.5 text-right ${deltaTone(key, delta)}`}
                title={`${label} delta: ${formatProjectedDelta(key, delta)} (after minus before).`}
              >
                {formatProjectedDelta(key, delta)}
              </span>
            </div>
          );
        })}
      </div>
    </section>
  );
}

export function MergeTab({ onApplied, initialCaseId }: MergeTabProps) {
  const [search, setSearch] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [assessmentJobId, setAssessmentJobId] = useState<string | null>(null);
  const [confirmMerge, setConfirmMerge] = useState(false);
  const [splitCaseId, setSplitCaseId] = useState<string | null>(null);
  const [reason, setReason] = useState('');
  const [applying, setApplying] = useState(false);
  const [includeClosed, setIncludeClosed] = useState(false);

  const { data, error, isLoading, mutate } = useSWR(
    ['case-merge-candidates', initialCaseId ?? 'all', includeClosed],
    () => caseMergeApi.candidates(initialCaseId, 50, 45, includeClosed),
  );

  const filtered = useMemo(() => {
    const items = data?.items ?? [];
    const needle = search.trim().toLowerCase();
    if (!needle) return items;
    return items.filter((item) => [
      item.left.case_number,
      item.left.title,
      item.right.case_number,
      item.right.title,
      ...item.shared_entities.map((entity) => entity.value),
    ].some((value) => String(value ?? '').toLowerCase().includes(needle)));
  }, [data?.items, search]);

  const reviewCandidates = filtered.slice(0, 3);
  const selected =
    reviewCandidates.find((item) => item.candidate_id === selectedId)
    ?? reviewCandidates[0]
    ?? null;
  const { data: assessmentJob } = useSWR(
    assessmentJobId ? ['case-merge-assessment', assessmentJobId] : null,
    () => caseMergeApi.assessmentJob(assessmentJobId as string),
    {
      refreshInterval: (latest) =>
        latest?.state === 'queued' || latest?.state === 'running' ? 1200 : 0,
    },
  );
  const assessed = selected
    && assessmentJob?.left_case_id === selected.left.id
    && assessmentJob?.right_case_id === selected.right.id
      ? assessmentJob.result ?? null
      : null;
  const displayed: MergeCandidate | null = selected && assessed
    ? { ...selected, ...assessed, left: selected.left, right: selected.right }
    : selected;
  const rationaleParagraphs = (displayed?.rationale ?? '')
    .split(/\n\s*\n/)
    .map((paragraph) => paragraph.trim())
    .filter(Boolean);

  const applyMerge = async () => {
    if (!selected || reason.trim().length < 3) return;
    setApplying(true);
    const toastId = toast.loading(`Merging “${selected.left.title}” into “${selected.right.title}”`);
    try {
      await caseMergeApi.merge(selected.left.id, {
        target_case_id: selected.right.id,
        expected_source_alerts: selected.left.distinct_alerts,
        expected_source_revision: selected.left.membership_revision,
        expected_target_alerts: selected.right.distinct_alerts,
        expected_target_revision: selected.right.membership_revision,
        reason: reason.trim(),
        method: assessed ? 'tkg_suggested' : 'manual',
        assessment: assessed ? assessed as unknown as Record<string, unknown> : undefined,
      });
      toast.success('Cases merged', { id: toastId });
      setConfirmMerge(false);
      setReason('');
      setAssessmentJobId(null);
      setSelectedId(null);
      await mutate();
      onApplied?.();
    } catch (cause) {
      toast.error(`Merge failed: ${(cause as Error).message}`, { id: toastId });
    } finally {
      setApplying(false);
    }
  };

  const dismiss = async () => {
    if (!selected) return;
    try {
      await caseMergeApi.dismiss(selected.left.id, selected.right.id);
      toast.success('Pair dismissed for 30 days');
      setSelectedId(null);
      await mutate();
    } catch (cause) {
      toast.error(`Could not dismiss pair: ${(cause as Error).message}`);
    }
  };

  if (isLoading) {
    return (
      <div className="flex h-64 items-center justify-center text-slate-500">
        <LoaderCircle className="h-5 w-5 animate-spin" />
        <span className="ml-2 text-sm">Loading case pairs</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="border-y border-rose-500/30 bg-rose-500/5 px-4 py-5 text-sm text-rose-200">
        Could not load merge candidates. {error instanceof Error ? error.message : 'Unknown API error'}
      </div>
    );
  }

  return (
    <div className="min-h-[520px] overflow-hidden border border-slate-800/80 bg-slate-950/20">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/70 px-3 py-2">
        <div className="flex min-w-0 flex-1 items-center gap-2">
          <GitMerge className="h-4 w-4 shrink-0 text-emerald-300" />
          <span className="text-sm font-semibold text-slate-200">Merge / Split queue</span>
          <span className="text-xs text-slate-600">{reviewCandidates.length} visible</span>
        </div>
        <div className="flex items-center gap-2">
          <label className="inline-flex h-8 items-center gap-2 rounded-md border border-slate-800 bg-slate-950/50 px-2.5 text-xs text-slate-400">
            <input
              type="checkbox"
              checked={includeClosed}
              onChange={(event) => setIncludeClosed(event.target.checked)}
              className="accent-emerald-500"
              aria-label="Include closed cases"
            />
            Include closed cases
          </label>
          <input
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="Search case, entity, or rule"
            className="h-8 w-56 rounded-md border border-slate-800 bg-slate-950/50 px-2.5 text-xs text-slate-200 outline-none placeholder:text-slate-600 focus:border-emerald-500/40"
          />
          <button
            type="button"
            onClick={() => void mutate()}
            className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-slate-800 text-slate-400 hover:border-slate-700 hover:text-slate-200"
            title="Refresh candidates"
          >
            <RefreshCw className="h-3.5 w-3.5" />
          </button>
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="flex h-80 flex-col items-center justify-center px-6 text-center">
          <Check className="h-7 w-7 text-emerald-400" />
          <p className="mt-3 text-sm font-medium text-slate-200">No case pairs need review</p>
          <p className="mt-1 max-w-sm text-xs text-slate-500">
            Adjust search or refresh after new evidence changes case membership.
          </p>
        </div>
      ) : (
        <div className="grid items-start grid-cols-1 xl:grid-cols-[minmax(0,1fr)_390px]">
          <div className="divide-y divide-slate-800/60 border-r border-slate-800/70 xl:max-h-[calc(100vh-260px)] xl:min-h-[470px] xl:overflow-y-auto [scrollbar-gutter:stable]">
            {reviewCandidates.map((item) => {
              const active = selected?.candidate_id === item.candidate_id;
              return (
                <button
                  type="button"
                  key={item.candidate_id}
                  aria-label={`Review ${item.left.title || caseLabel(item.left)} with ${item.right.title || caseLabel(item.right)}`}
                  onClick={() => {
                    setSelectedId(item.candidate_id);
                    setAssessmentJobId(null);
                    setReason('');
                  }}
                  className={active
                    ? 'w-full bg-emerald-500/5 px-3 py-3 text-left ring-1 ring-inset ring-emerald-500/25'
                    : 'w-full px-3 py-3 text-left hover:bg-slate-900/50'}
                >
                  <div className="flex items-start justify-between gap-4">
                    <div className="grid min-w-0 flex-1 grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] items-center gap-3">
                      <div className="min-w-0">
                        <span className="text-[10px] font-medium text-slate-600">Source case</span>
                        <p className="truncate text-sm font-semibold text-slate-100" title={item.left.title}>
                          {item.left.title || 'Untitled case'}
                        </p>
                        <p className="mt-0.5 truncate text-[11px] text-slate-500">
                          {caseLabel(item.left)} · {item.left.distinct_alerts} alerts · {item.left.severity} · {formatCaseStatus(item.left.status)}
                        </p>
                      </div>
                      <ArrowRight className="h-4 w-4 shrink-0 text-slate-600" />
                      <div className="min-w-0">
                        <span className="text-[10px] font-medium text-slate-600">Target case</span>
                        <p className="truncate text-sm font-semibold text-slate-100" title={item.right.title}>
                          {item.right.title || 'Untitled case'}
                        </p>
                        <p className="mt-0.5 truncate text-[11px] text-slate-500">
                          {caseLabel(item.right)} · {item.right.distinct_alerts} alerts · {item.right.severity} · {formatCaseStatus(item.right.status)}
                        </p>
                      </div>
                    </div>
                    <div className="flex w-24 shrink-0 flex-col items-end gap-1.5">
                      <div
                        className="flex items-baseline gap-1"
                        title={`${SCORE_HELP} Current value: ${Math.round(actionableScore(item.score))} out of 100.`}
                        aria-label={`Evidence fit ${Math.round(actionableScore(item.score))} out of 100`}
                      >
                        <span className="font-mono text-lg text-slate-200">{Math.round(actionableScore(item.score))}</span>
                        <span className="text-[10px] text-slate-600">/ 100</span>
                      </div>
                      <span className="text-[10px] text-slate-600">evidence fit</span>
                      <span className="text-[10px] font-medium text-amber-300" title={verdictHelp(item.verdict)}>
                        {verdictLabel(item.verdict)}
                      </span>
                      <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                        <div className={`h-full ${scoreTone(actionableScore(item.score))}`} style={{ width: `${Math.min(100, actionableScore(item.score))}%` }} />
                      </div>
                    </div>
                  </div>
                  <div className="mt-3 flex flex-wrap items-center gap-2 text-[11px]">
                    <span className="text-slate-500">{item.shared_entities.length} shared identities</span>
                    {item.shared_entities.slice(0, 3).map((entity) => (
                      <span key={`${entity.kind}:${entity.value}`} className="max-w-44 truncate rounded border border-slate-700/70 bg-slate-950/50 px-1.5 py-0.5 text-slate-400">
                        {entity.kind}:{entity.value}
                      </span>
                    ))}
                    {item.conflicts.length > 0 && (
                      <span className="inline-flex items-center gap-1 text-amber-300">
                        <AlertTriangle className="h-3 w-3" /> {item.conflicts.length} conflict
                      </span>
                    )}
                  </div>
                </button>
              );
            })}
          </div>

          {displayed && (
            <aside className="bg-slate-950/30 xl:sticky xl:top-4 xl:self-start xl:h-[calc(100vh-260px)] xl:min-h-[470px] xl:max-h-[760px] xl:overflow-y-auto [scrollbar-gutter:stable]">
              <div className="border-b border-slate-800/70 p-4">
                <div className="flex items-start justify-between gap-3">
                  <div className="min-w-0">
                    <p className="text-xs text-slate-500">Review pair</p>
                    <h3 className="mt-1 text-sm font-semibold text-slate-100">
                      <span className="block truncate" title={displayed.left.title}>{displayed.left.title || 'Untitled source case'}</span>
                      <span className="mt-0.5 block truncate text-xs font-normal text-slate-500" title={displayed.right.title}>
                        into {displayed.right.title || 'Untitled target case'}
                      </span>
                    </h3>
                  </div>
                  <div className="flex shrink-0 flex-col items-end gap-0.5 text-right">
                    <InfoTip label={`${SCORE_HELP} Current value: ${Math.round(actionableScore(displayed.score))} out of 100.`} align="right">
                      <span className="inline-flex items-baseline gap-1">
                        <span className="font-mono text-lg text-emerald-300">{Math.round(actionableScore(displayed.score))}</span>
                        <span className="text-[10px] text-slate-600">/ 100</span>
                      </span>
                    </InfoTip>
                    <span className="text-[10px] text-slate-600">evidence fit</span>
                    <InfoTip label={verdictHelp(displayed.verdict)} align="right">
                      <span className="text-[10px] font-medium text-amber-300">{verdictLabel(displayed.verdict)}</span>
                    </InfoTip>
                  </div>
                </div>
                <div className="mt-3 h-1.5 overflow-hidden rounded-full bg-slate-800">
                  <div className={`h-full ${scoreTone(actionableScore(displayed.score))}`} style={{ width: `${Math.min(100, actionableScore(displayed.score))}%` }} />
                </div>
              </div>

              <div className="grid grid-cols-1 divide-y divide-slate-800/70 border-b border-slate-800/70 text-xs sm:grid-cols-2 sm:divide-x sm:divide-y-0">
                {[displayed.left, displayed.right].map((card, index) => (
                  <div key={card.id} className="min-w-0 p-3">
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <p className="text-[10px] text-slate-600">{index === 0 ? 'Source case' : 'Target case'}</p>
                        <p className="mt-1 truncate font-medium text-slate-200" title={card.title}>{card.title || 'Untitled case'}</p>
                        <p className="mt-0.5 font-mono text-[10px] text-slate-500">{caseLabel(card)}</p>
                        <span className="mt-1 inline-flex rounded border border-slate-700/70 px-1.5 py-0.5 text-[10px] text-slate-300">
                          {formatCaseStatus(card.status)}
                        </span>
                      </div>
                      <a
                        href={caseHref(card)}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex h-7 shrink-0 items-center gap-1 rounded-md border border-slate-700/70 px-2 text-[10px] font-medium text-slate-300 hover:border-emerald-500/40 hover:text-emerald-200"
                        aria-label={`Open ${card.title || caseLabel(card)} in a new tab`}
                      >
                        Open case <ExternalLink className="h-3 w-3" />
                      </a>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-x-3 gap-y-1 text-[11px] text-slate-500">
                      <span>{card.distinct_alerts} alert{card.distinct_alerts === 1 ? '' : 's'}</span>
                      <span>{card.rules.length} rule{card.rules.length === 1 ? '' : 's'}</span>
                      <span className="capitalize">{card.severity}</span>
                      <span className="capitalize">{card.status.replaceAll('_', ' ')}</span>
                    </div>
                    <div className="mt-2 flex items-start gap-1.5 text-[10px] leading-4 text-slate-500">
                      <Clock3 className="mt-0.5 h-3 w-3 shrink-0" />
                      <span>{caseWindow(card)}</span>
                    </div>
                    <div className="mt-2 flex flex-wrap gap-1">
                      {card.rules.slice(0, 2).map((rule) => (
                        <span key={rule} className="max-w-full truncate rounded border border-slate-700/60 px-1.5 py-0.5 text-[10px] text-slate-400">{rule}</span>
                      ))}
                      {card.rules.length > 2 && <span className="text-[10px] text-slate-600">+{card.rules.length - 2} rules</span>}
                      {card.techniques.slice(0, 2).map((technique) => (
                        <span key={technique} className="rounded border border-orange-500/25 bg-orange-500/5 px-1.5 py-0.5 text-[10px] text-orange-300">{technique}</span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>

              <div className="border-b border-slate-800/70 bg-slate-950/45 p-3">
                {/* temporary disabled */}
                {/* <button
                  type="button"
                  disabled
                  title="TKG assessment is temporarily disabled until the TKG relation reliability plan is complete."
                  className="inline-flex h-8 w-full items-center justify-center gap-2 rounded-md border border-indigo-500/35 bg-indigo-500/10 text-xs font-semibold text-indigo-200 disabled:cursor-not-allowed disabled:opacity-50"
                >
                  <BrainCircuit className="h-3.5 w-3.5" /> Assess with TKG
                </button> */}
                <AssessmentNotice job={assessmentJob} />
                <div className="mt-2 grid grid-cols-[1fr_1fr_36px] gap-2">
                  <button
                    type="button"
                    onClick={() => setConfirmMerge(true)}
                    disabled={displayed.left.distinct_alerts === 0}
                    className="inline-flex h-8 items-center justify-center gap-1.5 rounded-md bg-emerald-500 px-3 text-xs font-semibold text-emerald-950 hover:bg-emerald-400 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-600"
                  >
                    <GitMerge className="h-3.5 w-3.5" /> Merge
                  </button>
                  <button
                    type="button"
                    onClick={() => setSplitCaseId(displayed.left.id)}
                    className="inline-flex h-8 items-center justify-center gap-1.5 rounded-md border border-amber-500/35 bg-amber-500/10 text-xs font-semibold text-amber-200 hover:bg-amber-500/15"
                  >
                    <Split className="h-3.5 w-3.5" /> Split instead
                  </button>
                  <button
                    type="button"
                    onClick={() => void dismiss()}
                    className="inline-flex h-8 w-9 items-center justify-center rounded-md border border-slate-800 text-slate-500 hover:border-rose-500/40 hover:text-rose-300"
                    title="Dismiss this pair for 30 days"
                    aria-label="Dismiss this pair for 30 days"
                  >
                    <X className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              <div className="space-y-4 p-4 pb-24 xl:pb-24">
                <section>
                  <h4 className="mb-2 text-xs font-medium text-slate-300">Shared evidence</h4>
                  <div className="flex flex-wrap gap-1.5">
                    {displayed.shared_entities.length === 0 ? (
                      <span className="text-xs text-slate-600">No shared entity</span>
                    ) : displayed.shared_entities.slice(0, 10).map((entity) => (
                      <span key={`${entity.kind}:${entity.value}`} className="inline-flex max-w-full items-center gap-1 rounded border border-slate-700/70 bg-slate-900/60 px-2 py-1 text-[10px] text-slate-300">
                        <span className="text-slate-500">{entity.kind}</span>
                        <span className="truncate">{entity.value}</span>
                        <span className="text-slate-600">{entity.alerts_left}+{entity.alerts_right}</span>
                      </span>
                    ))}
                  </div>
                </section>

                <section className="border-t border-slate-800/70 pt-3">
                  <h4 className="mb-2 text-xs font-medium text-slate-300">Score components</h4>
                  <dl className="grid grid-cols-2 gap-x-3 gap-y-1.5 text-[10px]">
                    <div className="flex items-center justify-between gap-2"><dt className="text-slate-500">Entity overlap</dt><dd className="font-mono text-slate-300">{Math.round((displayed.score.components.entity_overlap ?? 0) * 100)}%</dd></div>
                    <div className="flex items-center justify-between gap-2"><dt className="text-slate-500">Temporal</dt><dd className="font-mono text-slate-300">{Math.round((displayed.score.components.temporal_continuity ?? 0) * 100)}%</dd></div>
                    <div className="flex items-center justify-between gap-2"><dt className="text-slate-500">Graph path</dt><dd className="font-mono text-slate-300">{Math.round((displayed.score.components.graph_path ?? 0) * 100)}%</dd></div>
                    <div className="flex items-center justify-between gap-2"><dt className="text-slate-500">Technique</dt><dd className="font-mono text-slate-300">{Math.round((displayed.score.components.technique_continuity ?? 0) * 100)}%</dd></div>
                    <div className="flex items-center justify-between gap-2"><dt className="text-slate-500">Rule family</dt><dd className="font-mono text-slate-300">{Math.round((displayed.score.components.rule_family ?? 0) * 100)}%</dd></div>
                    <div className="flex items-center justify-between gap-2"><dt className="text-slate-500">Conflict penalty</dt><dd className="font-mono text-slate-300">{displayed.score.components.conflict_penalty ?? 0}</dd></div>
                  </dl>
                  <div className="mt-2 flex flex-wrap items-center gap-2 text-[10px] text-slate-600">
                    <span>Raw {Math.round(displayed.score.raw_total ?? displayed.score.total)}</span>
                    <span>Actionable {Math.round(actionableScore(displayed.score))}</span>
                    <span>Evidence {String(displayed.data_quality.evidence_mode ?? 'local')}</span>
                    {displayed.score.eligibility && <span>Gate {displayed.score.eligibility}</span>}
                  </div>
                </section>

                <section className="border-t border-slate-800/70 pt-3">
                  <div className="flex items-center gap-2 text-xs font-medium text-slate-300">
                    <BrainCircuit className="h-3.5 w-3.5 text-indigo-300" /> Why this pair
                  </div>
                  <div className="mt-3 space-y-3">
                    {rationaleParagraphs.map((paragraph, index) => (
                      <div key={`${index}:${paragraph.slice(0, 24)}`} className={index > 0 ? 'border-t border-slate-800/60 pt-3' : ''}>
                        <p className="mb-1 text-[10px] font-medium text-slate-500">
                          {index === 0 ? 'Why the cases match' : 'What changes after the action'}
                        </p>
                        <p className="text-xs leading-5 text-slate-400">{paragraph}</p>
                      </div>
                    ))}
                  </div>
                  <div className="mt-3 flex flex-wrap items-center gap-2 text-[10px] text-slate-600">
                    <span>Evidence: {String(displayed.data_quality.evidence_mode ?? 'local')}</span>
                    <span>{displayed.rationale_source === 'template' ? 'deterministic rationale' : displayed.rationale_source}</span>
                    {displayed.conflicts.map((conflict) => (
                      <span key={conflict.code} className="text-amber-300" title={conflict.detail}>{conflict.code}</span>
                    ))}
                  </div>
                </section>

                <ScoreDelta changes={displayed.score_changes} />

              </div>
            </aside>
          )}
        </div>
      )}

      {confirmMerge && displayed && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4">
          <div role="dialog" aria-modal="true" aria-labelledby="merge-confirm-title" className="w-full max-w-lg border border-slate-700 bg-slate-950 shadow-2xl">
            <div className="flex items-start justify-between border-b border-slate-800 p-4">
              <div>
                <h3 id="merge-confirm-title" className="text-sm font-semibold text-slate-100">Confirm merge</h3>
                <p className="mt-1 text-xs text-slate-300">
                  {displayed.left.title} <span className="text-slate-600">into</span> {displayed.right.title}
                </p>
                <p className="mt-1 text-[11px] text-slate-500">
                  {caseLabel(displayed.left)} → {caseLabel(displayed.right)} · {displayed.left.distinct_alerts} canonical alerts · reversible tombstone
                </p>
              </div>
              <button type="button" onClick={() => setConfirmMerge(false)} className="text-slate-500 hover:text-slate-200" aria-label="Close confirmation">
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="p-4">
              <div className="mb-4 rounded-md border border-slate-800 bg-slate-900/50 p-3">
                <p className="text-xs font-medium text-slate-300">Resulting status</p>
                <div className="mt-2 grid grid-cols-[1fr_auto_1fr] items-center gap-2 text-[11px]">
                  <div>
                    <span className="text-slate-500">Source</span>
                    <p className="mt-1 font-medium text-slate-200">{formatCaseStatus(displayed.left.status)}</p>
                  </div>
                  <span className="text-slate-600">→</span>
                  <div>
                    <span className="text-slate-500">Target after merge</span>
                    <p className="mt-1 font-medium text-emerald-300">
                      {formatCaseStatus(mergedCaseStatus(displayed.left.status, displayed.right.status))}
                    </p>
                  </div>
                </div>
              </div>
              <label className="text-xs font-medium text-slate-300" htmlFor="merge-reason">Audit reason</label>
              <textarea
                id="merge-reason"
                value={reason}
                onChange={(event) => setReason(event.target.value)}
                rows={4}
                placeholder="Why these cases represent one investigation"
                className="mt-2 w-full resize-none rounded-md border border-slate-800 bg-slate-900/60 px-3 py-2 text-sm text-slate-200 outline-none placeholder:text-slate-600 focus:border-emerald-500/40"
              />
              <div className="mt-4 flex justify-end gap-2">
                <button type="button" onClick={() => setConfirmMerge(false)} className="h-8 rounded-md border border-slate-700 px-3 text-xs text-slate-300">Cancel</button>
                <button type="button" onClick={() => void applyMerge()} disabled={applying || reason.trim().length < 3} className="inline-flex h-8 items-center gap-1.5 rounded-md bg-emerald-500 px-3 text-xs font-semibold text-emerald-950 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-600">
                  {applying ? <LoaderCircle className="h-3.5 w-3.5 animate-spin" /> : <GitMerge className="h-3.5 w-3.5" />}
                  Confirm merge
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {splitCaseId && (
        <SplitDialog
          caseId={splitCaseId}
          onClose={() => setSplitCaseId(null)}
          onApplied={() => {
            setSplitCaseId(null);
            void mutate();
            onApplied?.();
          }}
        />
      )}
    </div>
  );
}
