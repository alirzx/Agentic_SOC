'use client';

/**
 * Attack-chain surface inside the Case Correlation modal.
 *
 * Prefer the case `/attack-chain` reconstruction when a caseId is present;
 * otherwise (or when the API returns an empty chain) fall back to an ordered
 * walk of the correlation timeline so the analyst still sees start → next
 * steps. Clicking a node loads the full alert into a side panel.
 */

import { clsx } from 'clsx';
import { format, formatDistanceToNow } from 'date-fns';
import { useEffect, useMemo, useState } from 'react';
import useSWR from 'swr';

import { AlertLink } from '@/components/candidates/AlertLink';
import type {
  CandidateObservation,
  CandidateTimelineEvent,
} from '@/hooks/useCaseCandidates';
import { assignAttackPathSteps } from '@/lib/attackPath';
import {
  alertsApi,
  casesApi,
  type Alert,
  type AttackChainLink,
  type AttackChainTimeline,
  type AttackChainWindow,
} from '@/lib/api';

const WINDOWS: ReadonlyArray<{ value: AttackChainWindow; label: string }> = [
  { value: '1h', label: '1h' },
  { value: '6h', label: '6h' },
  { value: '24h', label: '24h' },
  { value: '72h', label: '72h' },
  { value: '7d', label: '7d' },
  { value: '30d', label: '30d' },
];

const DEFAULT_WINDOW: AttackChainWindow = '24h';

const SEVERITY_RING: Record<string, string> = {
  critical: 'ring-red-500/60 bg-red-500/15 text-red-200',
  high: 'ring-orange-500/60 bg-orange-500/15 text-orange-200',
  medium: 'ring-amber-500/60 bg-amber-500/15 text-amber-200',
  low: 'ring-emerald-500/60 bg-emerald-500/15 text-emerald-200',
  info: 'ring-sky-500/60 bg-sky-500/15 text-sky-200',
};

const SEVERITY_DOT: Record<string, string> = {
  critical: 'bg-red-500',
  high: 'bg-orange-500',
  medium: 'bg-amber-500',
  low: 'bg-emerald-500',
  info: 'bg-sky-500',
};

export interface ChainNodeView {
  alertId: string;
  title: string;
  severity: string;
  eventTime: string | null;
  step: number;
  isSeed: boolean;
  dtSeconds: number;
  sharedEntities: Array<{ kind: string; value: string }>;
  mitreTechniques: string[];
  connectorType: string | null;
  score: number | null;
  distance: number | null;
  role?: string | null;
  observationKey?: string | null;
  source: 'api' | 'timeline';
}

export interface CorrelationAttackChainTabProps {
  caseId?: string | null;
  timeline: CandidateTimelineEvent[];
  observations: CandidateObservation[];
}

function safeFormat(iso: string | null | undefined, pattern: string): string {
  if (!iso) return '—';
  try {
    return format(new Date(iso), pattern);
  } catch {
    return iso;
  }
}

function dtLabel(isSeed: boolean, dtSeconds: number): string {
  if (isSeed) return 'start';
  if (dtSeconds <= 0) return `+${Math.max(1, Math.round(dtSeconds))}s`;
  const minutes = Math.round(dtSeconds / 60);
  if (minutes < 60) return `+${minutes}m`;
  return `+${(minutes / 60).toFixed(1)}h`;
}

function linkToNode(link: AttackChainLink, index: number): ChainNodeView {
  return {
    alertId: link.alertId,
    title: link.title || 'Untitled alert',
    severity: (link.severity || 'info').toLowerCase(),
    eventTime: link.eventTime ?? null,
    step: index + 1,
    isSeed: index === 0,
    dtSeconds: link.dtSeconds ?? 0,
    sharedEntities: link.sharedEntities ?? [],
    mitreTechniques: link.mitreTechniques ?? [],
    connectorType: link.connectorType ?? null,
    score: typeof link.score === 'number' ? link.score : null,
    distance: typeof link.distance === 'number' ? link.distance : null,
    source: 'api',
  };
}

/**
 * Build a start→next ordered chain from the correlation timeline when the
 * case attack-chain API is unavailable or empty.
 */
export function buildTimelineChain(
  timeline: CandidateTimelineEvent[],
  observations: CandidateObservation[],
): ChainNodeView[] {
  if (!timeline.length) return [];

  const steps = assignAttackPathSteps(observations, timeline);
  const obsByKey = new Map(observations.map((o) => [o.observation_key, o]));

  // Prefer observation step order when path steps exist; otherwise pure time.
  const ranked = [...timeline].sort((a, b) => {
    const sa =
      a.observation_key && steps.has(a.observation_key)
        ? steps.get(a.observation_key)!
        : Number.POSITIVE_INFINITY;
    const sb =
      b.observation_key && steps.has(b.observation_key)
        ? steps.get(b.observation_key)!
        : Number.POSITIVE_INFINITY;
    if (sa !== sb) return sa - sb;
    const ta = a.time ? Date.parse(a.time) : Number.POSITIVE_INFINITY;
    const tb = b.time ? Date.parse(b.time) : Number.POSITIVE_INFINITY;
    if (ta !== tb) return ta - tb;
    return a.alert_id.localeCompare(b.alert_id);
  });

  const seen = new Set<string>();
  const nodes: ChainNodeView[] = [];
  let previousMs: number | null = null;

  for (const event of ranked) {
    if (!event.alert_id || seen.has(event.alert_id)) continue;
    seen.add(event.alert_id);
    const at = event.time ? Date.parse(event.time) : NaN;
    const dtSeconds =
      previousMs !== null && Number.isFinite(at)
        ? Math.max(0, Math.round((at - previousMs) / 1000))
        : 0;
    if (Number.isFinite(at)) previousMs = at;

    const obs = event.observation_key
      ? obsByKey.get(event.observation_key)
      : undefined;
    const step = nodes.length + 1;

    nodes.push({
      alertId: event.alert_id,
      title: event.title || event.payload_title || 'Untitled alert',
      severity: (event.severity || 'info').toLowerCase(),
      eventTime: event.time ?? null,
      step,
      isSeed: step === 1,
      dtSeconds,
      sharedEntities: [],
      mitreTechniques: event.techniques ?? obs?.techniques ?? [],
      connectorType: null,
      score: null,
      distance: null,
      role: obs?.role ?? null,
      observationKey: event.observation_key ?? null,
      source: 'timeline',
    });
  }

  return nodes;
}

export function CorrelationAttackChainTab({
  caseId,
  timeline,
  observations,
}: CorrelationAttackChainTabProps) {
  const [windowParam, setWindowParam] = useState<AttackChainWindow>(DEFAULT_WINDOW);
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const hasCaseId = Boolean(caseId);
  const { data, error, isLoading } = useSWR<AttackChainTimeline | null>(
    hasCaseId ? ['correlation:attack-chain', caseId, windowParam] : null,
    () => casesApi.getAttackChain(caseId!, { window: windowParam }),
    { revalidateOnFocus: false, shouldRetryOnError: false },
  );

  const fallbackNodes = useMemo(
    () => buildTimelineChain(timeline, observations),
    [timeline, observations],
  );

  const apiNodes = useMemo(
    () => (data?.chain ?? []).map((link, index) => linkToNode(link, index)),
    [data],
  );

  const nodes = apiNodes.length > 0 ? apiNodes : fallbackNodes;
  const usingFallback = apiNodes.length === 0 && fallbackNodes.length > 0;

  // Auto-select the seed when the chain first appears / changes.
  useEffect(() => {
    if (!nodes.length) {
      setSelectedId(null);
      return;
    }
    setSelectedId((current) =>
      current && nodes.some((n) => n.alertId === current)
        ? current
        : nodes[0].alertId,
    );
  }, [nodes]);

  const selected = nodes.find((n) => n.alertId === selectedId) ?? null;

  const {
    data: alertDetail,
    error: alertError,
    isLoading: alertLoading,
  } = useSWR<Alert | null>(
    selectedId ? ['correlation:attack-chain:alert', selectedId] : null,
    () => alertsApi.get(selectedId!),
    { revalidateOnFocus: false, shouldRetryOnError: false },
  );

  if (hasCaseId && isLoading && nodes.length === 0) {
    return (
      <div className="flex h-full flex-col gap-3 p-6">
        <div className="h-6 w-48 animate-pulse rounded bg-dark-40" />
        <div className="h-36 w-full animate-pulse rounded-xl bg-dark-40" />
        <div className="h-48 w-full animate-pulse rounded-xl bg-dark-40" />
      </div>
    );
  }

  if (!nodes.length) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-3 p-8 text-center">
        {hasCaseId && (
          <WindowRow value={windowParam} onChange={setWindowParam} />
        )}
        <p className="text-sm font-medium text-gray-300">No attack chain yet</p>
        <p className="max-w-md text-xs text-gray-500">
          {hasCaseId
            ? `Link more alerts to this case or widen the ${windowParam} window so shared entities can form a chain.`
            : 'This correlation has no timed alerts to order into a chain.'}
        </p>
        {error && (
          <p className="text-[11px] text-amber-400/90">
            API chain unavailable
            {error instanceof Error ? `: ${error.message}` : ''}. Showing
            timeline order when possible.
          </p>
        )}
      </div>
    );
  }

  const confidencePct =
    data && apiNodes.length > 0 ? Math.round(data.confidence * 100) : null;

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#374151]/60 px-5 py-3">
        <div className="min-w-0">
          <p className="text-sm font-medium text-gray-200">Attack chain</p>
          <p className="text-[11px] text-gray-500">
            {nodes.length} step{nodes.length === 1 ? '' : 's'} · oldest → newest
            {usingFallback ? ' · ordered from correlation timeline' : ''}
            {confidencePct !== null ? ` · confidence ${confidencePct}%` : ''}
          </p>
        </div>
        {hasCaseId && (
          <WindowRow value={windowParam} onChange={setWindowParam} />
        )}
      </div>

      <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
        {/* Horizontal chain */}
        <div className="min-h-0 min-w-0 flex-1 overflow-auto border-b border-[#374151]/60 p-5 lg:border-b-0 lg:border-r">
          <ol className="flex min-w-max items-stretch gap-0 pb-2">
            {nodes.map((node, index) => {
              const selectedNode = node.alertId === selectedId;
              const ring =
                SEVERITY_RING[node.severity] ?? SEVERITY_RING.info;
              return (
                <li key={node.alertId} className="flex items-center">
                  <button
                    type="button"
                    onClick={() => setSelectedId(node.alertId)}
                    aria-pressed={selectedNode}
                    aria-label={`Step ${node.step}: ${node.title}`}
                    className={clsx(
                      'relative flex w-[220px] flex-col rounded-xl border px-3 py-3 text-left transition-colors',
                      selectedNode
                        ? 'border-brand-500/70 bg-brand-500/10 shadow-[0_0_0_1px_rgba(59,130,246,0.35)]'
                        : 'border-[#374151]/70 bg-dark-70 hover:border-gray-500/80 hover:bg-dark-60',
                    )}
                  >
                    <div className="flex items-center gap-2">
                      <span
                        className={clsx(
                          'inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-full text-xs font-semibold ring-2',
                          ring,
                          node.isSeed && 'ring-rose-400/80',
                        )}
                      >
                        {node.step}
                      </span>
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1">
                          {node.isSeed && (
                            <span className="rounded bg-rose-500/15 px-1.5 py-0.5 text-[9px] font-semibold uppercase tracking-wide text-rose-300 ring-1 ring-rose-500/30">
                              start
                            </span>
                          )}
                          <span className="text-[10px] font-mono text-gray-500">
                            {dtLabel(node.isSeed, node.dtSeconds)}
                          </span>
                        </div>
                        <p
                          className="mt-1 line-clamp-2 text-xs font-medium text-gray-100"
                          title={node.title}
                        >
                          {node.title}
                        </p>
                      </div>
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-1.5">
                      <span
                        className={clsx(
                          'inline-block h-1.5 w-1.5 rounded-full',
                          SEVERITY_DOT[node.severity] ?? 'bg-gray-500',
                        )}
                      />
                      <span className="text-[10px] capitalize text-gray-400">
                        {node.severity}
                      </span>
                      <span className="text-[10px] tabular-nums text-gray-500">
                        {safeFormat(node.eventTime, 'MMM d, HH:mm')}
                      </span>
                    </div>
                    {node.mitreTechniques.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1">
                        {node.mitreTechniques.slice(0, 3).map((tech) => (
                          <span
                            key={tech}
                            className="rounded bg-red-500/10 px-1 py-0.5 text-[9px] font-mono text-red-300 ring-1 ring-red-500/25"
                          >
                            {tech}
                          </span>
                        ))}
                      </div>
                    )}
                  </button>
                  {index < nodes.length - 1 && (
                    <div
                      className="mx-1 flex w-8 shrink-0 flex-col items-center justify-center"
                      aria-hidden
                    >
                      <span className="h-px w-full bg-gradient-to-r from-gray-600 to-gray-500" />
                      <span className="-mt-[5px] text-[10px] text-gray-500">›</span>
                    </div>
                  )}
                </li>
              );
            })}
          </ol>

          {selected && selected.sharedEntities.length > 0 && (
            <div className="mt-4 rounded-lg border border-[#374151]/60 bg-dark-70/60 px-3 py-2">
              <p className="text-[10px] font-medium uppercase tracking-wide text-gray-500">
                Bridge to previous step
              </p>
              <div className="mt-1.5 flex flex-wrap gap-1.5">
                {selected.sharedEntities.map((entity, i) => (
                  <span
                    key={`${entity.kind}-${entity.value}-${i}`}
                    className="inline-flex items-center gap-1 rounded bg-dark-40 px-1.5 py-0.5 font-mono text-[10px] text-gray-300"
                  >
                    <span className="text-gray-500">{entity.kind}</span>
                    {entity.value}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Alert detail pane */}
        <aside className="flex w-full shrink-0 flex-col overflow-y-auto lg:w-[360px]">
          {!selected ? (
            <div className="p-5 text-sm text-gray-500">
              Select a chain step to read the alert.
            </div>
          ) : (
            <div className="space-y-4 p-5">
              <div>
                <div className="flex items-center gap-2">
                  <span
                    className={clsx(
                      'inline-flex h-6 w-6 items-center justify-center rounded-full text-[11px] font-semibold ring-2',
                      SEVERITY_RING[selected.severity] ?? SEVERITY_RING.info,
                    )}
                  >
                    {selected.step}
                  </span>
                  <span className="text-[11px] uppercase tracking-wide text-gray-500">
                    {selected.isSeed ? 'Attack start' : `Step ${selected.step}`}
                  </span>
                </div>
                <div className="mt-2">
                  <AlertLink alertId={selected.alertId} title={selected.title} />
                </div>
                <p className="mt-1 text-[11px] text-gray-500">
                  {selected.eventTime
                    ? (() => {
                        try {
                          return `${format(new Date(selected.eventTime), 'MMM d, yyyy HH:mm:ss')} · ${formatDistanceToNow(new Date(selected.eventTime), { addSuffix: true })}`;
                        } catch {
                          return selected.eventTime;
                        }
                      })()
                    : 'Time unknown'}
                </p>
              </div>

              {alertLoading && (
                <div className="space-y-2">
                  <div className="h-4 w-3/4 animate-pulse rounded bg-dark-40" />
                  <div className="h-20 animate-pulse rounded bg-dark-40" />
                </div>
              )}

              {alertError && (
                <p className="text-xs text-amber-400">
                  Could not load full alert detail
                  {alertError instanceof Error ? `: ${alertError.message}` : ''}.
                  Chain metadata is still shown below.
                </p>
              )}

              {alertDetail && (
                <>
                  <MetaRow label="Severity" value={alertDetail.severity} />
                  <MetaRow label="Status" value={alertDetail.status} />
                  <MetaRow
                    label="Source"
                    value={
                      alertDetail.connectorName ||
                      alertDetail.connectorType ||
                      alertDetail.source ||
                      '—'
                    }
                  />
                  {typeof alertDetail.riskScore === 'number' && (
                    <MetaRow
                      label="Risk score"
                      value={String(alertDetail.riskScore)}
                    />
                  )}
                  {alertDetail.description && (
                    <section>
                      <h4 className="text-[10px] font-medium uppercase tracking-wide text-gray-500">
                        Description
                      </h4>
                      <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-gray-300">
                        {alertDetail.description}
                      </p>
                    </section>
                  )}
                  {alertDetail.narrative && (
                    <section>
                      <h4 className="text-[10px] font-medium uppercase tracking-wide text-gray-500">
                        Narrative
                      </h4>
                      <p className="mt-1 whitespace-pre-wrap text-xs leading-relaxed text-gray-300">
                        {alertDetail.narrative}
                      </p>
                    </section>
                  )}
                  {alertDetail.mitreAttack && alertDetail.mitreAttack.length > 0 && (
                    <section>
                      <h4 className="text-[10px] font-medium uppercase tracking-wide text-gray-500">
                        MITRE
                      </h4>
                      <div className="mt-1.5 flex flex-wrap gap-1">
                        {alertDetail.mitreAttack.map((m) => (
                          <span
                            key={`${m.techniqueId}-${m.tactic}`}
                            className="rounded border border-red-500/25 bg-red-500/10 px-1.5 py-0.5 text-[10px] font-mono text-red-300"
                          >
                            {m.techniqueId || m.technique}
                            {m.tactic ? ` · ${m.tactic}` : ''}
                          </span>
                        ))}
                      </div>
                    </section>
                  )}
                  {alertDetail.relatedEntities &&
                    alertDetail.relatedEntities.length > 0 && (
                      <section>
                        <h4 className="text-[10px] font-medium uppercase tracking-wide text-gray-500">
                          Related entities
                        </h4>
                        <ul className="mt-1.5 space-y-1">
                          {alertDetail.relatedEntities.slice(0, 12).map((entity, i) => (
                            <li
                              key={`${entity.type}-${entity.value}-${i}`}
                              className="font-mono text-[11px] text-gray-300"
                            >
                              <span className="text-gray-500">
                                {entity.type || entity.kind}
                              </span>{' '}
                              {entity.label || entity.value}
                            </li>
                          ))}
                        </ul>
                      </section>
                    )}
                  {alertDetail.recommendedActions &&
                    alertDetail.recommendedActions.length > 0 && (
                      <section>
                        <h4 className="text-[10px] font-medium uppercase tracking-wide text-gray-500">
                          Recommended actions
                        </h4>
                        <ul className="mt-1.5 list-disc space-y-1 pl-4 text-xs text-gray-300">
                          {alertDetail.recommendedActions.slice(0, 6).map((action, i) => (
                            <li key={i}>
                              <span className="text-gray-500">[{action.priority}]</span>{' '}
                              {action.action}
                            </li>
                          ))}
                        </ul>
                      </section>
                    )}
                </>
              )}

              {!alertDetail && !alertLoading && (
                <div className="space-y-2 text-xs text-gray-400">
                  <MetaRow label="Severity" value={selected.severity} />
                  {selected.role && <MetaRow label="Role" value={selected.role} />}
                  {selected.connectorType && (
                    <MetaRow label="Connector" value={selected.connectorType} />
                  )}
                  {selected.score !== null && (
                    <MetaRow label="Chain score" value={selected.score.toFixed(2)} />
                  )}
                  {selected.mitreTechniques.length > 0 && (
                    <div className="flex flex-wrap gap-1 pt-1">
                      {selected.mitreTechniques.map((tech) => (
                        <span
                          key={tech}
                          className="rounded border border-red-500/25 bg-red-500/10 px-1.5 py-0.5 text-[10px] font-mono text-red-300"
                        >
                          {tech}
                        </span>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}

function MetaRow({ label, value }: { label: string; value: string }) {
  return (
    <div className="flex items-baseline justify-between gap-3 text-xs">
      <span className="text-gray-500">{label}</span>
      <span className="truncate capitalize text-gray-200">{value}</span>
    </div>
  );
}

function WindowRow({
  value,
  onChange,
}: {
  value: AttackChainWindow;
  onChange: (next: AttackChainWindow) => void;
}) {
  return (
    <div className="flex items-center gap-1" role="group" aria-label="Attack chain window">
      {WINDOWS.map((w) => (
        <button
          key={w.value}
          type="button"
          onClick={() => onChange(w.value)}
          className={clsx(
            'rounded border px-2 py-0.5 text-[11px] transition-colors',
            value === w.value
              ? 'border-brand-500/50 bg-brand-500/15 text-gray-100'
              : 'border-[#374151] text-gray-400 hover:border-gray-500 hover:text-gray-200',
          )}
        >
          {w.label}
        </button>
      ))}
    </div>
  );
}
