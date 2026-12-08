'use client';

/**
 * Attack-chain surface inside the Case Correlation modal.
 *
 * Prefer the case `/attack-chain` reconstruction when a caseId is present;
 * otherwise (or when the API returns an empty chain) fall back to an ordered
 * walk of the correlation timeline so the analyst still sees start → next
 * steps. Cards emphasise the actor walk (user / IP → host → process), not
 * just the detection rule title. Clicking a node loads the full alert —
 * including llm_payload — into a side panel.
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

const ACTOR_CHIP: Record<string, string> = {
  user: 'border-violet-500/30 bg-violet-500/10 text-violet-200',
  ip: 'border-sky-500/30 bg-sky-500/10 text-sky-200',
  host: 'border-teal-500/30 bg-teal-500/10 text-teal-200',
  process: 'border-amber-500/30 bg-amber-500/10 text-amber-200',
  domain: 'border-fuchsia-500/30 bg-fuchsia-500/10 text-fuchsia-200',
};

export interface AttackActors {
  users: string[];
  ips: string[];
  hosts: string[];
  processes: string[];
  domains: string[];
}

export interface ActorStoryPart {
  kind: 'user' | 'ip' | 'host' | 'process' | 'domain';
  value: string;
}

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
  /** Immediate actors from the correlation observation (before alert fetch). */
  actors: AttackActors;
  source: 'api' | 'timeline';
}

export interface CorrelationAttackChainTabProps {
  caseId?: string | null;
  timeline: CandidateTimelineEvent[];
  observations: CandidateObservation[];
}

function emptyActors(): AttackActors {
  return { users: [], ips: [], hosts: [], processes: [], domains: [] };
}

function pushUnique(target: string[], value: unknown, max = 4): void {
  if (value === null || value === undefined) return;
  const raw = String(value).trim();
  if (!raw || raw === '0' || raw === '-' || raw === 'unknown') return;
  const key = raw.toLowerCase();
  if (target.some((item) => item.toLowerCase() === key)) return;
  if (target.length >= max) return;
  target.push(raw);
}

function looksLikeIp(value: string): boolean {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(value) || value.includes(':');
}

function basenamePath(value: string): string {
  const cleaned = value.replace(/\\/g, '/');
  const parts = cleaned.split('/');
  return parts[parts.length - 1] || value;
}

/** Actors from a correlation observation (hosts/users/ips/tokens). */
export function actorsFromObservation(
  obs?: CandidateObservation | null,
): AttackActors {
  const actors = emptyActors();
  if (!obs) return actors;
  for (const value of obs.users ?? []) pushUnique(actors.users, value);
  for (const value of obs.ips ?? []) pushUnique(actors.ips, value);
  for (const value of obs.hosts ?? []) pushUnique(actors.hosts, value);
  for (const value of obs.domains ?? []) pushUnique(actors.domains, value);
  for (const token of obs.tokens ?? []) {
    const kind = (token.kind || '').toLowerCase();
    const value = token.value;
    if (kind === 'user') pushUnique(actors.users, value);
    else if (kind === 'ip') pushUnique(actors.ips, value);
    else if (kind === 'host') pushUnique(actors.hosts, value);
    else if (kind === 'domain') pushUnique(actors.domains, value);
    else if (kind === 'process' || kind === 'process_name') {
      pushUnique(actors.processes, basenamePath(String(value)));
    }
    // process_guid alone is not analyst-friendly — skip unless no process name.
  }
  return actors;
}

/** Actors harvested from llm_payload / nested alert_fields (Splunk notables). */
export function actorsFromLlmPayload(
  payload: Record<string, unknown> | null | undefined,
): AttackActors {
  const actors = emptyActors();
  if (!payload || typeof payload !== 'object') return actors;

  const fields =
    payload.alert_fields && typeof payload.alert_fields === 'object'
      ? (payload.alert_fields as Record<string, unknown>)
      : {};

  const pick = (...keys: string[]) => {
    const out: unknown[] = [];
    for (const key of keys) {
      if (fields[key] !== undefined) out.push(fields[key]);
      if (payload[key] !== undefined) out.push(payload[key]);
    }
    return out;
  };

  for (const value of pick('user', 'username', 'src_user', 'dest_user', 'account', 'entity')) {
    const text = String(value ?? '').trim();
    if (!text) continue;
    if (looksLikeIp(text)) pushUnique(actors.ips, text);
    else if (text.includes('.') && !text.includes(' ') && text.includes('\\') === false) {
      // hostname-like entity values land as hosts
      pushUnique(actors.hosts, text);
    } else if (!/^\d+$/.test(text)) {
      pushUnique(actors.users, text);
    }
  }

  for (const value of pick(
    'src_ip',
    'dest_ip',
    'srcip',
    'dst_ip',
    'client_ip',
    'source_ip',
    'destination_ip',
  )) {
    pushUnique(actors.ips, value);
  }

  for (const value of pick('host', 'dest_host', 'src_host', 'hostname', 'dvc', 'dest', 'src', 'dst')) {
    const text = String(value ?? '').trim();
    if (!text) continue;
    if (looksLikeIp(text)) pushUnique(actors.ips, text);
    else pushUnique(actors.hosts, text);
  }

  for (const value of pick(
    'process_name',
    'process_exec',
    'OriginalFileName',
    'original_file_name',
    'ParentImage',
    'parent_process_name',
    'Image',
  )) {
    const text = String(value ?? '').trim();
    if (!text) continue;
    pushUnique(actors.processes, basenamePath(text));
  }

  // Registry / DLL load still imply an action — surface loaded_file when no process.
  if (actors.processes.length === 0) {
    for (const value of pick('loaded_file', 'ImageLoaded')) {
      const text = String(value ?? '').trim();
      if (!text) continue;
      pushUnique(actors.processes, basenamePath(text));
    }
  }

  for (const value of pick('domain', 'query', 'query_name', 'dest_dns')) {
    pushUnique(actors.domains, value);
  }

  return actors;
}

export function mergeActors(...parts: AttackActors[]): AttackActors {
  const merged = emptyActors();
  for (const part of parts) {
    for (const value of part.users) pushUnique(merged.users, value);
    for (const value of part.ips) pushUnique(merged.ips, value);
    for (const value of part.hosts) pushUnique(merged.hosts, value);
    for (const value of part.processes) pushUnique(merged.processes, value);
    for (const value of part.domains) pushUnique(merged.domains, value);
  }
  return merged;
}

/**
 * Ordered story chips: user → ip → host → process → domain.
 * Matches how analysts narrate “who hit what and ran what”.
 */
export function actorStoryParts(actors: AttackActors): ActorStoryPart[] {
  const parts: ActorStoryPart[] = [];
  for (const value of actors.users.slice(0, 2)) parts.push({ kind: 'user', value });
  for (const value of actors.ips.slice(0, 2)) parts.push({ kind: 'ip', value });
  for (const value of actors.hosts.slice(0, 2)) parts.push({ kind: 'host', value });
  for (const value of actors.processes.slice(0, 2)) parts.push({ kind: 'process', value });
  for (const value of actors.domains.slice(0, 1)) parts.push({ kind: 'domain', value });
  return parts;
}

export function formatActorStory(actors: AttackActors): string {
  return actorStoryParts(actors)
    .map((part) => `${part.kind} ${part.value}`)
    .join(' → ');
}

function shortRuleTitle(title: string): string {
  return title
    .replace(/^ESCU\s*-\s*/i, '')
    .replace(/\s*-\s*Rule$/i, '')
    .trim();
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
  const fromShared = emptyActors();
  for (const entity of link.sharedEntities ?? []) {
    const kind = (entity.kind || '').toLowerCase();
    if (kind === 'user') pushUnique(fromShared.users, entity.value);
    else if (kind === 'ip') pushUnique(fromShared.ips, entity.value);
    else if (kind === 'host') pushUnique(fromShared.hosts, entity.value);
    else if (kind === 'domain') pushUnique(fromShared.domains, entity.value);
    else if (kind === 'process' || kind === 'process_name') {
      pushUnique(fromShared.processes, basenamePath(entity.value));
    }
  }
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
    actors: fromShared,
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
      actors: actorsFromObservation(obs),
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
  const [payloadOpen, setPayloadOpen] = useState(true);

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
  const alertIdsKey = nodes.map((n) => n.alertId).join(',');

  // Prefetch every chain alert so cards can show user→host→process from
  // llm_payload without waiting for a click.
  const { data: alertMap } = useSWR<Record<string, Alert | null>>(
    alertIdsKey ? ['correlation:attack-chain:alerts', alertIdsKey] : null,
    async () => {
      const entries = await Promise.all(
        nodes.map(async (node) => {
          try {
            return [node.alertId, await alertsApi.get(node.alertId)] as const;
          } catch {
            return [node.alertId, null] as const;
          }
        }),
      );
      return Object.fromEntries(entries);
    },
    { revalidateOnFocus: false, shouldRetryOnError: false },
  );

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

  useEffect(() => {
    setPayloadOpen(true);
  }, [selectedId]);

  const enrichedNodes = useMemo(() => {
    return nodes.map((node) => {
      const alert = alertMap?.[node.alertId] ?? null;
      const fromPayload = actorsFromLlmPayload(
        (alert?.llmPayload as Record<string, unknown> | null | undefined) ?? null,
      );
      return {
        ...node,
        actors: mergeActors(node.actors, fromPayload),
      };
    });
  }, [nodes, alertMap]);

  const selected =
    enrichedNodes.find((n) => n.alertId === selectedId) ?? null;
  const alertDetail = selectedId ? alertMap?.[selectedId] ?? null : null;
  const alertLoading = Boolean(selectedId && alertMap === undefined);
  const selectedStory = selected ? actorStoryParts(selected.actors) : [];
  const llmPayloadText = alertDetail?.llmPayload
    ? JSON.stringify(alertDetail.llmPayload, null, 2)
    : '';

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
            {enrichedNodes.length} step{enrichedNodes.length === 1 ? '' : 's'} ·
            actor walk (user / IP → host → process)
            {usingFallback ? ' · ordered from correlation timeline' : ''}
            {confidencePct !== null ? ` · confidence ${confidencePct}%` : ''}
          </p>
        </div>
        {hasCaseId && (
          <WindowRow value={windowParam} onChange={setWindowParam} />
        )}
      </div>

      <div className="flex min-h-0 flex-1 flex-col lg:flex-row">
        <div className="min-h-0 min-w-0 flex-1 overflow-auto border-b border-[#374151]/60 p-5 lg:border-b-0 lg:border-r">
          <ol className="flex min-w-max items-stretch gap-0 pb-2">
            {enrichedNodes.map((node, index) => {
              const selectedNode = node.alertId === selectedId;
              const ring = SEVERITY_RING[node.severity] ?? SEVERITY_RING.info;
              const story = actorStoryParts(node.actors);
              const storyText = formatActorStory(node.actors);
              return (
                <li key={node.alertId} className="flex items-center">
                  <button
                    type="button"
                    onClick={() => setSelectedId(node.alertId)}
                    aria-pressed={selectedNode}
                    aria-label={
                      storyText
                        ? `Step ${node.step}: ${storyText}`
                        : `Step ${node.step}: ${node.title}`
                    }
                    className={clsx(
                      'relative flex w-[250px] flex-col rounded-xl border px-3 py-3 text-left transition-colors',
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
                      </div>
                    </div>

                    {story.length > 0 ? (
                      <div className="mt-2 flex flex-col gap-1">
                        {story.map((part, partIndex) => (
                          <div key={`${part.kind}-${part.value}`} className="flex items-center gap-1">
                            {partIndex > 0 && (
                              <span className="w-3 shrink-0 text-center text-[10px] text-gray-600">
                                ↓
                              </span>
                            )}
                            {partIndex === 0 && <span className="w-3 shrink-0" />}
                            <span
                              className={clsx(
                                'inline-flex max-w-full items-center gap-1 truncate rounded border px-1.5 py-0.5 text-[10px] font-medium',
                                ACTOR_CHIP[part.kind],
                              )}
                              title={`${part.kind}: ${part.value}`}
                            >
                              <span className="opacity-70">{part.kind}</span>
                              <span className="truncate font-mono">{part.value}</span>
                            </span>
                          </div>
                        ))}
                      </div>
                    ) : (
                      <p className="mt-2 line-clamp-2 text-xs font-medium text-gray-100">
                        {shortRuleTitle(node.title)}
                      </p>
                    )}

                    <p
                      className="mt-2 line-clamp-2 text-[10px] leading-snug text-gray-500"
                      title={node.title}
                    >
                      {shortRuleTitle(node.title)}
                    </p>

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
                  {index < enrichedNodes.length - 1 && (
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

        <aside className="flex w-full shrink-0 flex-col overflow-y-auto lg:w-[380px]">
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

                {selectedStory.length > 0 && (
                  <div className="mt-3 flex flex-wrap items-center gap-1.5">
                    {selectedStory.map((part, i) => (
                      <span key={`${part.kind}-${part.value}`} className="contents">
                        {i > 0 && (
                          <span className="text-[10px] text-gray-600">→</span>
                        )}
                        <span
                          className={clsx(
                            'inline-flex max-w-full items-center gap-1 truncate rounded border px-1.5 py-0.5 text-[10px]',
                            ACTOR_CHIP[part.kind],
                          )}
                        >
                          <span className="opacity-70">{part.kind}</span>
                          <span className="truncate font-mono">{part.value}</span>
                        </span>
                      </span>
                    ))}
                  </div>
                )}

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

              {!alertLoading && !alertDetail && (
                <p className="text-xs text-amber-400">
                  Could not load full alert detail. Chain metadata is still shown.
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

                  {alertDetail.llmPayload && (
                    <section>
                      <div className="flex items-center justify-between gap-2">
                        <h4 className="text-[10px] font-medium uppercase tracking-wide text-gray-500">
                          LLM Payload
                        </h4>
                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            onClick={() => {
                              void navigator.clipboard?.writeText(llmPayloadText);
                            }}
                            className="text-[10px] text-gray-400 hover:text-teal-300"
                          >
                            Copy
                          </button>
                          <button
                            type="button"
                            onClick={() => setPayloadOpen((open) => !open)}
                            className="text-[10px] text-gray-400 hover:text-gray-200"
                            aria-expanded={payloadOpen}
                          >
                            {payloadOpen ? 'Hide' : 'Show'}
                          </button>
                        </div>
                      </div>
                      {payloadOpen && (
                        <>
                          <AlertFieldsSummary
                            payload={alertDetail.llmPayload as Record<string, unknown>}
                          />
                          <pre className="mt-2 max-h-72 overflow-auto rounded-lg border border-[#374151]/60 bg-dark-80 p-2 font-mono text-[10px] leading-relaxed text-gray-300">
                            {llmPayloadText}
                          </pre>
                        </>
                      )}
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

function AlertFieldsSummary({
  payload,
}: {
  payload: Record<string, unknown>;
}) {
  const fields =
    payload.alert_fields && typeof payload.alert_fields === 'object'
      ? (payload.alert_fields as Record<string, unknown>)
      : null;
  if (!fields) return null;

  const preferred = [
    'user',
    'dest',
    'src',
    'src_ip',
    'dest_ip',
    'process_name',
    'process_exec',
    'Image',
    'parent_process_name',
    'ParentImage',
    'loaded_file',
    'registry_path',
    'registry_value_data',
    'action',
    'signature',
  ];
  const rows = preferred
    .filter((key) => fields[key] !== undefined && fields[key] !== null && fields[key] !== '')
    .map((key) => ({ key, value: String(fields[key]) }));

  if (!rows.length) return null;

  return (
    <dl className="mt-2 space-y-1 rounded-lg border border-[#374151]/50 bg-dark-70/50 px-2.5 py-2">
      {rows.map((row) => (
        <div key={row.key} className="flex gap-2 text-[11px]">
          <dt className="w-28 shrink-0 truncate font-mono text-gray-500">{row.key}</dt>
          <dd className="min-w-0 flex-1 break-all font-mono text-gray-200">{row.value}</dd>
        </div>
      ))}
    </dl>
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
