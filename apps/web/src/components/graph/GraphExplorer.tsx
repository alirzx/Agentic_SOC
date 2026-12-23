'use client';

import dynamic from 'next/dynamic';
import { useEffect, useMemo, useRef, useState } from 'react';
import useSWR, { SWRConfig } from 'swr';
import { CalendarClock, MousePointer2, Network, RefreshCw, Search, ScanSearch, SlidersHorizontal } from 'lucide-react';

import { Card, IconBadge } from '@/components/dashboard/ui';
import {
  GRAPH_ACTION as ACTION, GRAPH_CONTROL as CONTROL, GRAPH_DETAILS, GRAPH_ERROR,
  GRAPH_FIELD, GRAPH_INSET_DETAILS, GRAPH_LINK, GRAPH_NOTICE, GRAPH_PRIMARY_ACTION, GRAPH_ROW, GRAPH_TOGGLE,
} from './toolbarStyles';
import { useTenant } from '@/components/layout/TenantProvider';
import { GraphLegend, Swatch } from './GraphLegend';
import type { Layout } from './graphLayouts';
import { nodeLabel } from './graphVisuals';
import { useGraphRequestScope } from './useGraphRequestScope';
import { ApiError, AUTH_SESSION_EVENT, AUTH_TOKEN_KEY } from '@/lib/api';
import {
  displayGraphName, graphEdgeKind, graphRead, type EntityInspector, type EntityMatches, type GraphBinding,
  type GraphEvidence, type GraphHistory, type GraphOntology, type GraphParams, type GraphProofStep,
  type KnowledgeEdge, type KnowledgeGraph, type KnowledgeNode,
} from '@/lib/tkgGraph';

const KnowledgeCanvas = dynamic(() => import('./KnowledgeCanvas').then(module => module.KnowledgeCanvas), { ssr: false });
const PAGE = 20;
const EMPTY_GRAPH: KnowledgeGraph = { nodes: [], edges: [] };

type RequestGraph = <T>(route: string, params?: GraphParams, signal?: AbortSignal) => Promise<T>;
type EvidenceSelection = { kind: 'facts' | 'derived' | 'violations'; id: string; label: string };
type ProofResponse = { evidence?: GraphEvidence[]; proof?: { steps: GraphProofStep[] } | null; steps?: GraphProofStep[] | null };

const states: Record<string, string> = {
  provisioning_pending: 'Knowledge base provisioning is pending.',
  provisioning_provisioning: 'Your workspace knowledge base is being provisioned.',
  provisioning_retry_scheduled: 'Knowledge provisioning is temporarily unavailable. A retry is scheduled.',
  provisioning_failed: 'Knowledge provisioning failed. Contact an administrator.',
  provisioning_conflict: 'Knowledge base ownership requires administrator reconciliation.',
  provisioning_disabled: 'Knowledge access is disabled for this workspace.',
  binding_not_configured: 'No knowledge base is configured for this workspace.',
  binding_disabled: 'The graph binding is disabled for this workspace.',
  binding_changed: 'The workspace graph binding changed. Loading its current graph.',
  graph_disabled: 'Graph Explorer is disabled for this deployment.',
  binding_ambiguous: 'An administrator needs to select a knowledge base for this workspace.',
  reader_unavailable: 'The graph reader credential is unavailable. Contact an administrator.',
  reader_rejected: 'The graph service rejected its reader credential. Contact an administrator.',
  workspace_access_denied: 'Select a workspace where you have permission to read alerts.',
  graph_proofs_disabled: 'Evidence and proof are disabled for this deployment.',
  graph_resource_missing: 'This graph item is unavailable.',
  invalid_graph_query: 'Check the graph query and try again.',
  upstream_timeout: 'The graph service timed out.',
  upstream_rate_limited: 'The graph service is busy. Try again shortly.',
  graph_busy: 'The graph service is busy. Try again shortly.',
};

function gatewayCode(error: ApiError): string | undefined {
  try {
    const code = JSON.parse(error.body).detail?.code;
    return typeof code === 'string' ? code : undefined;
  } catch {
    return undefined;
  }
}

function accessLost(error: unknown) {
  if (!(error instanceof ApiError)) return false;
  const code = gatewayCode(error);
  return error.status === 401 || (error.status === 403 && code !== 'graph_proofs_disabled') ||
    ['provisioning_pending', 'provisioning_provisioning', 'provisioning_retry_scheduled', 'provisioning_failed', 'provisioning_conflict', 'provisioning_disabled',
      'binding_changed', 'binding_not_configured', 'binding_ambiguous', 'binding_selection_invalid',
      'binding_configuration_invalid', 'graph_configuration_invalid', 'reader_unavailable', 'reader_rejected',
      'upstream_scope_mismatch'].includes(code ?? '');
}

function errorText(error: unknown) {
  if (error instanceof ApiError) {
    const code = gatewayCode(error);
    if (code && states[code]) return states[code];
    if (error.status === 401) return 'Sign in to Agentic SOC to use Graph Explorer.';
    if (error.status === 403) return states.workspace_access_denied;
    if (error.status === 422) return states.invalid_graph_query;
  }
  return 'The graph service is unavailable. Try again.';
}

function displayFactValue(value: unknown): string {
  if (value == null) return '';
  if (typeof value !== 'object') return String(value);
  if ('value' in value && value.value != null && typeof value.value !== 'object') return String(value.value);
  return JSON.stringify(value);
}

function EvidenceList({ evidence }: { evidence: GraphEvidence[] }) {
  if (evidence.length === 0) return <p className="text-sm text-fg-muted">No evidence recorded.</p>;
  return <ul className="space-y-2">{evidence.map((item, index) => (
    <li key={index} className="rounded-xl border border-surface-border bg-surface-hover/50 p-3 text-sm">
      <p className="break-words font-gilroy-semibold text-fg-primary">{item.filename} · v{item.doc_version}</p>
      {item.stale && <span className="text-fg-muted">Earlier document version </span>}
      {item.document_deleted && <span className="text-fg-muted">Document removed</span>}
      {item.quote && <blockquote className="mt-2 whitespace-pre-wrap break-words border-l-2 border-teal-20/40 pl-3 leading-relaxed text-fg-secondary">{item.quote}</blockquote>}
    </li>
  ))}</ul>;
}

function ProofSteps({ steps }: { steps: GraphProofStep[] }) {
  return <ol className="space-y-3 border-l-2 border-teal-20/30 pl-3">
    {steps.map(step => <li key={`${step.seq}:${step.fact_id}`} className="space-y-1">
      <p className="break-words text-sm leading-relaxed text-fg-secondary">{displayGraphName(step.subject)} → {step.predicate ?? 'Related'} → {displayGraphName(step.object)}</p>
      {step.evidence.length > 0 && <EvidenceList evidence={step.evidence} />}
      {step.premises.length > 0 && <ProofSteps steps={step.premises} />}
    </li>)}
  </ol>;
}

function Inspector({ entity, selectedEdge, read, asOf, at, onNode, graph }: {
  entity: string | null;
  selectedEdge: KnowledgeEdge | null;
  read: RequestGraph;
  asOf?: string;
  at?: string;
  onNode: (id: string) => void;
  graph: KnowledgeGraph;
}) {
  const [historyOpen, setHistoryOpen] = useState(false);
  const [page, setPage] = useState(0);
  const [proof, setProof] = useState<EvidenceSelection | null>(null);
  const detail = useSWR(entity ? ['tkg-entity', entity, asOf] : null,
    () => read<EntityInspector>(`/entities/${entity}`, { as_of: asOf }));
  const historical = !!(at || asOf);
  const history = useSWR(entity && historyOpen && !historical ? ['tkg-history', entity, page] : null,
    () => read<GraphHistory>(`/entities/${entity}/history`, { page, per: PAGE }));
  const selectedProof = proof ?? (selectedEdge ? {
    kind: selectedEdge.blocked ? 'violations' as const : selectedEdge.derived ? 'derived' as const : 'facts' as const,
    id: selectedEdge.id,
    label: selectedEdge.label ?? selectedEdge.predicate ?? 'Relationship',
  } : null);
  const evidence = useSWR(selectedProof && !historical ? ['tkg-proof', selectedProof.kind, selectedProof.id] : null, () =>
    read<ProofResponse>(`/${selectedProof!.kind}/${selectedProof!.id}/${selectedProof!.kind === 'facts' ? 'evidence' : 'proof'}`));
  const evidenceRows = evidence.data?.evidence;
  const steps = evidence.data?.proof?.steps ?? evidence.data?.steps;
  const data = detail.error ? undefined : detail.data;
  const validAt = at ? Date.parse(at) : null;
  const nodeName = (id: string) => displayGraphName(graph.nodes.find(node => node.id === id)?.name);

  const peers = data?.entity.type_key === 'ip_address' && !at
    ? [...new Map(data.same_name?.filter(peer => peer.id !== entity).map(peer => [peer.id, peer])).values()].slice(0, 10)
    : [];
  return <aside aria-label="Entity and evidence inspector" className="min-w-0 self-start space-y-4 overflow-auto break-words rounded-2xl border border-surface-border bg-surface-card p-4 [overflow-wrap:anywhere] xl:sticky xl:top-24 xl:max-h-[calc(100vh-7rem)]">
    <div className="flex items-center gap-3">
      <IconBadge accent="blue"><ScanSearch className="h-4 w-4" strokeWidth={1.75} /></IconBadge>
      <h2 className="text-[17px] font-gilroy-semibold text-fg-primary">Inspector</h2>
    </div>
    {!entity && !selectedEdge && <div className="flex flex-col items-center gap-3 rounded-xl bg-surface-hover/60 px-4 py-8 text-center">
      <MousePointer2 aria-hidden="true" className="h-6 w-6 text-fg-muted" strokeWidth={1.5} />
      <p className="text-sm leading-relaxed text-fg-muted">Select an entity or a relationship.</p>
    </div>}
    {selectedEdge && <section aria-label="Selected relationship" className="space-y-2 rounded-xl border border-surface-border bg-surface-hover/50 p-3 text-sm">
      <h3 className="font-gilroy-semibold text-fg-primary">{selectedEdge.label ?? selectedEdge.predicate ?? 'Relationship'}</h3>
      <p>{graphEdgeKind(selectedEdge)}{selectedEdge.derived && selectedEdge.contested && !selectedEdge.blocked && ' · Derived'}</p>
      <details className={GRAPH_INSET_DETAILS}><summary>Relationship identifier</summary>
        <p>{selectedEdge.predicate}</p><p>{selectedEdge.id}</p>
      </details>
      {selectedEdge.rule && <p className="text-fg-muted">Rule {selectedEdge.rule}</p>}
      {selectedEdge.said_as && <p className="break-words text-fg-muted">Source wording “{selectedEdge.said_as}”</p>}
      <p><button type="button" className={GRAPH_LINK} onClick={() => onNode(selectedEdge.source)}>{nodeName(selectedEdge.source)}</button>
        {' → '}<button type="button" className={GRAPH_LINK} onClick={() => onNode(selectedEdge.target)}>{nodeName(selectedEdge.target)}</button></p>
      {(selectedEdge.holds_from || selectedEdge.holds_to) && <p className="text-fg-muted">
        Effective {selectedEdge.holds_from ? new Date(selectedEdge.holds_from).toLocaleString() : 'from an unknown start'}
        {' to '}{selectedEdge.holds_to ? new Date(selectedEdge.holds_to).toLocaleString() : 'present'}
      </p>}
      {historical && <p className="text-fg-muted">Evidence and proof are available in the current graph.</p>}
    </section>}
    {detail.isLoading && <p role="status" className={GRAPH_NOTICE}>Loading entity…</p>}
    {detail.error && <p role="alert" className={GRAPH_ERROR}>{errorText(detail.error)}</p>}
    {data && <>
      <div>
        <h3 className="break-words text-lg font-gilroy-semibold text-fg-primary">{displayGraphName(data.entity.name)}</h3>
        <p className="text-sm text-fg-muted"><Swatch typeKey={data.entity.type_key} marker={graph.nodes.find(n => n.id === entity) ?? data.entity} />{data.entity.type_label ?? 'Unclassified'} · Graph degree {data.entity.degree}</p>
        {data.entity.disambiguator && <p className="text-sm text-fg-muted">{data.entity.disambiguator}</p>}
        <details className={`${GRAPH_INSET_DETAILS} mt-3`}><summary>Entity identifier</summary><p className="mt-2 break-all font-mono text-xs text-fg-muted">{data.entity.id}</p></details>
      </div>
      {data.names.filter(name => displayGraphName(name.name) !== data.entity.name && displayGraphName(name.name) !== 'Unnamed entity').length > 0 &&
        <details className={GRAPH_INSET_DETAILS}><summary>Recorded names</summary><ul className="mt-3 space-y-2 text-fg-secondary">
          {data.names.filter(name => displayGraphName(name.name) !== data.entity.name && displayGraphName(name.name) !== 'Unnamed entity')
            .map(name => <li key={name.fact_id}>{name.name}</li>)}
        </ul></details>}
      {peers.length > 0 && <section aria-label="Related IP Observations" className="space-y-2 rounded-xl border border-dashed border-surface-border p-3 text-sm">
        <h3 className="font-gilroy-semibold">Related IP Observations</h3>
        <p>{displayGraphName(data.entity.name)} · {peers.length} related {peers.length === 1 ? 'observation' : 'observations'} returned</p>
        <p className="text-xs leading-5 text-fg-secondary">Matching IP values do not necessarily represent the same network identity.</p>
        <ul>{peers.map((peer, i) => <li key={peer.id}>
          <button type="button" className={GRAPH_ROW} onClick={() => onNode(peer.id)}>
            Explore observation {String.fromCharCode(65 + i)}
            <span className="block text-xs text-fg-muted">{peer.disambiguator || peer.type_label || 'IP'} · {peer.id.slice(-8)}</span>
          </button>
        </li>)}</ul>
      </section>}
      {data.entity.type_key !== 'ip_address' && !!data.same_name?.length && <details className={GRAPH_INSET_DETAILS}><summary>Other entities with this name</summary>
        <ul className="mt-1 space-y-1">{data.same_name.map(peer => <li key={peer.id}>
          <button type="button" className={GRAPH_ROW} onClick={() => onNode(peer.id)}>
            {displayGraphName(peer.name)} · {peer.disambiguator || peer.type_label || peer.id.slice(-8)}
          </button>
        </li>)}</ul>
      </details>}
      <details open className={GRAPH_INSET_DETAILS}>
        <summary>Asserted and open facts</summary>
        <ul className="mt-3 max-h-80 space-y-3 overflow-auto [overflow-wrap:anywhere]">
          {data.facts.filter(fact => validAt === null ||
            ((!fact.holds_from || Date.parse(fact.holds_from) <= validAt) &&
              (!fact.holds_to || Date.parse(fact.holds_to) > validAt))).map(fact => <li key={fact.id} className="border-b border-surface-border pb-3 last:border-0 last:pb-0">
            <p className="font-gilroy-semibold text-fg-primary">{fact.direction === 'out' ? 'Outgoing →' : 'Incoming ←'} {fact.predicate_label ?? fact.predicate_key ?? 'Related'}</p>
            {fact.other_id ? <button type="button" className={`${GRAPH_LINK} mt-1 break-words`} onClick={() => onNode(fact.other_id!)}>
              {displayGraphName(fact.other_name)}</button> : <p className="mt-1 whitespace-pre-wrap text-fg-secondary">{displayFactValue(fact.object_value)}</p>}
            {(fact.holds_from || fact.holds_to) && <p className="mt-2 text-xs leading-relaxed text-fg-muted">
              Effective {fact.holds_from ? new Date(fact.holds_from).toLocaleString() : 'from an unknown start'}
              {' to '}{fact.holds_to ? new Date(fact.holds_to).toLocaleString() : 'present'}
            </p>}
            {!historical && fact.evidence_count > 0 && <button type="button" className={`${GRAPH_LINK} mt-2 text-xs`}
              onClick={() => setProof({ kind: 'facts', id: fact.id, label: fact.predicate_label ?? 'Fact evidence' })}>
              {fact.evidence_count} source{fact.evidence_count > 1 ? 's' : ''}
            </button>}
          </li>)}
        </ul>
      </details>
      {!historical && data.derived.length > 0 && <details className={GRAPH_INSET_DETAILS}>
        <summary>Derived facts</summary>
        <ul className="mt-2 space-y-1">{data.derived.map(fact => <li key={fact.id}>
          <button type="button" className={GRAPH_ROW}
            onClick={() => setProof({ kind: 'derived', id: fact.id, label: fact.predicate ?? 'Derived proof' })}>
            {fact.predicate ?? 'Derived relation'} · {displayGraphName(fact.object)}
          </button>
        </li>)}</ul>
      </details>}
      {!historical && data.blocked.length > 0 && <details className={GRAPH_INSET_DETAILS}>
        <summary>Blocked derivations</summary>
        <ul className="mt-2 space-y-1">{data.blocked.map(fact => <li key={fact.violation_id}>
          <button type="button" className={GRAPH_ROW}
            onClick={() => setProof({ kind: 'violations', id: fact.violation_id, label: fact.predicate ?? 'Violation proof' })}>
            {fact.predicate ?? 'Blocked relation'} · {displayGraphName(fact.object)}
          </button>
        </li>)}</ul>
      </details>}
      {historical ? <p className="text-sm text-fg-muted">Evidence, proof and the full history are available in the current graph.</p> :
        <button type="button" className={ACTION} aria-expanded={historyOpen} onClick={() => setHistoryOpen(!historyOpen)}>Entity history</button>}
    </>}
    {historyOpen && <section aria-label="Recorded history" className="space-y-3 border-t border-surface-border pt-4 text-sm">
      {history.isLoading && <p role="status" className={GRAPH_NOTICE}>Loading recorded history…</p>}
      {history.error && <p role="alert" className={GRAPH_ERROR}>{errorText(history.error)}</p>}
      {history.data?.events.length === 0 && <p className={GRAPH_NOTICE}>No recorded events.</p>}
      {history.data?.events.map((event, index) => <p className="relative ml-1 border-l-2 border-teal-20/50 pb-2 pl-4 leading-relaxed text-fg-secondary before:absolute before:-left-[5px] before:top-1 before:size-2 before:rounded-full before:bg-teal-20" key={`${event.fact_id}:${event.at}:${index}`}>
        <time className="block text-xs tabular-nums text-fg-muted" dateTime={event.at}>{new Date(event.at).toLocaleString()}</time>{event.kind.replaceAll('_', ' ')}
        {event.predicate_label && ` · ${event.predicate_label}`}
        {event.other_name && ` · ${displayGraphName(event.other_name)}`}
      </p>)}
      {!!history.data && history.data.total > PAGE && <div className="flex flex-wrap items-center gap-2">
        <button type="button" className={ACTION} disabled={!page} onClick={() => setPage(page - 1)}>Previous</button>
        <span>Page {page + 1}</span>
        <button type="button" className={ACTION} disabled={(page + 1) * PAGE >= history.data.total}
          onClick={() => setPage(page + 1)}>Next</button>
      </div>}
    </section>}
    {selectedProof && !historical && <section aria-label="Evidence and proof" className="space-y-3 border-t border-surface-border pt-4">
      <h3 className="text-[17px] font-gilroy-semibold text-fg-primary">{selectedEdge ? (selectedProof.kind === 'facts' ? 'Evidence' : 'Proof') : selectedProof.label}</h3>
      {evidence.isLoading && <p role="status" className={GRAPH_NOTICE}>Loading evidence…</p>}
      {evidence.error && <p role="alert" className={GRAPH_ERROR}>{errorText(evidence.error)}</p>}
      {!evidence.error && evidenceRows && <>
        {evidenceRows.length > 0 && <p className="text-xs text-fg-muted">Evidence available · {evidenceRows.length} linked</p>}
        <EvidenceList evidence={evidenceRows} />
      </>}
      {!evidence.error && steps && steps.length > 0 && <ProofSteps steps={steps} />}
      {!evidence.error && evidence.data && !evidenceRows && !steps?.length && <p className={GRAPH_NOTICE}>No proof is available.</p>}
    </section>}
  </aside>;
}

function WorkspaceGraph({ workspace, workspaceName, binding, read }: {
  workspace: string; workspaceName: string; binding: GraphBinding; read: RequestGraph;
}) {
  const [entity, setEntity] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdge] = useState<string | null>(null);
  const [hops, setHops] = useState(1);
  const [layout, setLayout] = useState<Layout>('Force');
  const [limit, setLimit] = useState(150);
  const [filtersOpen, setFiltersOpen] = useState(true);
  const [kind, setKind] = useState('');
  const [relation, setRelation] = useState('');
  const [contestedOnly, setContestedOnly] = useState(false);
  const [showDerived, setShowDerived] = useState(true);
  const [queryInput, setQueryInput] = useState('');
  const [query, setQuery] = useState('');
  const [searchPage, setSearchPage] = useState(0);
  const [relationshipPage, setRelationshipPage] = useState(0);
  const activeSearch = useRef<AbortController | null>(null);
  const [draftAt, setDraftAt] = useState('');
  const [draftAsOf, setDraftAsOf] = useState('');
  const [{ at, asOf }, setTime] = useState<{ at?: string; asOf?: string }>({});
  const historical = !!(at || asOf);
  const kb = binding.knowledge_base!.id;

  useEffect(() => {
    const timer = window.setTimeout(() => {
      const next = queryInput.trim();
      if (!next) activeSearch.current?.abort();
      setQuery(next);
      setSearchPage(0);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [queryInput]);

  const graphKey = ['tkg-graph', workspace, kb, entity, hops, limit, at, asOf];
  const snapshot = useSWR(graphKey, () => read<KnowledgeGraph>(
    entity ? '/graph/neighborhood' : '/graph/overview',
    entity ? { entity, hops, at, as_of: asOf } : { limit, at, as_of: asOf },
  ).then(graph => ({ graph, receivedAt: Date.now() })), {
    refreshInterval: historical ? 0 : (binding.refresh_seconds ?? 20) * 1000,
    refreshWhenHidden: false,
    revalidateOnFocus: !historical,
    keepPreviousData: false,
    onSuccess: ({ graph }) => {
      setSelectedEdge(id => id && graph.edges.some(edge => edge.id === id) ? id : null);
      if (entity && !graph.nodes.some(node => node.id === entity)) setEntity(null);
    },
  });
  const ontology = useSWR(['tkg-ontology', workspace, kb], () => read<GraphOntology>('/ontology'));
  const search = useSWR(query ? ['tkg-search', workspace, kb, query, searchPage, asOf] : null, () => {
    activeSearch.current?.abort();
    const request = new AbortController();
    activeSearch.current = request;
    return read<EntityMatches>('/entities', { q: query, limit: PAGE, offset: searchPage * PAGE, as_of: asOf }, request.signal);
  }, { shouldRetryOnError: error => error?.name !== 'AbortError' });
  const choose = (node: string) => { setEntity(node); setSelectedEdge(null); };
  const fullGraph = snapshot.data?.graph ?? EMPTY_GRAPH;
  const types = useMemo(() => {
    const byKey = new Map(ontology.data?.entity_types.map(type => [type.key, type]));
    for (const n of fullGraph.nodes) {
      const key = n.type_key ?? '';
      if (!byKey.has(key)) byKey.set(key, {
        key, id: key, label: n.type_label || key || 'Unclassified', color: n.color, shape: n.shape,
      });
    }
    return byKey;
  }, [ontology.data, fullGraph]);
  const displayed = useMemo(() => {
    const nodes = fullGraph.nodes.filter(node => !kind || node.type_key === kind || node.id === entity).map(node => {
      const type = types.get(node.type_key ?? '');
      return { ...node, color: type?.color ?? node.color, shape: type?.shape ?? node.shape };
    });
    const ids = new Set(nodes.map(node => node.id));
    return { ...fullGraph, nodes,
      edges: fullGraph.edges.filter(edge => (showDerived || !edge.derived) && (!contestedOnly || edge.contested || edge.blocked) &&
        (!relation || edge.predicate === relation) && ids.has(edge.source) && ids.has(edge.target)) };
  }, [fullGraph, types, entity, kind, relation, showDerived, contestedOnly]);
  const selectedEdge = displayed.edges.find(edge => edge.id === selectedEdgeId) ?? null;
  const lastRelationshipPage = Math.max(0, Math.ceil(displayed.edges.length / 30) - 1);
  const visibleRelationshipPage = Math.min(relationshipPage, lastRelationshipPage);

  const duplicateNames = new Set<string>();
  const seenNames = new Set<string>();
  for (const match of search.data?.entities ?? []) {
    const name = displayGraphName(match.name);
    if (seenNames.has(name)) duplicateNames.add(name);
    seenNames.add(name);
  }
  const label = (node: KnowledgeNode) => {
    return nodeLabel(node, duplicateNames.has(displayGraphName(node.name)));
  };

  const activeFilters = [kind, relation, contestedOnly, !showDerived].filter(Boolean).length;
  const returnCurrent = () => {
    setDraftAt(''); setDraftAsOf(''); setTime({}); setSearchPage(0); setSelectedEdge(null);
  };
  return <div className="min-w-0 space-y-3 [overflow-wrap:anywhere] font-gilroy-medium text-fg-primary [&_summary]:cursor-pointer [&_summary]:rounded [&_summary]:font-gilroy-semibold [&_summary]:text-fg-primary [&_summary]:transition-colors [&_summary:hover]:text-fg-secondary [&_summary:focus-visible]:outline-none [&_summary:focus-visible]:ring-2 [&_summary:focus-visible]:ring-teal-20/50">
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0 space-y-1 break-words"><h1 className="text-[22px] leading-tight font-gilroy-semibold text-fg-primary">Graph Explorer</h1>
        <p className="inline text-sm text-fg-secondary">{workspaceName} · </p>
        <p className="inline text-sm text-fg-muted">{binding.knowledge_base!.name} · {historical ? 'Historical snapshot' : 'Current graph'}</p></div>
      <button type="button" className={ACTION} disabled={snapshot.isValidating}
        onClick={() => { void snapshot.mutate(); }}>
        <RefreshCw aria-hidden="true" className={`h-4 w-4 ${snapshot.isValidating ? 'motion-safe:animate-spin' : ''}`} strokeWidth={1.75} />
        Refresh graph</button>
    </div>
    <div className="grid min-w-0 items-start gap-3 xl:grid-cols-[15rem_minmax(0,1fr)_18rem] 2xl:grid-cols-[16rem_minmax(0,1fr)_20rem]">
      <div className="min-w-0 space-y-3">
        <section aria-labelledby="graph-controls-heading" className="overflow-hidden rounded-2xl border border-surface-border bg-surface-card">
          <div className="p-3">
            <div className="mb-2 flex items-center gap-2">
              <IconBadge accent="teal"><SlidersHorizontal className="h-4 w-4" strokeWidth={1.75} /></IconBadge>
              <div>
                <h2 id="graph-controls-heading" className="text-[17px] font-gilroy-semibold text-fg-primary">Explore the graph</h2>
                <p className="mt-0.5 text-xs text-fg-muted">Search the full KB. Filters apply to loaded nodes and edges.</p>
              </div>
            </div>
            <label className="block text-xs font-gilroy-medium text-fg-muted" htmlFor="graph-explorer-search">Search all entities</label>
            <div className="relative mt-2">
              <Search aria-hidden="true" className="pointer-events-none absolute left-4 top-1/2 h-[18px] w-[18px] -translate-y-1/2 text-fg-muted" strokeWidth={1.75} />
              <input id="graph-explorer-search" type="search" className={`${CONTROL} w-full pl-11 placeholder:text-fg-subtle`}
                placeholder="Name, IP or ID" maxLength={512} value={queryInput}
                onChange={event => setQueryInput(event.target.value)}
                onKeyDown={event => { if (event.key === 'Enter' && queryInput.trim() === query && search.data?.entities[0]) choose(search.data.entities[0].id); }} />
            </div>
            {search.isLoading && <p role="status" className={`${GRAPH_NOTICE} mt-3`}>Searching…</p>}
            {search.error && <p role="alert" className={`${GRAPH_ERROR} mt-3`}>{errorText(search.error)} <button type="button" className={GRAPH_LINK} onClick={() => void search.mutate()}>Retry</button></p>}
            {search.data && query && <div className="mt-2 text-sm">
              <p className="text-fg-muted">{search.data.total ? `${search.data.total} matching entities` : 'No matching entities.'}</p>
              <ul className="mt-3 max-h-60 space-y-1 overflow-auto break-words">{search.data.entities.map(node => <li key={node.id}>
                <button type="button" className={GRAPH_ROW} onClick={() => choose(node.id)}>
                  <Swatch typeKey={node.type_key} marker={types.get(node.type_key ?? '') ?? node} />{label(node)} <span className="text-fg-muted">· {node.type_label ?? 'Unclassified'}</span>
                </button>
              </li>)}</ul>
              {search.data.total > PAGE && <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-surface-border pt-3">
                <button type="button" className={ACTION} disabled={searchPage === 0} onClick={() => setSearchPage(searchPage - 1)}>Previous results</button>
                <span>Page {searchPage + 1}</span>
                <button type="button" className={ACTION} disabled={(searchPage + 1) * PAGE >= search.data.total} onClick={() => setSearchPage(searchPage + 1)}>Next results</button>
              </div>}
            </div>}
          </div>
          <button type="button" className="flex w-full items-center justify-between border-t border-surface-border p-3 text-sm font-gilroy-semibold focus-visible:outline-teal-20"
            aria-expanded={filtersOpen} aria-controls="loaded-filters" onClick={() => setFiltersOpen(!filtersOpen)}>
            Loaded graph filters{activeFilters > 0 && ` · ${activeFilters} active`}<span aria-hidden="true">{filtersOpen ? '−' : '+'}</span>
          </button>
          <div id="loaded-filters" hidden={!filtersOpen} className="flex flex-wrap items-end gap-2 px-3 pb-3" role="group" aria-label="Visible graph filters">
            {entity ? <>
              <button type="button" className={ACTION} onClick={() => { setEntity(null); setSelectedEdge(null); }}>Back to overview</button>
              <label className={GRAPH_FIELD}>Neighborhood <select aria-label="Neighborhood hops" className={CONTROL} value={hops} onChange={event => setHops(Number(event.target.value))}>
                <option value={1}>1 hop</option><option value={2}>2 hops</option>
              </select></label>
            </> : <label className={GRAPH_FIELD}>Overview nodes <select className={CONTROL} value={limit} onChange={event => setLimit(Number(event.target.value))}>
              {[50, 150, 300, 500, 750, 1000].map(n => <option key={n}>{n}</option>)}
            </select></label>}
            <label className={`${GRAPH_FIELD} flex-1 basis-40`}>Entity type <select aria-label="Entity type" className={CONTROL} value={kind} onChange={event => setKind(event.target.value)}>
              <option value="">All types</option>
              {[...types.values()].filter(type => type.key).map(type => <option key={type.key} value={type.key}>{type.label}</option>)}
            </select></label>
            <label className={`${GRAPH_FIELD} flex-1 basis-40`}>Relation type <select aria-label="Relation type" className={CONTROL} value={relation} onChange={event => setRelation(event.target.value)}>
              <option value="">All relations</option>
              {ontology.data?.relation_types.map(type => <option key={type.id} value={type.key}>{type.label}</option>)}
              {[...new Set(fullGraph.edges.filter(edge => edge.inferred).flatMap(edge => edge.predicate ? [edge.predicate] : []))]
                .map(predicate => <option key={predicate} value={predicate}>{predicate}</option>)}
            </select></label>
            <label className={GRAPH_TOGGLE}>
              <input type="checkbox" className="h-4 w-4 accent-teal-20 focus-visible:outline-teal-20" checked={showDerived} onChange={event => setShowDerived(event.target.checked)} /> Derived edges
            </label>
            <label className={GRAPH_TOGGLE}>
              <input type="checkbox" className="h-4 w-4 accent-teal-20 focus-visible:outline-teal-20" checked={contestedOnly} onChange={event => setContestedOnly(event.target.checked)} /> Contested and blocked only
            </label>
            {(kind || relation || contestedOnly || !showDerived) && <button type="button" className={ACTION}
              onClick={() => { setKind(''); setRelation(''); setContestedOnly(false); setShowDerived(true); setRelationshipPage(0); }}>Reset filters</button>}
          </div>
          <details className="border-t border-surface-border bg-surface-hover/30 p-3">
            <summary className="text-sm">
              <span className="ml-1 inline-flex flex-wrap items-center gap-1 align-middle">
                <CalendarClock aria-hidden="true" className="h-4 w-4 text-fg-muted" strokeWidth={1.75} />
                Graph timeline
                {historical && <span className="text-xs text-fg-secondary">Active</span>}
              </span>
            </summary>
            <p id="graph-timeline-help" className="mt-3 text-xs leading-relaxed text-fg-muted">
              Valid time shows when facts held. Knowledge time shows what had been recorded by then. Both use your local timezone.
            </p>
            <form className="flex flex-wrap items-end gap-3 pt-4" aria-label="Graph timeline"
              onSubmit={event => {
                event.preventDefault();
                setTime({
                  at: draftAt ? new Date(draftAt).toISOString() : undefined,
                  asOf: draftAsOf ? new Date(draftAsOf).toISOString() : undefined,
                });
                setSearchPage(0);
                setSelectedEdge(null);
              }}>
              <label className={`${GRAPH_FIELD} w-full sm:basis-52 sm:grow`}>Valid time (local)
                <input aria-label="Valid time" aria-describedby="graph-timeline-help" type="datetime-local" value={draftAt} className={`${CONTROL} w-full`}
                  onChange={event => setDraftAt(event.target.value)} />
              </label>
              <label className={`${GRAPH_FIELD} w-full sm:basis-52 sm:grow`}>Knowledge time (local)
                <input aria-label="Knowledge time" aria-describedby="graph-timeline-help" type="datetime-local" value={draftAsOf} className={`${CONTROL} w-full`}
                  onChange={event => setDraftAsOf(event.target.value)} />
              </label>
              <button type="submit" className={GRAPH_PRIMARY_ACTION}>Apply time</button>
            </form>
          </details>
        </section>
        <GraphLegend types={[...types.values()]} graph={displayed} kind={kind} select={setKind} />
      </div>
      <div className="min-w-0 space-y-3">
        {historical && <div className={GRAPH_NOTICE}>
          <p>Historical snapshot · Live refresh paused</p>
          {at && <p>Valid at {new Date(at).toLocaleString()}</p>}
          {asOf && <p>Recorded by {new Date(asOf).toLocaleString()}</p>}
          <button type="button" className={GRAPH_LINK} onClick={returnCurrent}>Return to current graph</button>
        </div>}
        <div role="status" className="rounded-2xl border border-surface-border bg-surface-card px-4 py-3 text-xs leading-relaxed text-fg-muted">
          {snapshot.isValidating ? 'Refreshing graph…' : snapshot.data && `Last refreshed ${new Date(snapshot.data.receivedAt).toLocaleTimeString()}`}
          {snapshot.data && ` · ${displayed.nodes.length} visible nodes · ${displayed.edges.length} visible edges`}
          {snapshot.data && ` · Loaded ${fullGraph.nodes.length} nodes / ${fullGraph.edges.length} edges`}
          {!entity && fullGraph.nodes.length === limit && ' · Overview limit reached'}
          {fullGraph.total_nodes !== undefined && ` · KB totals ${fullGraph.total_nodes} nodes / ${fullGraph.total_edges ?? "—"} edges`}
          {displayed.nodes.length >= 500 && ' · Large graph · Zoom in for detail'}
          {entity && fullGraph.nodes.length === 300 && ' · Neighborhood limit reached'}
        </div>
        {snapshot.error && <p role="alert" className={GRAPH_ERROR}>
          {errorText(snapshot.error)} {snapshot.data && 'Showing the last successful refresh.'}
        </p>}
        {snapshot.isLoading && <Card className="flex min-h-80 flex-col items-center justify-center gap-3 p-6">
          <RefreshCw aria-hidden="true" className="h-6 w-6 animate-spin text-teal-20 motion-reduce:animate-none" strokeWidth={1.5} />
          <p role="status" className="text-sm text-fg-muted">Loading graph…</p>
        </Card>}
        {snapshot.data && <>
          {displayed.nodes.length === 0 ? <Card className="flex min-h-80 flex-col items-center justify-center gap-3 p-6 text-center">
            <IconBadge accent="slate" size={48}><Network className="h-6 w-6" strokeWidth={1.5} /></IconBadge>
            <p className="text-sm text-fg-muted">No nodes match this view.</p>
          </Card> :
            <KnowledgeCanvas key={JSON.stringify(graphKey)} layout={layout} onLayout={setLayout} graph={displayed} selected={entity} selectedEdge={selectedEdge?.id ?? null}
              onNode={choose} onEdge={edge => setSelectedEdge(edge.id)} />}

          <details className={GRAPH_DETAILS}>
            <summary>Visible entities</summary>
            <ul className="mt-3 max-h-60 space-y-1 overflow-auto break-words">{displayed.nodes.map(node => <li key={node.id}>
              <button type="button" className={GRAPH_ROW} onClick={() => choose(node.id)}>
                <Swatch typeKey={node.type_key} marker={node} />{nodeLabel(node, true)} · {node.type_label ?? 'Unclassified'}
              </button>
            </li>)}</ul>
          </details>
          <details className={GRAPH_DETAILS}>
            <summary>Visible relationships</summary>
            <ul className="mt-3 max-h-60 space-y-1 overflow-auto break-words">{displayed.edges.slice(visibleRelationshipPage * 30, (visibleRelationshipPage + 1) * 30).map(edge => <li key={edge.id}>
              <button type="button" className={GRAPH_ROW} onClick={() => setSelectedEdge(edge.id)}>
                {edge.label ?? edge.predicate ?? 'Relationship'} · {graphEdgeKind(edge)}
              </button>
            </li>)}</ul>
            {lastRelationshipPage > 0 && <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-surface-border pt-3">
              <button type="button" className={ACTION} disabled={!visibleRelationshipPage}
                onClick={() => setRelationshipPage(visibleRelationshipPage - 1)}>Previous relationships</button>
              <span>Page {visibleRelationshipPage + 1} of {lastRelationshipPage + 1}</span>
              <button type="button" className={ACTION} disabled={visibleRelationshipPage === lastRelationshipPage}
                onClick={() => setRelationshipPage(visibleRelationshipPage + 1)}>Next relationships</button>
            </div>}
          </details>
        </>}
      </div>
      <Inspector key={`${entity}:${at}:${asOf}:${selectedEdge?.id}`} entity={entity} selectedEdge={selectedEdge} read={read}
        at={at} asOf={asOf} onNode={choose} graph={displayed} />
    </div>
  </div>;
}

function ScopedGraph({ workspace, workspaceName, binding, onAccessLost }: {
  workspace: string; workspaceName: string; binding: GraphBinding; onAccessLost: (error: unknown) => void;
}) {
  const scope = useGraphRequestScope();
  const read: RequestGraph = async <T,>(route: string, params: GraphParams = {}, signal?: AbortSignal) => {
    const active = signal ? AbortSignal.any([signal, scope.controller.signal]) : scope.controller.signal;
    try {
      const result = await graphRead<T>(workspace, route, params, active, binding.binding_generation);
      scope.assertActive();
      active.throwIfAborted();
      return result;
    } catch (error) {
      scope.assertActive();
      active.throwIfAborted();
      if (accessLost(error)) {
        onAccessLost(error);
        scope.controller.abort();
      }
      throw error;
    }
  };
  return <WorkspaceGraph workspace={workspace} workspaceName={workspaceName} binding={binding} read={read} />;
}

const graphCache = {
  provider: () => new Map(),
  errorRetryCount: 1,
  shouldRetryOnError: (error: unknown) => !accessLost(error) && !(error instanceof ApiError && gatewayCode(error) === 'graph_proofs_disabled') && (!(error instanceof DOMException) || error.name !== 'AbortError'),
};

function BoundWorkspace({ workspace, workspaceName }: { workspace: string; workspaceName: string }) {
  const scope = useGraphRequestScope();
  const [blocked, setBlocked] = useState<unknown>(null);
  const binding = useSWR(['tkg-binding', workspace], async () => {
    try {
      const result = await graphRead<GraphBinding>(workspace, '/binding', {}, scope.controller.signal);
      scope.assertActive();
      return result;
    } catch (error) {
      scope.assertActive();
      throw error;
    }
  }, { refreshInterval: 20000, refreshWhenHidden: false });
  const content = binding.data;
  const rebind = async () => {
    try {
      await binding.mutate();
      setBlocked(null);
    } catch {
      // SWR owns the binding error shown below.
    }
  };
  if (!blocked && !binding.error && content?.enabled && content.knowledge_base && content.workspace_id === workspace) {
    const scope = `${workspace}:${content.knowledge_base.id}:${content.binding_generation ?? ''}`;
    return <SWRConfig key={scope} value={graphCache}>
      <ScopedGraph workspace={workspace} workspaceName={workspaceName} binding={content} onAccessLost={error => {
        setBlocked(error);
        if (error instanceof ApiError && gatewayCode(error) === 'binding_changed') void rebind();
      }} />
    </SWRConfig>;
  }
  const error = binding.error || blocked;
  return <section className="space-y-5 font-gilroy-medium text-fg-primary">
    <h1 className="text-[22px] leading-tight font-gilroy-semibold">Graph Explorer</h1>
    <Card className="space-y-4 p-6">
      <IconBadge accent="slate" size={48}><Network className="h-6 w-6" strokeWidth={1.5} /></IconBadge>
      <p role={error ? 'alert' : 'status'} className={error ? GRAPH_ERROR : 'text-sm leading-relaxed text-fg-muted'}>
        {binding.isLoading ? 'Checking the workspace graph…' : error ? errorText(error) :
          (content?.workspace_id === workspace && states[content.state]) || 'The workspace graph is unavailable.'}
      </p>
      {!binding.isLoading && <button type="button" className={ACTION} disabled={binding.isValidating} onClick={() => void rebind()}>Retry</button>}
    </Card>
  </section>;
}

export function GraphExplorer() {
  const { current, loading } = useTenant();
  const [sessionGeneration, setSessionGeneration] = useState(0);
  useEffect(() => {
    const invalidate = () => setSessionGeneration(value => value + 1);
    const storage = (event: StorageEvent) => { if (!event.key || event.key === AUTH_TOKEN_KEY) invalidate(); };
    window.addEventListener(AUTH_SESSION_EVENT, invalidate);
    window.addEventListener('storage', storage);
    return () => {
      window.removeEventListener(AUTH_SESSION_EVENT, invalidate);
      window.removeEventListener('storage', storage);
    };
  }, []);
  if (!current) return <section className="space-y-5 font-gilroy-medium text-fg-primary">
    <h1 className="text-[22px] leading-tight font-gilroy-semibold">Graph Explorer</h1>
    <Card className="space-y-4 p-6">
      <IconBadge accent="slate" size={48}><Network className="h-6 w-6" strokeWidth={1.5} /></IconBadge>
      <p role="status" className="text-sm leading-relaxed text-fg-muted">{loading ? 'Loading workspace…' : 'Select a workspace to open its graph.'}</p>
    </Card>
  </section>;
  return <SWRConfig key={`${sessionGeneration}:${current.id}`} value={graphCache}>
    <BoundWorkspace workspace={current.id} workspaceName={current.name} />
  </SWRConfig>;
}
