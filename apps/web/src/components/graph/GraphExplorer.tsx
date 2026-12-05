'use client';

import dynamic from 'next/dynamic';
import { useEffect, useMemo, useRef, useState } from 'react';
import useSWR, { SWRConfig } from 'swr';

import { useTenant } from '@/components/layout/TenantProvider';
import { ApiError, AUTH_SESSION_EVENT, AUTH_TOKEN_KEY } from '@/lib/api';
import {
  displayGraphName, graphEdgeKind, graphRead, type EntityInspector, type EntityMatches, type GraphBinding,
  type GraphEvidence, type GraphHistory, type GraphOntology, type GraphParams, type GraphProofStep,
  type KnowledgeEdge, type KnowledgeGraph, type KnowledgeNode,
} from '@/lib/tkgGraph';

const KnowledgeCanvas = dynamic(() => import('./KnowledgeCanvas').then(module => module.KnowledgeCanvas), { ssr: false });
const PAGE = 20;
const CONTROL = 'rounded-lg border border-border-subtle bg-surface px-3 py-2 text-sm';
const ACTION = 'rounded-lg border border-border-subtle px-3 py-1.5 text-sm disabled:opacity-50';
const EMPTY_GRAPH: KnowledgeGraph = { nodes: [], edges: [] };

type RequestGraph = <T>(route: string, params?: GraphParams, signal?: AbortSignal) => Promise<T>;
type EvidenceSelection = { kind: 'facts' | 'derived' | 'violations'; id: string; label: string };
type ProofResponse = { evidence?: GraphEvidence[]; proof?: { steps: GraphProofStep[] } | null; steps?: GraphProofStep[] | null };

const states: Record<string, string> = {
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
    ['binding_changed', 'binding_not_configured', 'binding_ambiguous', 'binding_selection_invalid',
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
  if (evidence.length === 0) return <p className="text-sm text-fg-muted">No linked evidence is available.</p>;
  return <ul className="space-y-2">{evidence.map((item, index) => (
    <li key={index} className="rounded border border-border-subtle p-2 text-sm">
      <p className="break-all font-medium">{item.filename} · v{item.doc_version}</p>
      {item.stale && <span className="text-fg-muted">Earlier document version </span>}
      {item.document_deleted && <span className="text-fg-muted">Document removed</span>}
      {item.quote && <blockquote className="mt-1 whitespace-pre-wrap break-words">{item.quote}</blockquote>}
    </li>
  ))}</ul>;
}

function ProofSteps({ steps }: { steps: GraphProofStep[] }) {
  return <ol className="space-y-2 border-l border-border-subtle pl-3">
    {steps.map(step => <li key={`${step.seq}:${step.fact_id}`} className="space-y-1">
      <p className="text-sm">{displayGraphName(step.subject)} → {step.predicate ?? 'Related'} → {displayGraphName(step.object)}</p>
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

  return <aside aria-label="Entity and evidence inspector" className="space-y-4 overflow-auto rounded-xl border border-border-subtle bg-surface p-4 xl:max-h-[48rem]">
    <h2 className="text-base font-semibold">Inspector</h2>
    {!entity && !selectedEdge && <p className="text-sm text-fg-muted">Select an entity or a relationship.</p>}
    {selectedEdge && <section aria-label="Selected relationship" className="space-y-2 text-sm">
      <h3 className="font-semibold">{selectedEdge.label ?? selectedEdge.predicate ?? 'Relationship'}</h3>
      <p>{graphEdgeKind(selectedEdge)}{selectedEdge.derived && selectedEdge.contested && !selectedEdge.blocked && ' · Derived'}</p>
      {selectedEdge.rule && <p className="text-fg-muted">Rule {selectedEdge.rule}</p>}
      {selectedEdge.said_as && <p className="break-words text-fg-muted">Source wording “{selectedEdge.said_as}”</p>}
      <p><button type="button" className="underline" onClick={() => onNode(selectedEdge.source)}>{nodeName(selectedEdge.source)}</button>
        {' → '}<button type="button" className="underline" onClick={() => onNode(selectedEdge.target)}>{nodeName(selectedEdge.target)}</button></p>
      {(selectedEdge.holds_from || selectedEdge.holds_to) && <p className="text-fg-muted">
        Effective {selectedEdge.holds_from ? new Date(selectedEdge.holds_from).toLocaleString() : 'from an unknown start'}
        {' to '}{selectedEdge.holds_to ? new Date(selectedEdge.holds_to).toLocaleString() : 'present'}
      </p>}
      {historical && <p className="text-fg-muted">Evidence and proof are available in the current graph.</p>}
    </section>}
    {detail.isLoading && <p role="status">Loading entity…</p>}
    {detail.error && <p role="alert" className="text-sm">{errorText(detail.error)}</p>}
    {data && <>
      <div>
        <h3 className="break-words text-lg font-semibold">{displayGraphName(data.entity.name)}</h3>
        <p className="text-sm text-fg-muted">{data.entity.type_label ?? 'Unclassified'} · Graph degree {data.entity.degree}</p>
        {data.entity.disambiguator && <p className="text-sm text-fg-muted">{data.entity.disambiguator}</p>}
        <details className="mt-2 text-xs text-fg-muted"><summary>Entity identifier</summary>{data.entity.id}</details>
      </div>
      {data.names.filter(name => displayGraphName(name.name) !== data.entity.name && displayGraphName(name.name) !== 'Unnamed entity').length > 0 &&
        <details className="text-sm"><summary>Recorded names</summary><ul className="mt-1 space-y-1">
          {data.names.filter(name => displayGraphName(name.name) !== data.entity.name && displayGraphName(name.name) !== 'Unnamed entity')
            .map(name => <li key={name.fact_id}>{name.name}</li>)}
        </ul></details>}
      {!!data.same_name?.length && <details className="text-sm"><summary>Other entities with this name</summary>
        <ul className="mt-1 space-y-1">{data.same_name.map(peer => <li key={peer.id}>
          <button type="button" className="text-left underline" onClick={() => onNode(peer.id)}>
            {displayGraphName(peer.name)} · {peer.disambiguator || peer.type_label || peer.id.slice(-8)}
          </button>
        </li>)}</ul>
      </details>}
      <details open className="text-sm">
        <summary className="font-medium">Asserted and open facts</summary>
        <ul className="mt-2 max-h-80 space-y-2 overflow-auto">
          {data.facts.filter(fact => validAt === null ||
            ((!fact.holds_from || Date.parse(fact.holds_from) <= validAt) &&
              (!fact.holds_to || Date.parse(fact.holds_to) > validAt))).map(fact => <li key={fact.id} className="border-b border-border-subtle pb-2">
            {fact.direction === 'out' ? '→' : '←'} {fact.predicate_label ?? fact.predicate_key ?? 'Related'}
            {fact.other_id ? <button type="button" className="ml-1 break-words text-left underline" onClick={() => onNode(fact.other_id!)}>
              {displayGraphName(fact.other_name)}</button> : <span className="ml-1 break-words">{displayFactValue(fact.object_value)}</span>}
            {(fact.holds_from || fact.holds_to) && <p className="text-xs text-fg-muted">
              Effective {fact.holds_from ? new Date(fact.holds_from).toLocaleString() : 'from an unknown start'}
              {' to '}{fact.holds_to ? new Date(fact.holds_to).toLocaleString() : 'present'}
            </p>}
            {!historical && fact.evidence_count > 0 && <button type="button" className="ml-2 underline"
              onClick={() => setProof({ kind: 'facts', id: fact.id, label: fact.predicate_label ?? 'Fact evidence' })}>
              {fact.evidence_count} source{fact.evidence_count > 1 ? 's' : ''}
            </button>}
          </li>)}
        </ul>
      </details>
      {!historical && data.derived.length > 0 && <details className="text-sm">
        <summary>Derived facts</summary>
        <ul className="mt-2 space-y-1">{data.derived.map(fact => <li key={fact.id}>
          <button type="button" className="text-left underline"
            onClick={() => setProof({ kind: 'derived', id: fact.id, label: fact.predicate ?? 'Derived proof' })}>
            {fact.predicate ?? 'Derived relation'} · {displayGraphName(fact.object)}
          </button>
        </li>)}</ul>
      </details>}
      {!historical && data.blocked.length > 0 && <details className="text-sm">
        <summary>Blocked derivations</summary>
        <ul className="mt-2 space-y-1">{data.blocked.map(fact => <li key={fact.violation_id}>
          <button type="button" className="text-left underline"
            onClick={() => setProof({ kind: 'violations', id: fact.violation_id, label: fact.predicate ?? 'Violation proof' })}>
            {fact.predicate ?? 'Blocked relation'} · {displayGraphName(fact.object)}
          </button>
        </li>)}</ul>
      </details>}
      {historical ? <p className="text-sm text-fg-muted">Evidence, proof and the full history are available in the current graph.</p> :
        <button type="button" className={ACTION} aria-expanded={historyOpen} onClick={() => setHistoryOpen(!historyOpen)}>Entity history</button>}
    </>}
    {historyOpen && <section aria-label="Recorded history" className="space-y-2 text-sm">
      {history.isLoading && <p role="status">Loading recorded history…</p>}
      {history.error && <p role="alert">{errorText(history.error)}</p>}
      {history.data?.events.length === 0 && <p>No recorded events.</p>}
      {history.data?.events.map((event, index) => <p key={`${event.fact_id}:${event.at}:${index}`}>
        <time dateTime={event.at}>{new Date(event.at).toLocaleString()}</time> · {event.kind.replaceAll('_', ' ')}
        {event.predicate_label && ` · ${event.predicate_label}`}
        {event.other_name && ` · ${displayGraphName(event.other_name)}`}
      </p>)}
      {!!history.data && history.data.total > PAGE && <div className="flex items-center gap-2">
        <button type="button" className={ACTION} disabled={!page} onClick={() => setPage(page - 1)}>Previous</button>
        <span>Page {page + 1}</span>
        <button type="button" className={ACTION} disabled={(page + 1) * PAGE >= history.data.total}
          onClick={() => setPage(page + 1)}>Next</button>
      </div>}
    </section>}
    {selectedProof && !historical && <section aria-label="Evidence and proof" className="space-y-2 border-t border-border-subtle pt-3">
      <h3 className="text-sm font-semibold">{selectedEdge ? (selectedProof.kind === 'facts' ? 'Evidence' : 'Proof') : selectedProof.label}</h3>
      {evidence.isLoading && <p role="status" className="text-sm">Loading evidence…</p>}
      {evidence.error && <p role="alert" className="text-sm">{errorText(evidence.error)}</p>}
      {evidenceRows && <EvidenceList evidence={evidenceRows} />}
      {steps && steps.length > 0 && <ProofSteps steps={steps} />}
      {evidence.data && !evidenceRows && !steps?.length && <p className="text-sm">No proof is available.</p>}
    </section>}
  </aside>;
}

function WorkspaceGraph({ workspace, workspaceName, binding, read }: {
  workspace: string; workspaceName: string; binding: GraphBinding; read: RequestGraph;
}) {
  const [entity, setEntity] = useState<string | null>(null);
  const [selectedEdgeId, setSelectedEdge] = useState<string | null>(null);
  const [hops, setHops] = useState(1);
  const [limit, setLimit] = useState(150);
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
  const displayed = useMemo(() => {
    const nodes = fullGraph.nodes.filter(node => !kind || node.type_key === kind || node.id === entity);
    const ids = new Set(nodes.map(node => node.id));
    return { ...fullGraph, nodes,
      edges: fullGraph.edges.filter(edge => (showDerived || !edge.derived) && (!contestedOnly || edge.contested || edge.blocked) &&
        (!relation || edge.predicate === relation) && ids.has(edge.source) && ids.has(edge.target)) };
  }, [fullGraph, entity, kind, relation, showDerived, contestedOnly]);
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
    const name = displayGraphName(node.name);
    return duplicateNames.has(name) || node.disambiguator
      ? `${name} · ${node.disambiguator || node.id.slice(-8)}`
      : name;
  };

  return <div className="space-y-4 [&_button:focus-visible]:outline [&_button:focus-visible]:outline-2 [&_summary:focus-visible]:outline [&_summary:focus-visible]:outline-2">
    <div className="flex flex-wrap items-end justify-between gap-3">
      <div><h1 className="text-2xl font-semibold">Graph Explorer</h1>
        <p className="text-sm font-medium">{workspaceName}</p>
        <p className="text-sm text-fg-muted">{binding.knowledge_base!.name} · {historical ? 'Historical snapshot' : 'Current graph'}</p></div>
      <button type="button" className={ACTION} disabled={snapshot.isValidating}
        onClick={() => { void snapshot.mutate(); }}>Refresh graph</button>
    </div>
    <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
      <div className="min-w-0 space-y-3">
        <form className="flex flex-wrap items-end gap-2 rounded-xl border border-border-subtle bg-surface p-3"
          onSubmit={event => {
            event.preventDefault();
            setTime({
              at: draftAt ? new Date(draftAt).toISOString() : undefined,
              asOf: draftAsOf ? new Date(draftAsOf).toISOString() : undefined,
            });
            setSearchPage(0);
            setSelectedEdge(null);
          }}>
          <label className="flex flex-col gap-1 text-xs">Valid time (local)
            <input aria-label="Valid time" type="datetime-local" value={draftAt} className={CONTROL}
              onChange={event => setDraftAt(event.target.value)} />
          </label>
          <label className="flex flex-col gap-1 text-xs">Knowledge time (local)
            <input aria-label="Knowledge time" type="datetime-local" value={draftAsOf} className={CONTROL}
              onChange={event => setDraftAsOf(event.target.value)} />
          </label>
          <button type="submit" className={ACTION}>Apply time</button>
          {historical && <button type="button" className={ACTION} onClick={() => {
            setDraftAt(''); setDraftAsOf(''); setTime({}); setSearchPage(0); setSelectedEdge(null);
          }}>Return to current graph</button>}
        </form>
        <div className="rounded-xl border border-border-subtle bg-surface p-3">
          <label className="block text-sm font-medium" htmlFor="graph-explorer-search">Search all entities</label>
          <input id="graph-explorer-search" type="search" className={`${CONTROL} mt-2 w-full`}
            placeholder="Search by name, address, title or identifier" maxLength={512} value={queryInput}
            onChange={event => setQueryInput(event.target.value)}
            onKeyDown={event => { if (event.key === 'Enter' && queryInput.trim() === query && search.data?.entities[0]) choose(search.data.entities[0].id); }} />
          {search.isLoading && <p role="status" className="mt-2 text-sm">Searching…</p>}
          {search.error && <p role="alert" className="mt-2 text-sm">{errorText(search.error)} <button type="button" className="underline" onClick={() => void search.mutate()}>Retry</button></p>}
          {search.data && query && <div className="mt-2 text-sm">
            <p className="text-fg-muted">{search.data.total ? `${search.data.total} matching entities` : 'No matching entities.'}</p>
            <ul className="max-h-60 overflow-auto">{search.data.entities.map(node => <li key={node.id}>
              <button type="button" className="w-full rounded px-2 py-1 text-left hover:bg-surface-raised" onClick={() => choose(node.id)}>
                {label(node)} <span className="text-fg-muted">· {node.type_label ?? 'Unclassified'}</span>
              </button>
            </li>)}</ul>
            {search.data.total > PAGE && <div className="flex items-center gap-2">
              <button type="button" className={ACTION} disabled={searchPage === 0} onClick={() => setSearchPage(searchPage - 1)}>Previous results</button>
              <span>Page {searchPage + 1}</span>
              <button type="button" className={ACTION} disabled={(searchPage + 1) * PAGE >= search.data.total} onClick={() => setSearchPage(searchPage + 1)}>Next results</button>
            </div>}
          </div>}
        </div>
        <div className="flex flex-wrap items-center gap-3 text-sm" role="group" aria-label="Visible graph filters">
          {entity ? <>
            <button type="button" className={ACTION} onClick={() => { setEntity(null); setSelectedEdge(null); }}>Back to overview</button>
            <label>Neighborhood <select aria-label="Neighborhood hops" className={CONTROL} value={hops} onChange={event => setHops(Number(event.target.value))}>
              <option value={1}>1 hop</option><option value={2}>2 hops</option>
            </select></label>
          </> : <label>Overview nodes <select className={CONTROL} value={limit} onChange={event => setLimit(Number(event.target.value))}>
            <option value={50}>50</option><option value={150}>150</option><option value={300}>300</option>
          </select></label>}
          <label>Entity type <select aria-label="Entity type" className={CONTROL} value={kind} onChange={event => setKind(event.target.value)}>
            <option value="">All types</option>
            {ontology.data?.entity_types.map(type => <option key={type.id} value={type.key}>{type.label}</option>)}
          </select></label>
          <label>Relation type <select aria-label="Relation type" className={CONTROL} value={relation} onChange={event => setRelation(event.target.value)}>
            <option value="">All relations</option>
            {ontology.data?.relation_types.map(type => <option key={type.id} value={type.key}>{type.label}</option>)}
            {[...new Set(fullGraph.edges.filter(edge => edge.inferred).flatMap(edge => edge.predicate ? [edge.predicate] : []))]
              .map(predicate => <option key={predicate} value={predicate}>{predicate}</option>)}
          </select></label>
          <label className="inline-flex items-center gap-2">
            <input type="checkbox" checked={showDerived} onChange={event => setShowDerived(event.target.checked)} /> Derived edges
          </label>
          <label className="inline-flex items-center gap-2">
            <input type="checkbox" checked={contestedOnly} onChange={event => setContestedOnly(event.target.checked)} /> Contested and blocked only
          </label>
          {(kind || relation || contestedOnly || !showDerived) && <button type="button" className={ACTION}
            onClick={() => { setKind(''); setRelation(''); setContestedOnly(false); setShowDerived(true); setRelationshipPage(0); }}>Reset filters</button>}
        </div>
        <div role="status" className="text-sm text-fg-muted">
          {snapshot.isValidating ? 'Refreshing graph…' : snapshot.data && `Last refreshed ${new Date(snapshot.data.receivedAt).toLocaleTimeString()}`}
          {snapshot.data && ` · ${displayed.nodes.length} visible nodes · ${displayed.edges.length} visible edges`}
          {fullGraph.total_nodes !== undefined && ` · KB totals ${fullGraph.total_nodes} nodes / ${fullGraph.total_edges} edges`}
          {entity && fullGraph.nodes.length === 300 && ' · Neighborhood limit reached'}
        </div>
        {snapshot.error && <p role="alert" className="rounded-lg border border-border-subtle p-3 text-sm">
          {errorText(snapshot.error)} {snapshot.data && 'Showing the last successful refresh.'}
        </p>}
        {snapshot.data && <>
          {displayed.nodes.length === 0 ? <p className="rounded-xl border border-border-subtle p-6 text-sm">No nodes match this view.</p> :
            <KnowledgeCanvas graph={displayed} selected={entity} selectedEdge={selectedEdge?.id ?? null}
              onNode={choose} onEdge={edge => setSelectedEdge(edge.id)} />}
          <p className="text-xs text-fg-muted">Visible graph filters affect this view. Search covers the full knowledge base.</p>
          <details className="rounded-lg border border-border-subtle p-3 text-sm">
            <summary>Graph legend</summary>
            <p className="mt-2 text-fg-muted">Arrows point from subject to object. Solid lines show ontology relations, dots show open predicates, and dashes show derived or contested relations. A T-shaped end marks a blocked claim. Circles and squares follow the knowledge base ontology.</p>
          </details>
          <details className="rounded-lg border border-border-subtle p-3 text-sm">
            <summary>Visible entities</summary>
            <ul className="mt-2 max-h-44 overflow-auto">{displayed.nodes.map(node => <li key={node.id}>
              <button type="button" className="py-1 text-left underline" onClick={() => choose(node.id)}>
                {displayGraphName(node.name)} · {node.type_label ?? 'Unclassified'}
              </button>
            </li>)}</ul>
          </details>
          <details className="rounded-lg border border-border-subtle p-3 text-sm">
            <summary>Visible relationships</summary>
            <ul className="mt-2 max-h-44 overflow-auto">{displayed.edges.slice(visibleRelationshipPage * 30, (visibleRelationshipPage + 1) * 30).map(edge => <li key={edge.id}>
              <button type="button" className="py-1 text-left underline" onClick={() => setSelectedEdge(edge.id)}>
                {edge.label ?? edge.predicate ?? 'Relationship'} · {graphEdgeKind(edge)}
              </button>
            </li>)}</ul>
            {lastRelationshipPage > 0 && <div className="mt-2 flex items-center gap-2">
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
        at={at} asOf={asOf} onNode={choose} graph={fullGraph} />
    </div>
  </div>;
}

function ScopedGraph({ workspace, workspaceName, binding, onAccessLost }: {
  workspace: string; workspaceName: string; binding: GraphBinding; onAccessLost: (error: unknown) => void;
}) {
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const read: RequestGraph = async <T,>(route: string, params: GraphParams = {}, signal?: AbortSignal) => {
    if (!controller.current || controller.current.signal.aborted) controller.current = new AbortController();
    const active = signal ? AbortSignal.any([signal, controller.current.signal]) : controller.current.signal;
    try {
      const result = await graphRead<T>(workspace, route, params, active, binding.binding_generation);
      active.throwIfAborted();
      return result;
    } catch (error) {
      if (!active.aborted && accessLost(error)) {
        onAccessLost(error);
        controller.current.abort();
      }
      throw error;
    }
  };
  return <WorkspaceGraph workspace={workspace} workspaceName={workspaceName} binding={binding} read={read} />;
}

const graphCache = {
  provider: () => new Map(),
  errorRetryCount: 1,
  shouldRetryOnError: (error: unknown) => !accessLost(error) && (!(error instanceof DOMException) || error.name !== 'AbortError'),
};

function BoundWorkspace({ workspace, workspaceName }: { workspace: string; workspaceName: string }) {
  const controller = useRef<AbortController | null>(null);
  const [blocked, setBlocked] = useState<unknown>(null);
  useEffect(() => () => controller.current?.abort(), []);
  const binding = useSWR(['tkg-binding', workspace], async () => {
    if (!controller.current || controller.current.signal.aborted) controller.current = new AbortController();
    const signal = controller.current.signal;
    const result = await graphRead<GraphBinding>(workspace, '/binding', {}, signal);
    signal.throwIfAborted();
    return result;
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
  return <section className="space-y-3">
    <h1 className="text-2xl font-semibold">Graph Explorer</h1>
    <p role={error ? 'alert' : 'status'} className="text-sm">
      {binding.isLoading ? 'Checking the workspace graph…' : error ? errorText(error) :
        (content?.workspace_id === workspace && states[content.state]) || 'The workspace graph is unavailable.'}
    </p>
    {!binding.isLoading && <button type="button" className={ACTION} disabled={binding.isValidating} onClick={() => void rebind()}>Retry</button>}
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
  if (!current) return <section className="space-y-2">
    <h1 className="text-2xl font-semibold">Graph Explorer</h1>
    <p role="status">{loading ? 'Loading workspace…' : 'Select a workspace to open its graph.'}</p>
  </section>;
  return <SWRConfig key={`${sessionGeneration}:${current.id}`} value={graphCache}>
    <BoundWorkspace workspace={current.id} workspaceName={current.name} />
  </SWRConfig>;
}
