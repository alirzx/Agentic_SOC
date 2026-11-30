'use client';

import { useState } from 'react';
import type { HistoricalFact, KnowledgeCoverage, KnowledgeRun } from '@/lib/tkgKnowledge';

const label = (value?: string | null) => value?.replace(/^tkg\./, '').replace(/_/g, ' ') ?? 'Unavailable';
const stamp = (value?: string | null) => value ? new Date(value).toLocaleString() : 'Unavailable';
const short = (value: string) => value.slice(0, 8);

const card = 'rounded-lg border border-slate-200 dark:border-slate-800 p-4 text-sm';
const quiet = 'text-xs text-slate-600 dark:text-slate-400';

export function KnowledgeCoverageView({ coverage, compact = false }: { coverage: KnowledgeCoverage; compact?: boolean }) {
  const counts = coverage.delivery_counts;
  const pending = counts.pending_materialization ?? 0;
  const waiting = (counts.not_submitted ?? 0) + (counts.submitting ?? 0);
  const healthy = coverage.enabled_bindings > 0;
  return (
    <section className={card} aria-label="Knowledge coverage">
      <h3 className="font-semibold">Knowledge coverage</h3>
      <p className={quiet}>{healthy ? `${coverage.covered_bindings} applicable of ${coverage.enabled_bindings} enabled bindings`
        : coverage.configured_bindings ? 'Workspace integration is disabled' : 'Workspace integration is not configured'}</p>
      <dl className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
        {(!compact ? [['Linked alerts', coverage.alerts], ['Eligible alerts', coverage.eligible_alerts]] : []).concat([
          ['Accepted receipts', coverage.accepted_receipts], ['Pending materialization', pending],
          ['Materialized', counts.bound ?? 0], ['Awaiting submission', waiting],
          ['Scheduled submission retry', counts.retry_scheduled ?? 0], ['Recoverable receipt failure', coverage.recoverable_receipts],
          ['Quarantined', counts.quarantined ?? 0],
          ...(coverage.missing_deliveries === undefined ? [] : [['Missing deliveries', coverage.missing_deliveries]]),
        ]).map(([term, value]) => (
          <div key={term}><dt className={quiet}>{term}</dt><dd className="font-medium tabular-nums">{value}</dd></div>
        ))}
      </dl>
      <p className={`mt-3 ${quiet}`}>Last delivery update {stamp(coverage.last_updated)}</p>
      <p className={quiet}>Last bound delivery update {stamp(coverage.last_bound_delivery_updated_at ?? coverage.last_materialized)}</p>
      {coverage.derived_delivery_counts && Object.keys(coverage.derived_delivery_counts).length > 0 && (
        <dl className="flex flex-wrap gap-3" aria-label={compact ? 'Triage decision deliveries' : 'Latest Case revision deliveries'}>
          {Object.entries(coverage.derived_delivery_counts).map(([state, count]) => (
            <div key={state}><dt className={quiet}>{label(state)}</dt><dd>{count}</dd></div>
          ))}
        </dl>
      )}
      {!!Object.keys(coverage.derived_diagnostics ?? {}).length && <details className="mt-2">
        <summary>Derived delivery diagnostics</summary>
        {Object.entries(coverage.derived_diagnostics ?? {}).map(([kind, states]) => (
          <dl key={kind} className="flex flex-wrap gap-3" aria-label={label(kind)}>
            {Object.entries(states).map(([state, count]) => (
              <div key={state}><dt className={quiet}>{label(state)}</dt><dd>{count}</dd></div>
            ))}
          </dl>
        ))}
      </details>}
      {!!Object.keys(coverage.case_revision_counts ?? {}).length && <dl className="mt-2 flex flex-wrap gap-3" aria-label="Case revisions by binding">
        {Object.entries(coverage.case_revision_counts ?? {}).map(([state, count]) => (
          <div key={state}><dt className={quiet}>{label(state)}</dt><dd>{count}</dd></div>
        ))}
      </dl>}
      {!!coverage.unrouted_case_alerts && <p className={quiet}>{coverage.unrouted_case_alerts} linked Alerts outside derived routing</p>}
      {!!coverage.pipeline?.length && <details><summary>Delivery pipeline</summary>
        <p className={quiet}>Eligible alert → Outbox → Submission → Accepted receipt → Materialization → Bound knowledge</p>
        <div className="overflow-x-auto"><table className="w-full text-left text-xs">
          <caption>Up to 50 current alert and binding pairs</caption>
          <thead><tr>{['Alert', 'Binding', 'State', 'Attempts', 'Receipt', 'Created', 'Updated', 'Error'].map(h => <th key={h}>{h}</th>)}</tr></thead>
          <tbody>{coverage.pipeline.map(row => <tr key={row.alert_id + row.binding_id}>
            <td title={row.alert_id}>{short(row.alert_id)}</td><td title={row.binding_id}>{short(row.binding_id)}</td>
            <td>{label(row.state)}</td><td>{row.attempts ?? '—'}</td><td>{label(row.receipt_status)}</td>
            <td>{stamp(row.created_at)}</td><td>{stamp(row.updated_at)}</td><td>{row.error_code ? label(row.error_code) : '—'}</td>
          </tr>)}</tbody>
        </table></div>
      </details>}
    </section>
  );
}

function Relationship({ fact, expanded }: { fact: HistoricalFact; expanded?: boolean }) {
  const pair = fact.direction === 'in' ? [fact.other_id, fact.root_id] : [fact.root_id, fact.other_id];
  const relationship = pair[0] && pair[1] && fact.direction;
  return (
    <details open={expanded} className="rounded border border-slate-200 px-3 py-2 dark:border-slate-800">
      <summary>
        {relationship ? <><code title={pair[0]!}>{short(pair[0]!)}</code> → {label(fact.predicate_key)} → <code title={pair[1]!}>{short(pair[1]!)}</code></> : label(fact.predicate_key)}
        {fact.other_type ? ` · ${label(fact.other_type)}` : ''}
        {fact.contested ? ' · Conflicting evidence' : fact.stale ? ' · Stale evidence' : fact.inferred ? ' · Inferred fact' : fact.sources.length ? ' · Observed fact' : ' · Fact without a retained source'}
      </summary>
      <dl className={`mt-2 grid grid-cols-2 gap-1 ${quiet}`}>
        <dt>Valid from</dt><dd>{fact.valid_from ?? 'Unavailable'}</dd>
        <dt>Valid to</dt><dd>{fact.valid_to ?? 'Unavailable'}</dd>
        <dt>Recorded time</dt><dd>{fact.recorded_at ?? 'Unavailable'}</dd>
        <dt>Knowledge as of</dt><dd>{fact.knowledge_time ?? 'Unavailable'}</dd>
        <dt>Fact reference</dt><dd className="break-all">{fact.kb_id}/{fact.id}</dd>
      </dl>
      {fact.sources.length > 0 && <ul className={`mt-2 ${quiet}`} aria-label="Evidence sources">
        {fact.sources.map((ref) => <li className="break-all" key={`${ref.document_id}/${ref.chunk_id}`}>Document {ref.document_id} · Chunk {ref.chunk_id}</li>)}
      </ul>}
    </details>
  );
}

function EvidenceExplorer({ facts }: { facts: HistoricalFact[] }) {
  const [node, selectNode] = useState('');
  const [edge, selectEdge] = useState('');
  const [axis, setAxis] = useState<'valid_from' | 'recorded_at'>('valid_from');
  const key = (kb: string, id: string) => kb + '/' + id;
  const nodes = new Set<string>();
  for (const fact of facts) {
    if (fact.root_id) nodes.add(key(fact.kb_id, fact.root_id));
    if (fact.other_id) nodes.add(key(fact.kb_id, fact.other_id));
  }
  const visible = facts.filter(f => !node || [f.root_id, f.other_id].some(id => id && key(f.kb_id, id) === node));
  const selected = visible.find(f => key(f.kb_id, f.id) === edge);
  const timestamp = (f: HistoricalFact) => {
    const value = Date.parse(f[axis] ?? '');
    return Number.isFinite(value) ? value : Infinity;
  };
  const chronological = [...visible].sort((a,b) => timestamp(a) - timestamp(b) || key(a.kb_id,a.id).localeCompare(key(b.kb_id,b.id)));
  return <div className="space-y-3">
    <h4 className="font-medium">Graph evidence explorer</h4>
    <label>Entity <select className="max-w-full border bg-transparent" value={node} onChange={e => {selectNode(e.target.value); selectEdge('');}}>
      <option value="">All retrieved entities</option>{Array.from(nodes).sort().map(id => <option key={id}>{id}</option>)}
    </select></label>
    <ul className="space-y-1">{visible.map(f => {
      if (!f.direction || !f.root_id || !f.other_id) return null;
      const [source, target] = f.direction === 'in' ? [f.other_id, f.root_id] : [f.root_id, f.other_id];
      const inspect = (id: string) => {selectNode(key(f.kb_id, id)); selectEdge(key(f.kb_id,f.id));};
      return <li className="flex flex-wrap items-center gap-2" key={key(f.kb_id,f.id)}>
        <button className="rounded border px-2" title={source} onClick={() => inspect(source)}>{short(source)}</button>
        → <button className="underline" onClick={() => selectEdge(key(f.kb_id,f.id))}>{label(f.predicate_key)}</button> →
        <button className="rounded border px-2" title={target} onClick={() => inspect(target)}>{short(target)}</button>
      </li>;
    })}</ul>
    {selected && <Relationship key={edge} fact={selected} expanded />}
    <h4 className="font-medium">Bitemporal timeline</h4>
    <label>Order by <select className="border bg-transparent" value={axis} onChange={e => setAxis(e.target.value === 'recorded_at' ? 'recorded_at' : 'valid_from')}>
      <option value="valid_from">Event validity</option><option value="recorded_at">Recorded time</option>
    </select></label>
    <div className="overflow-x-auto"><table className="w-full text-left text-xs"><caption>Retrieved facts and temporal provenance</caption>
      <thead><tr>{['Fact','Relationship','Valid from','Valid to','Recorded time','Knowledge as of'].map(h => <th key={h}>{h}</th>)}</tr></thead>
      <tbody>{chronological.map(f => <tr key={key(f.kb_id,f.id)}>
        <td><button className="underline" title={key(f.kb_id,f.id)} onClick={() => selectEdge(key(f.kb_id,f.id))}>{short(f.id)}</button></td>
        <td>{label(f.predicate_key)}</td>{[f.valid_from, f.valid_to, f.recorded_at, f.knowledge_time].map((t,i) => <td key={i}>{t ?? 'Unavailable'}</td>)}
      </tr>)}</tbody>
    </table></div>
    <details><summary>Historical relationships and evidence</summary>
      {visible.map(f => <Relationship key={key(f.kb_id,f.id)} fact={f} />)}
    </details>
  </div>;
}

export function TkgHistoryView({ run, compact = false }: { run: KnowledgeRun; compact?: boolean }) {
  const history = run.history;
  const budget = (used: number | null, limit?: number) => used === null ? 'Unavailable' : limit === undefined ? used : `${used} / ${limit}`;
  return (
    <div className="space-y-3" aria-label="Historical Recon result">
      <p className={quiet}><code title={run.run_id}>{short(run.run_id)}</code> · {stamp(run.started_at)} · Investigation {label(run.run_status)}</p>
      {!history ? (
        <p role="status" className={quiet}>{run.history_state === 'unavailable' ? 'The saved historical result is unavailable.' : run.run_status === 'running' ? 'Historical results are pending.' : 'This run has no saved historical result.'}</p>
      ) : (
        <>
          <p><strong className="capitalize">{label(history.historical_status)}</strong>{history.profile ? ` · ${label(history.profile)} profile` : ''}{history.stop_reason ? ` · Stopped: ${label(history.stop_reason)}` : ''}</p>
          {history.truncated && <p className={quiet}>The saved view contains a bounded selection of historical observations.</p>}
          <dl className={`grid grid-cols-2 gap-1 ${quiet}`}>
            <dt>Tools</dt><dd>{budget(history.tool_calls, history.limits.tools)}</dd>
            <dt>Transport requests</dt><dd>{budget(history.tool_requests, history.limits.requests)}</dd>
            <dt>Model attempts</dt><dd>{budget(history.llm_calls, history.limits.model_calls)}</dd>
            <dt>Provider calls</dt><dd>{budget(history.provider_calls)}</dd>
            <dt>Preflight tools</dt><dd>{budget(history.preflight_tool_calls ?? null)}</dd>
            <dt>Planner attempts</dt><dd>{budget(history.planner_attempts ?? null)}</dd>
            <dt>Final assessment</dt><dd className="capitalize">{label(history.assessment_status)}</dd>
            <dt>Token budget charged</dt><dd>{budget(history.reserved_tokens_charged, history.limits.model_tokens)}</dd>
            <dt>Admission estimate (tokens)</dt><dd>{history.admitted_tokens ?? 'Unavailable'}</dd>
            <dt>Provider-reported tokens</dt><dd>{history.reported_calls ? history.reported_tokens : 'Unavailable'}</dd>
            <dt>Retrieved facts</dt><dd>{history.facts.length}</dd>
            <dt>Provider-reported input / output</dt><dd>{history.reported_calls ? `${history.reported_input_tokens ?? '—'} / ${history.reported_output_tokens ?? '—'}` : 'Unavailable'}</dd>
            <dt>Recon budget remaining</dt><dd>{history.limits.model_tokens !== undefined && history.reserved_tokens_charged !== null
              ? `${Math.max(0, history.limits.model_tokens - history.reserved_tokens_charged)} tokens` : 'Unavailable'}</dd>
            <dt>Estimated cost from reported usage</dt><dd>{history.reported_cost_usd == null ? 'Unavailable' : `$${history.reported_cost_usd.toFixed(6)}`}</dd>
            <dt>Estimated cost ceiling</dt><dd>{history.cost_ceiling_usd == null ? 'Unavailable' : `$${history.cost_ceiling_usd.toFixed(4)}`}</dd>
            {history.unknown_input_usd_per_1k != null && history.unknown_output_usd_per_1k != null && <>
              <dt>Estimated rates for unmapped models</dt><dd>${history.unknown_input_usd_per_1k} input / ${history.unknown_output_usd_per_1k} output per 1,000 tokens</dd>
            </>}
            <dt>Recon estimated cost</dt><dd>{history.estimated_cost_usd === null ? 'Unavailable' : `$${history.estimated_cost_usd.toFixed(4)}`}</dd>
            {Object.entries(history.coverage).filter(([, value]) => typeof value === 'number').map(([name, value]) => (
              <div key={name} className="contents"><dt className="capitalize">{label(name)}</dt><dd>{Number(value)}</dd></div>
            ))}
          </dl>
          {history.tools.length > 0 && <details>
            <summary className="font-medium">Recorded tool outcomes</summary>
            <ol className={`mt-2 space-y-1 ${quiet}`}>
              {history.tools.map((tool, index) => <li key={`${tool.tool}-${index}`}>
                {label(tool.tool)} · {label(tool.status)}{tool.seed_id ? ` · ${tool.seed_id}` : ''} · {tool.fact_count} facts
                {tool.duration_ms !== null ? ` · ${tool.duration_ms} ms` : ''}{tool.truncated ? ' · Truncated' : ''}
              </li>)}
            </ol>
          </details>}
          {!compact && history.entities.length > 0 && <details><summary className="font-medium">Resolved entities</summary>
            <ul className={quiet}>{history.entities.map((entity) => <li key={`${entity.kb_id}/${entity.id}`} className="break-all">{entity.kb_id}/{entity.id}</li>)}</ul>
          </details>}
          {history.facts.length > 0 && <EvidenceExplorer key={run.run_id} facts={history.facts} />}
          {!compact && history.candidates.length > 0 && <details><summary className="font-medium">Unverified search candidates</summary>
            <ul className={quiet}>{history.candidates.map((item) => <li key={`${item.kb_id}/${item.chunk_id}`} className="break-all">Document {item.document_id} · Chunk {item.chunk_id}</li>)}</ul>
          </details>}
          {history.claims.length > 0 && <div><h4 className="font-medium">Claims requiring analyst review</h4>
            <ul className={`space-y-2 ${quiet}`}>{history.claims.map((claim, index) => <li key={index}>
              {claim.claim}<div className="break-all">{claim.citations.join(' · ')}</div>
            </li>)}</ul>
          </div>}
        </>
      )}
    </div>
  );
}
