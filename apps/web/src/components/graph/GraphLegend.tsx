import type { GraphOntology, KnowledgeGraph } from '@/lib/tkgGraph';
import { useTheme } from '@/components/theme/ThemeProvider';
import { categories, family, nodeVisual, relations, tone } from './graphVisuals';
import { GRAPH_INSET_DETAILS, GRAPH_ROW } from './toolbarStyles';

export function Swatch({ typeKey, marker }: { typeKey: string | null; marker: { color?: string | null; shape?: string | null } }) {
  const { resolved } = useTheme();
  const visual = nodeVisual(typeKey, marker.color, marker.shape, resolved);
  return <span aria-hidden="true" className="mr-2 inline-block size-3 shrink-0 align-middle"
    style={{ backgroundColor: visual.color, borderRadius: visual.shape === 'square' ? 2 : '50%' }} />;
}

export function GraphLegend({ types, graph, kind, select }: {
  types: GraphOntology['entity_types']; graph: KnowledgeGraph; kind: string; select: (key: string) => void;
}) {
  const { resolved } = useTheme();
  const counts = new Map<string, number>();
  for (const n of graph.nodes) {
    const key = n.type_key ?? '';
    counts.set(key,(counts.get(key) ?? 0)+1);
  }
  return <details className={GRAPH_INSET_DETAILS}>
    <summary>Graph legend</summary>
    <p className="my-2 text-xs text-fg-muted">Visible nodes by type. Size reflects degree. Select a type to filter.</p>
    {[...categories, undefined].map(group => {
      const rows = types.filter(type => family(categories,type.key) === group);
      return rows.length > 0 && <div key={group?.[0] ?? 'other'} className="mb-2">
        <h3 className="text-xs font-gilroy-semibold text-fg-muted">{group?.[0] ?? 'Other'}</h3>
        {rows.map(t => <button key={t.key} type="button" aria-label={`${t.label} · ${counts.get(t.key) ?? 0} visible`} disabled={!t.key} aria-pressed={!!kind && kind === t.key}
          className={`${GRAPH_ROW} flex items-center aria-pressed:bg-teal-20/15`}
          onClick={() => select(kind === t.key ? '' : t.key)}>
          <Swatch typeKey={t.key} marker={t} />
          <span className="min-w-0 break-words">{t.label}</span><span className="ml-auto pl-2 tabular-nums">{counts.get(t.key) ?? 0}</span>
        </button>)}
      </div>;
    })}
    <h3 className="mb-1 border-t border-surface-border pt-2 font-gilroy-semibold">Relationships</h3>
    {relations.map(group => <div key={group[0]} className="flex items-center gap-2 text-xs leading-6">
      <span aria-hidden="true" style={{ color:tone(group,resolved) }}>━━▶</span>{group[0]}</div>)}
    <p className="mt-2 text-xs leading-5 text-fg-secondary">Subject → object</p>
    {['Solid · Ontology','Dotted · Open predicate','Dashed · Derived','Dash-dot · Contested','Dotted T · Blocked'].map((state,i) =>
      <div key={state} className="flex items-center gap-2 text-xs leading-6">
        <svg width="36" height="10" aria-hidden="true" style={{ color: i === 3 ? (resolved === 'light' ? '#a54c19' : '#fdb574') : i === 4 ? (resolved === 'light' ? '#9a3040' : '#fca5b1') : undefined }}>
          <path d="M0 5H31" stroke="currentColor" strokeWidth="2" strokeDasharray={['none','2 3','6 3','8 3 2 3','2 3'][i]} />
          <path d={i===4?'M31 0V10':'M28 1L35 5L28 9Z'} stroke="currentColor" fill="currentColor" />
        </svg>{state}
      </div>)}
  </details>;
}
