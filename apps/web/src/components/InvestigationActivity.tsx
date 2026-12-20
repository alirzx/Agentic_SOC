import type { InvestigationProgress } from '@/lib/api';

export const queueLabels: Record<string, string> = {
  requested: 'Investigation requested',
  checking: 'Verifying TKG readiness',
  waiting: 'Waiting for TKG Knowledge',
  ready: 'Ready · queued for execution',
  retry_pending: 'Queued for retry',
  running: 'Investigation in progress',
  cancelled: 'Investigation cancelled',
  failed: 'Investigation failed',
  done: 'Investigation complete',
};

export function InvestigationActivity({ run, running, onOpen }: {
  run: InvestigationProgress;
  running: boolean;
  onOpen?: (id: string) => void;
}) {
  const events = [...new Map((run.activity ?? []).slice(-64).map(e => [e.sequence, e])).values()]
    .sort((a, b) => a.sequence - b.sequence);
  const history = events.filter(e => e.event_type === 'recon_stopped').at(-1)?.outcome;
  const limited = (history && history !== 'complete') ||
    (run.knowledge && !['ready', 'not_required', 'unknown'].includes(run.knowledge));
  if (!events.length && !run.knowledge && !run.reassessment_id && !run.parent_id) return null;
  const child = run.reassessment_id;
  return <section className="space-y-2 text-sm">
    {run.knowledge && <div role="status">
      {queueLabels[run.stage ?? ''] ?? run.stage?.replaceAll('_', ' ')} · TKG {run.knowledge.replaceAll('_', ' ')}
      {history && <> · History {history.replaceAll('_', ' ')}</>}
    </div>}
    {limited && <p className="text-amber-400">Historical coverage is incomplete. Missing results do not establish absence.</p>}
    {events.length > 0 && <details open={running} className="rounded border border-border-subtle p-2 text-sm">
      <summary>Investigation activity</summary>
      <ol className="max-h-64 space-y-1 overflow-y-auto pt-2">
        {events.map(event => <li key={event.sequence}>
          <time dateTime={event.timestamp}>{new Date(event.timestamp).toLocaleTimeString()}</time>
          {' · '}{event.stage} · {event.event_type.replaceAll('_', ' ')}
          {event.iteration != null && <> · iteration {event.iteration}</>}
          {event.operation && <> · {event.operation.replaceAll('_', ' ')}</>}
          {event.outcome && <> · {event.outcome.replaceAll('_', ' ')}</>}
          {event.result_count != null && <> · {event.result_count} {event.operation === 'search_history'
            ? 'search candidates (unverified)' : event.operation === 'resolve_entity' ? 'identity candidates' : 'graph facts'}</>}
          {event.duration_ms != null && <> · {event.duration_ms} ms</>}
        </li>)}
      </ol>
    </details>}
    {child && <button type="button" className="underline" disabled={running} onClick={() => onOpen?.(child)}>
      View reassessment · {run.reassessment_status}
    </button>}
    {run.parent_id && <button type="button" className="underline" disabled={running} onClick={() => onOpen?.(run.parent_id!)}>
      View original investigation
    </button>}
  </section>;
}
