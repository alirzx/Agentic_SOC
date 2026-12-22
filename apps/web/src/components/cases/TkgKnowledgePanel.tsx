'use client';

import { useState } from 'react';
import useSWR from 'swr';

import { Skeleton } from '@/components/ui/Skeleton';
import { useTenant } from '@/components/layout/TenantProvider';
import { investigationPollDelay, useInvestigationPolling } from '@/lib/investigationPolling';
import { ledgerApi } from '@/lib/api';
import { caseTkgApi, type TkgHealth } from '@/lib/caseTkg';
import { type KnowledgeResource, tkgKnowledgeApi } from '@/lib/tkgKnowledge';

import { TkgEvaluationPanel } from './TkgEvaluationPanel';
import { KnowledgeCoverageView, TkgHistoryView } from './TkgHistoryView';

const readOptions = { revalidateOnFocus: true, shouldRetryOnError: false, keepPreviousData: false };
const section = 'space-y-2 rounded-lg border border-slate-200 dark:border-slate-800 p-4 text-sm';

function errorLabel(error: unknown) {
  const status = (error as { status?: number })?.status;
  if (status === 401 || status === 403) return 'You do not have access to this historical data.';
  if (status === 404) return 'No matching historical data is available.';
  return 'Knowledge data is temporarily unavailable.';
}

export function TkgCoverage({ kind, resourceId }: { kind: KnowledgeResource; resourceId: string }) {
  const workspace = useTenant().current?.id;
  const [sending, setSending] = useState(false);
  const [sendStatus, setSendStatus] = useState<string | null>(null);
  const { data, error, isLoading, mutate } = useSWR(
    workspace ? ['tkg.coverage', workspace, kind, resourceId] as const : null,
    ([, tenant, resourceKind, id]) => tkgKnowledgeApi.coverage(tenant, resourceKind, id),
    readOptions,
  );
  const health = useSWR<TkgHealth>(
    workspace && kind === 'case' ? ['tkg.case-health', workspace] as const : null,
    () => caseTkgApi.health(),
    readOptions,
  );

  async function sendAlerts() {
    if (kind !== 'case' || sending) return;
    setSending(true);
    setSendStatus(null);
    try {
      const result = await caseTkgApi.sync(resourceId, {
        dryRun: false,
        deliveryScope: 'canonical',
        limit: 25,
        delayS: 0,
      });
      if (!result.ok) {
        setSendStatus(result.detail ?? result.reason ?? 'TKG send failed');
      } else {
        setSendStatus(`${result.sent.length} sent · ${result.counts.already_in_graph ?? 0} already in graph · ${result.counts.materialized ?? 0} materialized`);
        await mutate();
      }
    } catch (sendError) {
      setSendStatus(errorLabel(sendError));
    } finally {
      setSending(false);
    }
  }

  if (!workspace) return <p role="status">Select a workspace to load knowledge coverage.</p>;
  if (error) return <p role="status">{errorLabel(error)} <button className="underline" onClick={() => void mutate()}>Retry</button></p>;
  if (isLoading) return <Skeleton className="h-24 w-full" />;
  if (!data) return null;

  const canSend = kind === 'case'
    && health.data?.allow_send === true
    && health.data.configured
    && (data.eligible_alerts > 0 || Number(health.data.counts?.nodes ?? -1) === 0);

  return <>
    <div className="flex flex-wrap items-center justify-end gap-2">
      {canSend && (
        <button
          type="button"
          onClick={() => void sendAlerts()}
          disabled={sending}
          className="rounded border border-emerald-500/40 px-2.5 py-1 text-xs font-medium text-emerald-700 hover:bg-emerald-500/10 disabled:cursor-not-allowed disabled:opacity-50 dark:text-emerald-300"
        >
          {sending ? 'Sending alerts…' : 'Send case alerts to TKG'}
        </button>
      )}
      <button className="text-xs underline" onClick={() => void mutate()}>Refresh delivery status</button>
    </div>
    {sendStatus && <p role="status" className="mt-2 text-right text-xs text-slate-600 dark:text-slate-400">{sendStatus}</p>}
    <KnowledgeCoverageView coverage={data} compact={kind === 'alert'} />
  </>;
}

interface RunProps {
  kind: KnowledgeResource;
  resourceId: string;
  runId?: string | null;
  chooseRun?: boolean;
  compact?: boolean;
}

function HistoryForWorkspace({ kind, resourceId, runId, chooseRun, compact, workspace }: RunProps & { workspace: string }) {
  const [selected, select] = useState<string>();
  const polling = useInvestigationPolling(workspace);
  const listing = useSWR(
    chooseRun && kind === 'case' ? ['tkg.case-runs', workspace, resourceId] as const : null,
    ([, tenant, id]) => ledgerApi.listRuns({ caseId: id, limit: 20, workspaceId: tenant }),
    readOptions,
  );
  const current = selected ?? runId ?? listing.data?.[0]?.id;
  const detail = useSWR(
    current ? ['tkg.run', workspace, kind, resourceId, current] as const : null,
    ([, tenant, resourceKind, id, active]) => tkgKnowledgeApi.history(tenant, resourceKind, id, active),
    {
      ...readOptions,
      shouldRetryOnError: (error) => ![401, 403].includes(error?.status),
      errorRetryCount: 3,
      refreshInterval: (value) => value && ['running', 'pending'].includes(value.run_status) ? investigationPollDelay(Date.now() - Date.parse(value.started_at), polling) : 0,
    },
  );
  return (
    <section className={section} aria-label="Historical investigation">
      <h3 className="font-semibold">{compact ? 'Historical Recon evidence' : 'Historical investigation'}</h3>
      {current && <button className="text-xs underline" onClick={() => void detail.mutate()}>Refresh run history</button>}
      {listing.data && listing.data.length > 0 && <label className="block text-xs">Investigation run
        <select className="ml-2 rounded border bg-transparent p-1" value={current ?? ''} onChange={(event) => select(event.target.value)}>
          {current && !listing.data.some((run) => run.id === current) && <option value={current}>{current.slice(0, 8)}</option>}
          {listing.data.map((run) => <option key={run.id} value={run.id}>{new Date(run.started_at).toLocaleString()} · {run.id.slice(0, 8)}</option>)}
        </select>
      </label>}
      {(listing.error || detail.error) ? <p role="status">{errorLabel(listing.error ?? detail.error)} <button className="underline" onClick={() => void (listing.error ? listing.mutate() : detail.mutate())}>Retry</button></p>
        : listing.isLoading || detail.isLoading ? <Skeleton className="h-20 w-full" />
        : detail.data ? <TkgHistoryView run={detail.data} compact={compact} />
        : <p role="status">No investigation run is selected.</p>}
    </section>
  );
}

export function TkgRunHistory(props: RunProps) {
  const workspace = useTenant().current?.id;
  return workspace ? <HistoryForWorkspace {...props} workspace={workspace} key={`${workspace}/${props.kind}/${props.resourceId}/${props.runId ?? ""}`} /> : null;
}

export function CaseTkgKnowledgePanel({ caseId, runId }: { caseId: string; runId?: string | null }) {
  const workspace = useTenant().current?.id;
  return (
    <div className="space-y-4">
      <TkgCoverage kind="case" resourceId={caseId} />
      <TkgRunHistory kind="case" resourceId={caseId} runId={runId} chooseRun />
      {workspace && <section aria-label="Knowledge evaluation">
        <h3 className="mb-2 text-sm font-semibold">Knowledge evaluation</h3>
        <TkgEvaluationPanel key={`${workspace}/${caseId}`} caseId={caseId} workspace={workspace} />
      </section>}
    </div>
  );
}
