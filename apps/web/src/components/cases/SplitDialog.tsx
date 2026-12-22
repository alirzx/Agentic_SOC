'use client';

import { useMemo, useState } from 'react';
import useSWR from 'swr';
import toast from 'react-hot-toast';
import { Check, Layers3, LoaderCircle, X } from 'lucide-react';
import { caseMergeApi } from '@/lib/caseMerge';

interface SplitDialogProps {
  caseId: string;
  onClose: () => void;
  onApplied: () => void;
}

export function SplitDialog({ caseId, onClose, onApplied }: SplitDialogProps) {
  const [selected, setSelected] = useState<Set<string> | null>(null);
  const [allowSingleton, setAllowSingleton] = useState(false);
  const [reason, setReason] = useState('');
  const [applying, setApplying] = useState(false);
  const { data, error, isLoading } = useSWR(
    ['case-split-proposal', caseId],
    () => caseMergeApi.splitProposal(caseId),
  );

  const defaultSelection = useMemo(() => {
    const initial = data?.groups.find((group) => group.alert_count >= 2);
    return initial ? new Set([initial.group_id]) : new Set<string>();
  }, [data]);
  const effectiveSelection = selected ?? defaultSelection;
  const selectedGroups = useMemo(
    () => (data?.groups ?? []).filter((group) => effectiveSelection.has(group.group_id)),
    [data, effectiveSelection],
  );
  const movedAlerts = selectedGroups.reduce((sum, group) => sum + group.alert_count, 0);
  const totalAlerts = data?.data_quality.alerts_total ?? 0;
  const remainingAlerts = totalAlerts - movedAlerts;
  const hasSingleton = selectedGroups.some((group) => group.alert_count === 1);
  const canApply = selectedGroups.length > 0
    && movedAlerts > 0
    && remainingAlerts > 0
    && (!hasSingleton || allowSingleton)
    && reason.trim().length >= 3;

  const toggleGroup = (groupId: string) => {
    setSelected((current) => {
      const next = new Set(current ?? defaultSelection);
      if (next.has(groupId)) next.delete(groupId);
      else next.add(groupId);
      return next;
    });
  };

  const apply = async () => {
    if (!data || !canApply) return;
    setApplying(true);
    const toastId = toast.loading('Splitting case membership');
    try {
      await caseMergeApi.split(caseId, {
        groups: selectedGroups.map((group) => ({
          alert_ids: group.alert_ids,
          title: group.label,
          severity: group.severity,
        })),
        expected_parent_alerts: totalAlerts,
        expected_parent_revision: data.membership_revision,
        reason: reason.trim(),
        allow_singleton: allowSingleton,
      });
      toast.success(`${selectedGroups.length} child case(s) created`, { id: toastId });
      onApplied();
    } catch (cause) {
      toast.error(`Split failed: ${(cause as Error).message}`, { id: toastId });
    } finally {
      setApplying(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/85 p-4">
      <div role="dialog" aria-modal="true" aria-labelledby="split-dialog-title" className="flex max-h-[88vh] w-full max-w-3xl flex-col border border-slate-700 bg-slate-950 shadow-2xl">
        <div className="flex items-start justify-between border-b border-slate-800 p-4">
          <div>
            <div className="flex items-center gap-2">
              <Layers3 className="h-4 w-4 text-amber-300" />
              <h2 id="split-dialog-title" className="text-sm font-semibold text-slate-100">Split case</h2>
            </div>
            <p className="mt-1 text-xs text-slate-500">Selected groups become child cases; unselected alerts stay in the parent.</p>
          </div>
          <button type="button" onClick={onClose} aria-label="Close split dialog" className="text-slate-500 hover:text-slate-200">
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto">
          {isLoading ? (
            <div className="flex h-64 items-center justify-center text-slate-500">
              <LoaderCircle className="h-5 w-5 animate-spin" />
              <span className="ml-2 text-sm">Building local groups</span>
            </div>
          ) : error ? (
            <div className="m-4 border border-rose-500/30 bg-rose-500/5 p-4 text-sm text-rose-200">
              Could not build a split proposal. {error instanceof Error ? error.message : 'Unknown API error'}
            </div>
          ) : data ? (
            <>
              <div className="grid grid-cols-3 border-b border-slate-800/70 text-center text-xs">
                <div className="p-3"><strong className="block text-lg text-slate-100">{totalAlerts}</strong><span className="text-slate-500">Parent alerts</span></div>
                <div className="border-x border-slate-800/70 p-3"><strong className="block text-lg text-amber-300">{movedAlerts}</strong><span className="text-slate-500">Move</span></div>
                <div className="p-3"><strong className="block text-lg text-emerald-300">{remainingAlerts}</strong><span className="text-slate-500">Remain</span></div>
              </div>

              <div className="divide-y divide-slate-800/60">
                {data.groups.map((group) => {
                  const checked = effectiveSelection.has(group.group_id);
                  return (
                    <label key={group.group_id} className={checked ? 'flex cursor-pointer gap-3 bg-amber-500/5 p-4' : 'flex cursor-pointer gap-3 p-4 hover:bg-slate-900/40'}>
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleGroup(group.group_id)}
                        className="mt-1 h-4 w-4 accent-amber-400"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <p className="truncate text-sm font-medium text-slate-200">{group.label}</p>
                          <span className="font-mono text-xs text-amber-300">{group.alert_count}</span>
                        </div>
                        <div className="mt-2 flex flex-wrap gap-2 text-[10px] text-slate-500">
                          <span>{group.host}</span>
                          <span>{group.rule_name}</span>
                          <span>{group.severity}</span>
                          {group.time_first && <span>{new Date(group.time_first).toLocaleString()}</span>}
                        </div>
                      </div>
                    </label>
                  );
                })}
              </div>

              {data.unassigned_alert_ids.length > 0 && (
                <div className="border-t border-slate-800/70 px-4 py-3 text-xs text-amber-200">
                  {data.unassigned_alert_ids.length} alert(s) stay unassigned in the parent.
                </div>
              )}
            </>
          ) : null}
        </div>

        <div className="border-t border-slate-800/70 p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
            <label className="inline-flex items-center gap-2 text-xs text-slate-400">
              <input type="checkbox" checked={allowSingleton} onChange={(event) => setAllowSingleton(event.target.checked)} className="h-3.5 w-3.5 accent-amber-400" />
              Allow one-alert groups
            </label>
            {remainingAlerts <= 0 && data && (
              <span className="text-xs text-rose-300">At least one alert must remain in the parent.</span>
            )}
            {hasSingleton && !allowSingleton && (
              <span className="text-xs text-amber-300">Enable one-alert groups or deselect the singleton.</span>
            )}
          </div>
          <label htmlFor="split-reason" className="text-xs font-medium text-slate-300">Audit reason</label>
          <textarea
            id="split-reason"
            value={reason}
            onChange={(event) => setReason(event.target.value)}
            rows={3}
            placeholder="Why these clusters should be separate investigations"
            className="mt-2 w-full resize-none rounded-md border border-slate-800 bg-slate-900/60 px-3 py-2 text-sm text-slate-200 outline-none placeholder:text-slate-600 focus:border-amber-500/40"
          />
          <div className="mt-3 flex justify-end gap-2">
            <button type="button" onClick={onClose} className="h-8 rounded-md border border-slate-700 px-3 text-xs text-slate-300">Cancel</button>
            <button type="button" onClick={() => void apply()} disabled={!canApply || applying} className="inline-flex h-8 items-center gap-1.5 rounded-md bg-amber-400 px-3 text-xs font-semibold text-amber-950 disabled:cursor-not-allowed disabled:bg-slate-800 disabled:text-slate-600">
              {applying ? <LoaderCircle className="h-3.5 w-3.5 animate-spin" /> : <Check className="h-3.5 w-3.5" />}
              Create {selectedGroups.length || ''} child case{selectedGroups.length === 1 ? '' : 's'}
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
