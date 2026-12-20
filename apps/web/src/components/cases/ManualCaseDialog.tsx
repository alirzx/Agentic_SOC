'use client';

import { useEffect, useState } from 'react';
import useSWR from 'swr';
import toast from 'react-hot-toast';
import {
  ChevronLeft,
  ChevronRight,
  ExternalLink,
  LoaderCircle,
  Plus,
  Search,
  X,
} from 'lucide-react';
import {
  alertsApi,
  casesApi,
  type Alert,
  type AlertsResponse,
  type Case,
  type CaseSeverity,
} from '@/lib/api';

interface ManualCaseDialogProps {
  open: boolean;
  onClose: () => void;
  onCreated?: (created: Case) => void;
}

const PAGE_SIZE = 500;
const SEVERITY_ORDER: Record<Alert['severity'], number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function caseSeverityFor(alerts: Alert[]): CaseSeverity {
  return alerts.reduce<CaseSeverity>((current, alert) => {
    const candidate: CaseSeverity = alert.severity === 'info' ? 'low' : alert.severity;
    return SEVERITY_ORDER[candidate] > SEVERITY_ORDER[current] ? candidate : current;
  }, 'low');
}

export function ManualCaseDialog({
  open,
  onClose,
  onCreated,
}: ManualCaseDialogProps) {
  if (!open) return null;

  return <ManualCaseDialogContent onClose={onClose} onCreated={onCreated} />;
}

function ManualCaseDialogContent({
  onClose,
  onCreated,
}: Omit<ManualCaseDialogProps, 'open'>) {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [severity, setSeverity] = useState<CaseSeverity>('medium');
  const [search, setSearch] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Alert['severity'] | 'all'>('all');
  const [triageFilter, setTriageFilter] = useState<'all' | 'waiting' | 'true_positive' | 'false_positive' | 'benign' | 'escalate'>('all');
  const [ruleFilters, setRuleFilters] = useState<string[]>([]);
  const [connectorFilter, setConnectorFilter] = useState('all');
  const [page, setPage] = useState(1);
  const [selectedAlerts, setSelectedAlerts] = useState<Record<string, Alert>>({});
  const [submitting, setSubmitting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  useEffect(() => {
    const timeout = window.setTimeout(() => setSearchQuery(search.trim()), 250);
    return () => window.clearTimeout(timeout);
  }, [search]);

  const { data, error, isLoading, mutate } = useSWR<AlertsResponse>(
    [
      'manual-case-uncased-alerts',
      searchQuery,
      severityFilter,
      triageFilter,
      ruleFilters,
      connectorFilter,
      page,
    ],
    () => alertsApi.list({
      case_state: 'uncased',
      search: searchQuery || undefined,
      severity: severityFilter === 'all' ? undefined : severityFilter,
      disposition: triageFilter === 'all' ? undefined : triageFilter,
      rule_names: ruleFilters.length > 0 ? ruleFilters : undefined,
      connector_ids: connectorFilter === 'all' ? undefined : [connectorFilter],
      include_facets: true,
      page,
      pageSize: PAGE_SIZE,
    }),
    {
      keepPreviousData: true,
      shouldRetryOnError: true,
    },
  );

  const alerts = data?.alerts ?? [];
  const ruleFacets = data?.facets?.ruleNames ?? [];
  const connectorFacets = data?.facets?.connectors ?? [];
  const ruleTriageKey = ruleFacets
    .map((facet) => facet.value)
    .slice(0, 12)
    .join('|');
  const { data: liveRuleTriageCounts } = useSWR<Record<string, {
    waiting: number;
    true_positive: number;
    false_positive: number;
    benign: number;
    escalate: number;
  }>>(
    ruleTriageKey
      ? ['manual-case-rule-triage-counts', ruleTriageKey]
      : null,
    async () => {
      const entries = await Promise.all(ruleFacets.slice(0, 12).map(async (facet) => {
        const result = await alertsApi.list({
          case_state: 'uncased',
          rule_names: [facet.value],
          page: 1,
          pageSize: 500,
        });
        const counts = {
          waiting: 0,
          true_positive: 0,
          false_positive: 0,
          benign: 0,
          escalate: 0,
        };
        for (const alert of result.alerts) {
          const disposition = String(alert.disposition || 'waiting').trim().toLowerCase();
          if (!disposition || disposition === 'waiting' || disposition === 'needs_review' || disposition === 'likely_tp' || disposition === 'needs_triage' || disposition === 'triage_waiting') {
            counts.waiting += 1;
          } else if (disposition === 'true_positive') {
            counts.true_positive += 1;
          } else if (disposition === 'false_positive') {
            counts.false_positive += 1;
          } else if (disposition === 'benign' || disposition === 'likely_benign') {
            counts.benign += 1;
          } else if (disposition === 'escalate') {
            counts.escalate += 1;
          } else {
            counts.waiting += 1;
          }
        }
        return [facet.value, counts] as const;
      }));
      return Object.fromEntries(entries);
    },
    { revalidateOnFocus: false },
  );
  const selected = Object.values(selectedAlerts);
  const selectedIds = selected.map((alert) => alert.id);
  const selectedByRule = selected.reduce<Record<string, number>>((counts, alert) => {
    if (alert.ruleName) {
      counts[alert.ruleName] = (counts[alert.ruleName] ?? 0) + 1;
    }
    return counts;
  }, {});
  const total = data?.total ?? 0;
  const pageCount = Math.max(1, Math.ceil(total / PAGE_SIZE));
  const canSubmit = title.trim().length >= 3 && selectedIds.length > 0 && !submitting;

  const toggleAlert = (alert: Alert) => {
    setFormError(null);
    setSelectedAlerts((current) => {
      const next = { ...current };
      if (next[alert.id]) {
        delete next[alert.id];
      } else {
        next[alert.id] = alert;
      }
      const suggested = caseSeverityFor(Object.values(next));
      if (Object.keys(next).length > 0 && SEVERITY_ORDER[suggested] > SEVERITY_ORDER[severity]) {
        setSeverity(suggested);
      }
      return next;
    });
  };

  const toggleRule = (ruleName: string) => {
    setRuleFilters((current) =>
      current.includes(ruleName)
        ? current.filter((value) => value !== ruleName)
        : [...current, ruleName]
    );
    setPage(1);
  };

  const selectAllVisible = () => {
    setFormError(null);
    setSelectedAlerts((current) => {
      const next = { ...current };
      alerts.forEach((alert) => {
        next[alert.id] = alert;
      });
      return next;
    });
  };

  const selectNone = () => {
    setFormError(null);
    setSelectedAlerts({});
  };

  const handleSubmit = async () => {
    if (!canSubmit) return;
    setSubmitting(true);
    setFormError(null);
    try {
      const techniques = Array.from(new Set(
        selected.flatMap((alert) =>
          (alert.mitreAttack ?? []).map((technique) => technique.techniqueId).filter(Boolean)
        ),
      ));
      const created = await casesApi.create({
        title: title.trim(),
        description: description.trim() || undefined,
        severity,
        alertIds: selectedIds,
        mitre: techniques,
      });
      toast.success(`Case ${created.caseNumber ?? created.id} created`);
      onCreated?.(created);
      onClose();
    } catch (cause) {
      const message = cause instanceof Error ? cause.message : 'Could not create the case.';
      setFormError(message);
      toast.error('Could not create the case');
      await mutate();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="manual-case-title"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !submitting) onClose();
      }}
    >
      <div className="flex max-h-[92vh] w-[calc(100vw-32px)] max-w-[1600px] flex-col overflow-hidden rounded-lg border border-[#374151] bg-dark-70 shadow-2xl">
        <header className="flex items-center justify-between border-b border-[#374151] px-5 py-4">
          <div>
            <h2 id="manual-case-title" className="text-base font-semibold text-gray-100">
              Create manual case
            </h2>
            <p className="mt-0.5 text-xs text-gray-500">{selectedIds.length} alert{selectedIds.length === 1 ? '' : 's'} selected</p>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            className="inline-flex h-8 w-8 items-center justify-center rounded-md text-gray-500 hover:bg-dark-50 hover:text-gray-200 disabled:opacity-50"
            aria-label="Close manual case dialog"
          >
            <X className="h-4 w-4" />
          </button>
        </header>

        <div className="grid min-h-0 flex-1 grid-cols-1 overflow-y-auto lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)] lg:overflow-hidden">
          <section className="space-y-3 border-b border-[#374151] p-5 lg:overflow-y-auto lg:border-b-0 lg:border-r">
            <div className="grid grid-cols-[minmax(0,1.45fr)_minmax(0,0.55fr)] gap-3">
              <div>
                <label htmlFor="manual-case-name" className="mb-1.5 block text-xs font-medium text-gray-300">
                  Case title
                </label>
                <input
                  id="manual-case-name"
                  value={title}
                  onChange={(event) => setTitle(event.target.value)}
                  className="h-9 w-full rounded-md border border-[#374151] bg-dark-50 px-3 text-sm text-gray-100 outline-none placeholder:text-gray-600 focus:border-brand-500/50"
                  placeholder="Investigation title"
                  maxLength={500}
                  autoFocus
                />
              </div>
              <div>
                <label htmlFor="manual-case-severity" className="mb-1.5 block text-xs font-medium text-gray-300">
                  Severity
                </label>
                <select
                  id="manual-case-severity"
                  value={severity}
                  onChange={(event) => setSeverity(event.target.value as CaseSeverity)}
                  className="h-9 w-full rounded-md border border-[#374151] bg-dark-50 px-3 text-sm text-gray-200 outline-none focus:border-brand-500/50"
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </div>
            </div>
            <div>
              <label htmlFor="manual-case-description" className="mb-1.5 block text-xs font-medium text-gray-300">
                Description <span className="text-gray-600">(optional)</span>
              </label>
              <textarea
                id="manual-case-description"
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                rows={4}
                className="w-full resize-none rounded-md border border-[#374151] bg-dark-50 px-3 py-2 text-sm text-gray-100 outline-none placeholder:text-gray-600 focus:border-brand-500/50"
                placeholder="Why these alerts form one investigation"
              />
            </div>
            <div className="border-t border-[#374151]/70 pt-4">
              <div className="flex items-center justify-between gap-2">
                <p className="text-xs font-medium text-gray-300">Rules</p>
                {ruleFilters.length > 0 && (
                  <button
                    type="button"
                    onClick={() => {
                      setRuleFilters([]);
                      setPage(1);
                    }}
                    className="text-[10px] text-brand-300 hover:text-brand-200"
                  >
                    Clear
                  </button>
                )}
              </div>
              <div className="mt-2 border-y border-[#374151]/60">
                <div className="grid grid-cols-[minmax(0,1fr)_48px_72px_52px] items-center border-b border-[#374151]/60 px-1.5 py-2 text-[10px] font-medium uppercase text-gray-600">
                  <span>Rule</span>
                  <span className="text-right">Alerts</span>
                  <span className="text-right">Triage</span>
                  <span className="text-right">Selected</span>
                </div>
                {ruleFacets.length === 0 ? (
                  <p className="px-1.5 py-3 text-[11px] text-gray-600">No rule facets available.</p>
                ) : (
                  <div className="divide-y divide-[#374151]/40">
                    {ruleFacets.map((facet) => (
                      <label
                        key={facet.value}
                        className="grid cursor-pointer grid-cols-[minmax(0,1fr)_48px_72px_52px] items-center gap-1 px-1.5 py-2 hover:bg-dark-50"
                      >
                        <label className="flex min-w-0 cursor-pointer items-center gap-1.5">
                          <input
                            type="checkbox"
                            checked={ruleFilters.includes(facet.value)}
                            onChange={() => toggleRule(facet.value)}
                            aria-label={`Filter rule ${facet.label} (${facet.count})`}
                            className="h-3.5 w-3.5 shrink-0 accent-brand-500"
                          />
                          <span className="min-w-0 truncate text-[11px] leading-4 text-gray-400" title={facet.label}>{facet.label}</span>
                        </label>
                        <span className="text-right text-[10px] text-gray-500" title={`${facet.count} uncased alerts for this rule`}>{facet.count}</span>
                        <span
                          className="text-right text-[10px] text-amber-300"
                          title={`${liveRuleTriageCounts?.[facet.value]?.waiting ?? facet.triage_waiting ?? 0} waiting · ${liveRuleTriageCounts?.[facet.value]?.true_positive ?? facet.true_positive ?? 0} true positive · ${liveRuleTriageCounts?.[facet.value]?.false_positive ?? facet.false_positive ?? 0} false positive · ${liveRuleTriageCounts?.[facet.value]?.benign ?? facet.benign ?? 0} benign · ${liveRuleTriageCounts?.[facet.value]?.escalate ?? facet.escalate ?? 0} escalate`}
                        >
                          W{liveRuleTriageCounts?.[facet.value]?.waiting ?? facet.triage_waiting ?? 0}/TP{liveRuleTriageCounts?.[facet.value]?.true_positive ?? facet.true_positive ?? 0}/FP{liveRuleTriageCounts?.[facet.value]?.false_positive ?? facet.false_positive ?? 0}
                        </span>
                        <span
                          className="text-right text-[10px] font-semibold text-emerald-600"
                          aria-label={`${selectedByRule[facet.value] ?? 0} selected for ${facet.label}`}
                        >
                          {selectedByRule[facet.value] ?? 0}
                        </span>
                      </label>
                    ))}
                  </div>
                )}
              </div>
            </div>
          </section>

          <section className="flex min-h-0 flex-col">
            <div className="flex flex-wrap items-center gap-2 border-b border-[#374151] p-3">
              <div className="relative min-w-56 flex-1">
                <Search className="absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-gray-600" />
                <label htmlFor="manual-case-alert-search" className="sr-only">Search uncased alerts</label>
                <input
                  id="manual-case-alert-search"
                  value={search}
                  onChange={(event) => {
                    setSearch(event.target.value);
                    setPage(1);
                  }}
                  className="h-8 w-full rounded-md border border-[#374151] bg-dark-50 pl-8 pr-3 text-xs text-gray-200 outline-none placeholder:text-gray-600 focus:border-brand-500/50"
                  placeholder="Search uncased alerts"
                />
              </div>
              <label htmlFor="manual-case-alert-severity" className="sr-only">Filter alert severity</label>
              <select
                id="manual-case-alert-severity"
                value={severityFilter}
                onChange={(event) => {
                  setSeverityFilter(event.target.value as Alert['severity'] | 'all');
                  setPage(1);
                }}
                className="h-8 rounded-md border border-[#374151] bg-dark-50 px-2 text-xs text-gray-300 outline-none focus:border-brand-500/50"
              >
                <option value="all">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
              <label htmlFor="manual-case-alert-triage" className="sr-only">Filter triage status</label>
              <select
                id="manual-case-alert-triage"
                value={triageFilter}
                onChange={(event) => {
                  setTriageFilter(event.target.value as typeof triageFilter);
                  setPage(1);
                }}
                className="h-8 rounded-md border border-[#374151] bg-dark-50 px-2 text-xs text-gray-300 outline-none focus:border-brand-500/50"
              >
                <option value="all">All triage states</option>
                <option value="waiting">Triage waiting</option>
                <option value="true_positive">True positive</option>
                <option value="false_positive">False positive</option>
                <option value="benign">Benign</option>
                <option value="escalate">Escalate</option>
              </select>
              <label htmlFor="manual-case-alert-connector" className="sr-only">Filter connector</label>
              <select
                id="manual-case-alert-connector"
                value={connectorFilter}
                onChange={(event) => {
                  setConnectorFilter(event.target.value);
                  setPage(1);
                }}
                className="h-8 max-w-56 rounded-md border border-[#374151] bg-dark-50 px-2 text-xs text-gray-300 outline-none focus:border-brand-500/50"
              >
                <option value="all">All connectors</option>
                {connectorFacets.map((facet) => (
                  <option key={facet.value} value={facet.value}>
                    {facet.label} ({facet.count})
                  </option>
                ))}
              </select>
            </div>

            <div className="flex min-h-10 items-center justify-between gap-3 border-b border-[#374151]/70 px-3 py-2">
              <span className="text-[11px] text-gray-500">
                {alerts.filter((alert) => Boolean(selectedAlerts[alert.id])).length} of {alerts.length} visible selected
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={selectAllVisible}
                  disabled={alerts.length === 0}
                  aria-label="Select all visible alerts"
                  className="h-7 rounded-md border border-brand-500/35 bg-brand-500/10 px-2.5 text-[11px] font-medium text-brand-300 hover:bg-brand-500/15 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  Select all
                </button>
                <button
                  type="button"
                  onClick={selectNone}
                  disabled={selectedIds.length === 0}
                  aria-label="Clear all alert selections"
                  className="h-7 rounded-md border border-[#374151] px-2.5 text-[11px] font-medium text-gray-400 hover:border-[#4B5563] hover:text-gray-200 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  Select none
                </button>
              </div>
            </div>

            <div className="min-h-[280px] flex-1 overflow-y-auto">
              {isLoading && !data ? (
                <div className="flex h-64 items-center justify-center text-gray-500">
                  <LoaderCircle className="h-5 w-5 animate-spin" />
                  <span className="ml-2 text-xs">Loading alerts</span>
                </div>
              ) : error ? (
                <div role="alert" className="m-4 border border-rose-500/30 bg-rose-500/5 px-4 py-3 text-xs text-rose-300">
                  {error instanceof Error ? error.message : 'Could not load uncased alerts.'}
                </div>
              ) : alerts.length === 0 ? (
                <div className="flex h-64 items-center justify-center text-xs text-gray-500">
                  No uncased alerts match these filters.
                </div>
              ) : (
                <div className="divide-y divide-[#374151]/60">
                  {alerts.map((alert) => (
                    <label
                      key={alert.id}
                      className="flex cursor-pointer items-start gap-3 px-4 py-3 hover:bg-dark-50/70"
                    >
                      <input
                        type="checkbox"
                        checked={Boolean(selectedAlerts[alert.id])}
                        onChange={() => toggleAlert(alert)}
                        aria-label={`Select ${alert.title}`}
                        className="mt-0.5 h-4 w-4 shrink-0 accent-brand-500"
                      />
                      <div className="min-w-0 flex-1">
                        <div className="flex items-start justify-between gap-3">
                          <p className="truncate text-sm font-medium text-gray-200" title={alert.title}>{alert.title}</p>
                          <div className="flex shrink-0 items-center gap-1.5">
                            <span className="capitalize text-[10px] text-gray-500">{alert.severity}</span>
                            <span className={alert.disposition
                              ? 'rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] capitalize text-emerald-300'
                              : 'rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 text-[10px] text-amber-300'}>
                              {alert.disposition ? alert.disposition.replaceAll('_', ' ') : 'Triage waiting'}
                            </span>
                          </div>
                        </div>
                        <p className="mt-1 line-clamp-2 text-[11px] leading-4 text-teal-300/80">
                          <a
                            href={`/alerts/${encodeURIComponent(alert.id)}`}
                            target="_blank"
                            rel="noreferrer"
                            onClick={(event) => event.stopPropagation()}
                            className="mr-1 inline-flex h-4 w-4 shrink-0 items-center justify-center rounded border border-teal-500/30 bg-teal-500/5 align-middle text-teal-300 hover:border-teal-400/50 hover:text-teal-200"
                            title="Open alert in a new tab"
                            aria-label={`Open alert ${alert.title} in a new tab`}
                          >
                            <ExternalLink className="h-3 w-3" aria-hidden="true" />
                          </a>
                          {(alert.ruleTitle || (alert.ruleName && alert.ruleName !== alert.title)) && (
                            <span>{alert.ruleTitle ?? alert.ruleName}</span>
                          )}
                        </p>
                      </div>
                    </label>
                  ))}
                </div>
              )}
            </div>

            <footer className="flex items-center justify-between border-t border-[#374151] px-3 py-2 text-[11px] text-gray-500">
              <span>{total.toLocaleString()} uncased alert{total === 1 ? '' : 's'}</span>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setPage((current) => Math.max(1, current - 1))}
                  disabled={page <= 1}
                  className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-[#374151] disabled:opacity-35"
                  aria-label="Previous alert page"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                </button>
                <span className="px-1">{page} / {pageCount}</span>
                <button
                  type="button"
                  onClick={() => setPage((current) => Math.min(pageCount, current + 1))}
                  disabled={page >= pageCount}
                  className="inline-flex h-7 w-7 items-center justify-center rounded-md border border-[#374151] disabled:opacity-35"
                  aria-label="Next alert page"
                >
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </div>
            </footer>
          </section>
        </div>

        <footer className="flex items-center justify-between gap-4 border-t border-[#374151] px-5 py-4">
          <div className="min-w-0 flex-1">
            {formError && <p role="alert" className="truncate text-xs text-rose-300">{formError}</p>}
          </div>
          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={onClose}
              disabled={submitting}
              className="h-9 rounded-md border border-[#374151] px-4 text-sm text-gray-300 hover:bg-dark-50 disabled:opacity-50"
            >
              Cancel
            </button>
            <button
              type="button"
              onClick={() => void handleSubmit()}
              disabled={!canSubmit}
              className="inline-flex h-9 items-center gap-2 rounded-md bg-brand-600 px-4 text-sm font-medium text-white hover:bg-brand-500 disabled:cursor-not-allowed disabled:bg-gray-700 disabled:text-gray-500"
            >
              {submitting ? <LoaderCircle className="h-4 w-4 animate-spin" /> : <Plus className="h-4 w-4" />}
              {submitting
                ? `Creating (${selectedIds.length} alert${selectedIds.length === 1 ? '' : 's'})...`
                : `Create case (${selectedIds.length} alert${selectedIds.length === 1 ? '' : 's'})`}
            </button>
          </div>
        </footer>
      </div>
    </div>
  );
}
