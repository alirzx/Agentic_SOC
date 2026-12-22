'use client';

import { useEffect, useMemo, useState } from 'react';
import useSWR from 'swr';
import { clsx } from 'clsx';
import {
  ChevronDown,
  Clock3,
  Code2,
  ListFilter,
  RefreshCw,
  Search,
  X,
} from 'lucide-react';

import {
  connectorsApi,
  type Connector,
  type SplunkRuleContext,
} from '@/lib/api';

type RuleStatusFilter = 'all' | 'enabled' | 'disabled';

interface SplunkRuleBrowserModalProps {
  connector: Connector | null;
  open: boolean;
  onClose: () => void;
}

function formatTimestamp(value: string): string {
  const parsed = new Date(value);
  return Number.isNaN(parsed.getTime()) ? value : parsed.toLocaleString();
}

function macroLabel(macro: Record<string, unknown>): string {
  const name = typeof macro.name === 'string' ? macro.name : 'unnamed';
  const category = typeof macro.category === 'string' ? macro.category : null;
  return category ? `${name} · ${category}` : name;
}

function RuleDetails({ rule }: { rule: SplunkRuleContext }) {
  return (
    <div className="grid gap-4 border-t border-[#2d3746] bg-dark-80/40 px-4 py-4 md:grid-cols-2">
      <section className="min-w-0">
        <div className="mb-2 flex items-center gap-2 text-[11px] font-medium text-gray-400">
          <Code2 className="h-3.5 w-3.5" />
          Saved search SPL
        </div>
        <div className="max-h-56 overflow-auto border-l-2 border-cyan-500/40 bg-dark-20/70 px-3 py-2">
          <code className="block whitespace-pre-wrap break-words font-mono text-[11px] leading-5 text-gray-300">
            {rule.spl ?? 'No SPL snapshot available.'}
          </code>
        </div>
      </section>

      <section className="min-w-0">
        <div className="mb-2 flex items-center gap-2 text-[11px] font-medium text-gray-400">
          <ListFilter className="h-3.5 w-3.5" />
          Macro definitions
          <span className="text-gray-600">{rule.macro_definitions.length}</span>
        </div>
        {rule.macro_definitions.length === 0 ? (
          <p className="text-xs text-gray-600">No referenced macros found.</p>
        ) : (
          <div className="max-h-56 space-y-2 overflow-auto">
            {rule.macro_definitions.map((macro, index) => (
              <div
                key={`${macroLabel(macro)}-${index}`}
                className="border-l-2 border-cyan-500/40 bg-dark-20/70 px-3 py-2"
              >
                <div className="flex items-center justify-between gap-3 text-[11px]">
                  <span className="font-mono text-cyan-200">{macroLabel(macro)}</span>
                  {typeof macro.is_active_filter === 'string' && (
                    <span
                      className={clsx(
                        'text-[10px]',
                        macro.is_active_filter === 'yes'
                          ? 'text-emerald-400'
                          : 'text-gray-600',
                      )}
                    >
                      {macro.is_active_filter === 'yes' ? 'active filter' : 'inactive'}
                    </span>
                  )}
                </div>
                <code className="mt-1 block break-words text-[11px] leading-4 text-gray-400">
                  {typeof macro.definition === 'string'
                    ? macro.definition
                    : JSON.stringify(macro.definition)}
                </code>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}

export function SplunkRuleBrowserModal({
  connector,
  open,
  onClose,
}: SplunkRuleBrowserModalProps) {
  const [search, setSearch] = useState('');
  const [statusFilter, setStatusFilter] = useState<RuleStatusFilter>('all');

  const cacheKey = open && connector ? `splunk-rules:${connector.id}` : null;
  const { data: rules, error, isLoading, mutate } = useSWR<SplunkRuleContext[]>(
    cacheKey,
    () => connectorsApi.splunkRules(connector!.id),
    { revalidateOnFocus: false },
  );

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [onClose, open]);

  const visibleRules = useMemo(() => {
    const query = search.trim().toLocaleLowerCase();
    return (rules ?? []).filter((rule) => {
      if (statusFilter === 'enabled' && !rule.is_enabled) return false;
      if (statusFilter === 'disabled' && rule.is_enabled) return false;
      if (!query) return true;
      return [
        rule.rule_name,
        rule.title_template,
        rule.description_template,
        rule.description,
        rule.spl,
        rule.cron_schedule,
      ]
        .filter(Boolean)
        .some((value) => String(value).toLocaleLowerCase().includes(query));
    });
  }, [rules, search, statusFilter]);

  if (!open || !connector) return null;

  const enabledCount = (rules ?? []).filter((rule) => rule.is_enabled).length;
  const disabledCount = (rules ?? []).length - enabledCount;
  const latestRefresh = (rules ?? []).reduce<string | null>((latest, rule) => {
    if (!latest) return rule.refreshed_at;
    return new Date(rule.refreshed_at) > new Date(latest) ? rule.refreshed_at : latest;
  }, null);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-3 backdrop-blur-sm sm:p-5"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="splunk-rules-title"
        className="flex h-[92vh] w-[97vw] max-w-[1560px] flex-col overflow-hidden rounded-2xl border border-[#374151]/70 bg-dark-60 shadow-2xl"
      >
        <header className="flex items-start justify-between gap-4 border-b border-[#374151]/60 bg-dark-70 px-5 py-3 sm:px-6">
          <div className="min-w-0">
            <div className="flex min-w-0 items-center gap-2">
              <span className="shrink-0 rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[11px] font-medium text-cyan-300">
                Splunk catalog
              </span>
              <span className="truncate font-mono text-[11px] text-gray-500">{connector.name}</span>
            </div>
            <h2 id="splunk-rules-title" className="mt-1.5 truncate text-lg font-semibold text-gray-100">
              Saved searches and correlation rules
            </h2>
            <p className="mt-1 text-[11px] text-gray-500">
              {rules?.length ?? 0} persisted rules
            </p>
          </div>
          <div className="flex shrink-0 items-center gap-3">
            <div className="hidden text-right sm:block">
              <p className="text-[10px] uppercase tracking-wide text-gray-500">Catalog</p>
              <p className="mt-0.5 text-xl font-semibold tabular-nums text-cyan-300">
                {rules?.length ?? 0}
                <span className="ml-1 text-xs font-normal text-gray-500">rules</span>
              </p>
            </div>
            <div className="hidden items-center gap-1.5 rounded border border-[#374151] px-2 py-1 text-xs text-gray-300 md:flex">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              {enabledCount} enabled
            </div>
            <div className="hidden items-center gap-1.5 rounded border border-[#374151] px-2 py-1 text-xs text-gray-300 md:flex">
              <span className="h-1.5 w-1.5 rounded-full bg-gray-500" />
              {disabledCount} disabled
            </div>
            {latestRefresh && (
              <span className="hidden items-center gap-1 text-[11px] text-gray-500 lg:inline-flex">
                <Clock3 className="h-3 w-3" />
                {formatTimestamp(latestRefresh)}
              </span>
            )}
          <button
            type="button"
            onClick={onClose}
            aria-label="Close Splunk rule catalog"
            title="Close"
            className="rounded-md p-1.5 text-gray-400 transition-colors hover:bg-dark-40 hover:text-gray-200"
          >
            <X className="h-5 w-5" />
          </button>
          </div>
        </header>

        <div className="flex flex-col gap-3 border-b border-[#374151]/60 bg-dark-70 px-5 py-3 sm:flex-row sm:items-center">
          <label className="relative min-w-0 flex-1">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-gray-600" />
            <span className="sr-only">Search Splunk rules</span>
            <input
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              placeholder="Search rule name, SPL, or schedule"
              className="h-9 w-full rounded-md border border-[#374151] bg-dark-40 pl-9 pr-3 text-xs text-gray-200 outline-none placeholder:text-gray-600 focus:border-cyan-500/60"
            />
          </label>

          <div className="flex items-center rounded-md border border-[#374151] bg-dark-40 p-0.5">
            {(['all', 'enabled', 'disabled'] as const).map((filter) => (
              <button
                key={filter}
                type="button"
                onClick={() => setStatusFilter(filter)}
                className={clsx(
                  'px-3 py-1.5 text-[11px] transition-colors',
                  statusFilter === filter
                    ? 'bg-cyan-500/15 text-cyan-200'
                    : 'text-gray-500 hover:text-gray-300',
                )}
              >
                {filter === 'all' ? 'All' : filter[0].toUpperCase() + filter.slice(1)}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => void mutate()}
            disabled={isLoading}
            aria-label="Refresh persisted Splunk rules"
            title="Refresh persisted rules"
            className="flex h-9 w-9 items-center justify-center rounded-md border border-[#374151] text-gray-400 transition-colors hover:border-gray-500 hover:text-gray-100 disabled:opacity-50"
          >
            <RefreshCw className={clsx('h-4 w-4', isLoading && 'animate-spin')} />
          </button>
        </div>

        <div className="min-h-0 flex-1 overflow-auto">
          {error && (
            <div className="border-b border-red-500/20 bg-red-500/5 px-5 py-3 text-xs text-red-200">
              Rule catalog could not be loaded: {error instanceof Error ? error.message : String(error)}
            </div>
          )}

          {isLoading && !rules && (
            <div className="space-y-px bg-[#283242]">
              {[0, 1, 2, 3].map((item) => (
                <div key={item} className="h-20 animate-pulse bg-dark-70 px-5 py-4">
                  <div className="h-3 w-2/5 bg-dark-20" />
                  <div className="mt-3 h-2 w-3/5 bg-dark-20" />
                </div>
              ))}
            </div>
          )}

          {!isLoading && !error && visibleRules.length === 0 && (
            <div className="px-5 py-16 text-center">
              <ListFilter className="mx-auto h-7 w-7 text-gray-600" />
              <p className="mt-3 text-sm text-gray-300">No Splunk rules found</p>
              <p className="mt-1 text-xs text-gray-600">
                Sync the connector to persist the latest saved-search catalog.
              </p>
            </div>
          )}

          <div className="hidden grid-cols-[minmax(0,1fr)_minmax(150px,0.35fr)_minmax(120px,0.25fr)_auto] items-center border-b border-[#374151]/60 bg-dark-40 px-5 py-2 md:grid">
            <span className="text-[10px] uppercase tracking-wide text-gray-500">Rule</span>
            <span className="text-[10px] uppercase tracking-wide text-gray-500">Schedule</span>
            <span className="text-[10px] uppercase tracking-wide text-gray-500">Window</span>
            <span className="pr-6 text-[10px] uppercase tracking-wide text-gray-500">State</span>
          </div>
          <div data-testid="splunk-rule-list" className="divide-y divide-[#374151]/45">
            {visibleRules.map((rule) => (
              <details key={rule.rule_key} className="group bg-dark-60 open:bg-dark-50/60">
                <summary className="grid cursor-pointer list-none grid-cols-[minmax(0,1fr)_auto] gap-4 px-5 py-4 marker:content-none hover:bg-dark-60/60 md:grid-cols-[minmax(0,1fr)_minmax(150px,0.35fr)_minmax(120px,0.25fr)_auto] md:items-center">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span
                        className={clsx(
                          'h-2 w-2 flex-shrink-0 rounded-full',
                          rule.is_enabled ? 'bg-emerald-400' : 'bg-gray-600',
                        )}
                      />
                      <span className="truncate text-sm font-medium text-gray-200">
                        {rule.rule_name}
                      </span>
                    </div>
                    <p className="mt-1 truncate text-xs text-gray-500">
                      {rule.description ?? rule.description_template ?? 'No description'}
                    </p>
                  </div>
                  <div className="hidden min-w-0 md:block">
                    <p className="text-[10px] uppercase text-gray-600">Schedule</p>
                    <p className="mt-1 truncate font-mono text-[11px] text-gray-400">
                      {rule.cron_schedule ?? 'not scheduled'}
                    </p>
                  </div>
                  <div className="hidden md:block">
                    <p className="text-[10px] uppercase text-gray-600">Window</p>
                    <p className="mt-1 truncate font-mono text-[11px] text-gray-400">
                      {rule.dispatch_earliest ?? '—'} → {rule.dispatch_latest ?? '—'}
                    </p>
                  </div>
                  <div className="flex items-center gap-3">
                    <span
                      className={clsx(
                        'border px-2 py-0.5 text-[10px]',
                        rule.is_enabled
                          ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                          : 'border-gray-600/40 bg-gray-500/10 text-gray-400',
                      )}
                    >
                      {rule.is_enabled ? 'Enabled' : 'Disabled'}
                    </span>
                    <ChevronDown className="h-4 w-4 text-gray-600 transition-transform group-open:rotate-180" />
                  </div>
                </summary>
                <RuleDetails rule={rule} />
              </details>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
