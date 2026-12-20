'use client';

import { useEffect, useState, type ReactNode } from 'react';
import { clsx } from 'clsx';
import { Check, ChevronDown, Search, X } from 'lucide-react';
import type { AlertFacetItem, AlertFilterFacets, AlertFilters } from '@/lib/api';
import { MitreFilterCombobox } from '@/components/mitre/MitreFilterCombobox';

interface AlertsFilterBarProps {
  filters: AlertFilters;
  facets?: AlertFilterFacets;
  onChange: (next: AlertFilters) => void;
  /** Hide the removable chip row when it duplicates the active view summary. */
  hideChips?: boolean;
  /** Current result count for the active filters (shown next to the bar). */
  resultCount?: number;
}

const INPUT_PILL =
  'h-[38px] rounded-full border border-surface-border bg-surface-card px-4 text-xs text-fg-primary placeholder:text-fg-subtle focus:outline-none focus:ring-2 focus:ring-teal-20/30';

const BUTTON_PILL =
  'inline-flex h-[38px] items-center gap-1.5 rounded-full border bg-surface-card px-3.5 text-xs transition-colors';

const STAGE_OPTIONS = [
  'ingested',
  'triaged',
  'suppressed',
  'deduplicated',
  'investigating',
  'cased',
  'ready_for_jira',
  'jira_pushed',
];

const STAGE_LABELS: Record<string, string> = {
  deduplicated: 'Alert occurrence',
};

const STATUS_OPTIONS = ['new', 'triaged', 'investigating', 'in_progress', 'resolved', 'false_positive'];
const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'info'];
const DISPOSITION_OPTIONS = [
  'true_positive',
  'needs_review',
  'likely_benign',
  'false_positive',
  'benign',
  'escalate',
];

function humanize(value: string): string {
  return value.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

function stageLabel(value: string): string {
  return STAGE_LABELS[value] ?? humanize(value);
}

function facetCount(items: AlertFacetItem[] | undefined, value: string): number | undefined {
  return items?.find((item) => item.value.toLowerCase() === value.toLowerCase())?.count;
}

function Popover({
  label,
  active,
  badge,
  dashed,
  children,
  width = 'w-64',
}: {
  label: string;
  active?: boolean;
  badge?: number;
  dashed?: boolean;
  children: ReactNode;
  width?: string;
}) {
  const [open, setOpen] = useState(false);
  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className={clsx(
          BUTTON_PILL,
          active
            ? 'border-teal-20/70 bg-teal-20/10 text-teal-10'
            : clsx(
                'bg-surface-card text-fg-secondary hover:text-fg-primary',
                dashed ? 'border-dashed border-fg-subtle/60' : 'border-surface-border',
              ),
        )}
      >
        {label}
        {badge !== undefined && badge > 0 && (
          <span className="rounded-full bg-teal-20/20 px-1.5 text-[11px] tabular-nums">{badge}</span>
        )}
        <ChevronDown className="h-3.5 w-3.5" aria-hidden />
      </button>
      {open && (
        <>
          <div className="fixed inset-0 z-30" aria-hidden onClick={() => setOpen(false)} />
          <div
            className={clsx(
              'absolute right-0 top-full z-40 mt-2 max-h-[440px] overflow-y-auto rounded-2xl border border-surface-border bg-surface-card p-3 shadow-xl',
              width,
            )}
          >
            {children}
          </div>
        </>
      )}
    </div>
  );
}

function CheckRow({
  checked,
  onClick,
  label,
  count,
  indent,
}: {
  checked: boolean;
  onClick: () => void;
  label: string;
  count?: number;
  indent?: boolean;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={clsx(
        'flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs text-fg-primary hover:bg-surface-hover',
        indent && 'pl-6',
      )}
    >
      <span
        className={clsx(
          'flex h-4 w-4 shrink-0 items-center justify-center rounded border',
          checked ? 'border-teal-10 bg-teal-20/30 text-teal-10' : 'border-surface-border',
        )}
      >
        {checked && <Check className="h-3 w-3" aria-hidden />}
      </span>
      <span className="flex-1 truncate">{label}</span>
      {count !== undefined && (
        <span className="text-[11px] tabular-nums text-fg-subtle">
          {count.toLocaleString('en-US')}
        </span>
      )}
    </button>
  );
}

function RadioRow({
  checked,
  onClick,
  label,
  count,
}: {
  checked: boolean;
  onClick: () => void;
  label: string;
  count?: number | string;
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs text-fg-primary hover:bg-surface-hover"
    >
      <span
        className={clsx(
          'flex h-3.5 w-3.5 shrink-0 items-center justify-center rounded-full border',
          checked ? 'border-teal-10' : 'border-surface-border',
        )}
      >
        {checked && <span className="h-1.5 w-1.5 rounded-full bg-teal-10" />}
      </span>
      <span className="flex-1 truncate">{label}</span>
      {count !== undefined && (
        <span className="text-[11px] tabular-nums text-fg-subtle">
          {typeof count === 'number' ? count.toLocaleString('en-US') : count}
        </span>
      )}
    </button>
  );
}

function SectionLabel({ children }: { children: ReactNode }) {
  return (
    <p className="mt-2 px-2 text-[11px] font-gilroy-medium uppercase tracking-wide text-fg-subtle first:mt-0">
      {children}
    </p>
  );
}

function TextCommitInput({
  value,
  placeholder,
  onCommit,
  ariaLabel,
}: {
  value: string;
  placeholder: string;
  onCommit: (value: string) => void;
  ariaLabel: string;
}) {
  const [local, setLocal] = useState(value);
  const [synced, setSynced] = useState(value);
  if (value !== synced) {
    setSynced(value);
    setLocal(value);
  }
  const commit = () => {
    if (local.trim() !== value.trim()) onCommit(local.trim());
  };
  return (
    <input
      type="text"
      value={local}
      onChange={(e) => setLocal(e.target.value)}
      onBlur={commit}
      onKeyDown={(e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          commit();
          (e.target as HTMLInputElement).blur();
        }
      }}
      placeholder={placeholder}
      aria-label={ariaLabel}
      className="h-8 w-full rounded-lg border border-surface-border bg-surface-card px-2.5 text-xs text-fg-primary placeholder:text-fg-subtle focus:outline-none focus:ring-2 focus:ring-teal-20/30"
    />
  );
}

function toggleValue(list: string[] | undefined, value: string): string[] | undefined {
  const current = list ?? [];
  const next = current.includes(value)
    ? current.filter((item) => item !== value)
    : [...current, value];
  return next.length > 0 ? next : undefined;
}

export function AlertsFilterBar({
  filters,
  facets,
  onChange,
  hideChips = false,
  resultCount,
}: AlertsFilterBarProps) {
  const patch = (next: Partial<AlertFilters>) =>
    onChange({ ...filters, ...next, page: 1 });

  // Debounced search box.
  const [query, setQuery] = useState(filters.search ?? '');
  const [syncedSearch, setSyncedSearch] = useState(filters.search);
  if (filters.search !== syncedSearch) {
    setSyncedSearch(filters.search);
    setQuery(filters.search ?? '');
  }
  useEffect(() => {
    const next = query.trim() || undefined;
    if (next === (filters.search || undefined)) return;
    const id = window.setTimeout(
      () => onChange({ ...filters, search: next, page: 1 }),
      400,
    );
    return () => window.clearTimeout(id);
  }, [query, filters, onChange]);

  const stageOptions = [
    ...STAGE_OPTIONS,
    ...new Set(
      (facets?.stage ?? [])
        .map((facet) => facet.value)
        .filter((value) => !STAGE_OPTIONS.includes(value)),
    ),
  ];
  const statusOptions = [
    ...new Set([...(facets?.status.map((f) => f.value) ?? []), ...STATUS_OPTIONS]),
  ];
  const severityOptions = [
    ...new Set([...(facets?.severity.map((f) => f.value) ?? []), ...SEVERITY_OPTIONS]),
  ];
  const dispositionOptions = [
    ...new Set([
      ...(facets?.disposition.map((f) => f.value) ?? []),
      ...DISPOSITION_OPTIONS,
    ]),
  ];
  const resolvedByOptions = ['human', 'ai', 'system', 'rule'];

  const selectedStages = filters.stage ?? [];
  const selectedStatuses = filters.statuses ?? [];
  const selectedSeverities = filters.severities ?? [];
  const selectedDispositions = filters.dispositions ?? [];
  const selectedConfidence = filters.confidence ?? [];
  const selectedResolvedBy = filters.resolved_by ?? [];
  const selectedRules = filters.rule ?? [];
  const selectedTags = filters.tag ?? [];

  // Active filter chips.
  const chips: { key: string; label: string; remove: () => void }[] = [];
  const addListChip = (
    key: string,
    label: string,
    values: string[] | undefined,
    clear: () => void,
  ) => {
    if (values && values.length > 0) {
      chips.push({
        key,
        label: `${label}: ${values.map(humanize).join(', ')}`,
        remove: clear,
      });
    }
  };
  addListChip('stage', 'Stage', filters.stage, () => patch({ stage: undefined }));
  addListChip('statuses', 'Status', filters.statuses, () => patch({ statuses: undefined }));
  addListChip('severities', 'Severity', filters.severities, () =>
    patch({ severities: undefined }),
  );
  addListChip('dispositions', 'AI verdict', filters.dispositions, () =>
    patch({ dispositions: undefined }),
  );
  addListChip('confidence', 'Confidence', filters.confidence, () =>
    patch({ confidence: undefined }),
  );
  addListChip('resolved_by', 'Closed by', filters.resolved_by, () =>
    patch({ resolved_by: undefined }),
  );
  addListChip('rule', 'Rule', filters.rule, () => patch({ rule: undefined }));
  addListChip('mitre_tactic', 'Tactic', filters.mitre_tactic, () =>
    patch({ mitre_tactic: undefined }),
  );
  addListChip('mitre_technique', 'Technique', filters.mitre_technique, () =>
    patch({ mitre_technique: undefined }),
  );
  addListChip('tag', 'Tag', filters.tag, () => patch({ tag: undefined }));
  if (filters.case && filters.case !== 'any') {
    const caseLabel =
      filters.case === 'none'
        ? 'No case'
        : filters.case === 'in'
          ? 'In a case'
          : filters.case.startsWith('id:')
            ? `Case ${filters.case.slice(3, 11)}`
            : `Case ${filters.case.slice(0, 8)}`;
    chips.push({ key: 'case', label: `Case: ${caseLabel}`, remove: () => patch({ case: undefined }) });
  }
  if (filters.duplicates) {
    const label =
      filters.duplicates === 'hide'
        ? 'Hide duplicates'
        : filters.duplicates === 'only'
          ? 'Only duplicates'
          : 'Only alerts that have duplicates';
    chips.push({
      key: 'duplicates',
      label: `Duplicates: ${label}`,
      remove: () => patch({ duplicates: undefined }),
    });
  }
  if (filters.host) {
    chips.push({ key: 'host', label: `Host: ${filters.host}`, remove: () => patch({ host: undefined }) });
  }
  if (filters.user) {
    chips.push({ key: 'user', label: `User: ${filters.user}`, remove: () => patch({ user: undefined }) });
  }
  if (filters.assigned_to) {
    chips.push({
      key: 'assigned_to',
      label: `Assigned: ${filters.assigned_to}`,
      remove: () => patch({ assigned_to: undefined }),
    });
  }
  if (filters.signal) {
    chips.push({
      key: 'signal',
      label: filters.signal === 'only' ? 'Signal: only' : 'Signal: excluded',
      remove: () => patch({ signal: undefined }),
    });
  }

  const hasAnyFilter = chips.length > 0 || Boolean(filters.search);

  const selectedLabel = (prefix: string, values: string[]) =>
    values.length > 0 ? `${prefix}: ${values.map(humanize).join(', ')}` : prefix;

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        <label className="relative min-w-[220px] flex-[1_1_240px] max-w-[320px]">
          <Search
            className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-subtle"
            strokeWidth={1.5}
            aria-hidden
          />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search alerts, host, user, rule…"
            aria-label="Search alerts"
            className={clsx(INPUT_PILL, 'w-full pl-9')}
          />
        </label>

        <div className="flex flex-wrap items-center gap-2">
          <Popover
            label={selectedLabel('Stage', selectedStages)}
            active={selectedStages.length > 0}
            badge={selectedStages.length}
            width="w-60"
          >
            <SectionLabel>Stage</SectionLabel>
            {stageOptions.map((value) => (
              <CheckRow
                key={value}
                checked={selectedStages.includes(value)}
                onClick={() => patch({ stage: toggleValue(selectedStages, value) })}
                label={stageLabel(value)}
                count={facetCount(facets?.stage, value)}
              />
            ))}
          </Popover>

          <Popover
            label={selectedLabel('Status', selectedStatuses)}
            active={selectedStatuses.length > 0}
            badge={selectedStatuses.length}
          >
            <SectionLabel>Status</SectionLabel>
            {statusOptions.map((value) => (
              <CheckRow
                key={value}
                checked={selectedStatuses.includes(value)}
                onClick={() => patch({ statuses: toggleValue(selectedStatuses, value) })}
                label={humanize(value)}
                count={facetCount(facets?.status, value)}
              />
            ))}
          </Popover>

          <Popover
            label={selectedLabel('Severity', selectedSeverities)}
            active={selectedSeverities.length > 0}
            badge={selectedSeverities.length}
          >
            <SectionLabel>Severity</SectionLabel>
            {severityOptions.map((value) => (
              <CheckRow
                key={value}
                checked={selectedSeverities.includes(value)}
                onClick={() => patch({ severities: toggleValue(selectedSeverities, value) })}
                label={humanize(value)}
                count={facetCount(facets?.severity, value)}
              />
            ))}
          </Popover>

          <Popover
            label={
              filters.case === 'none'
                ? 'Case: none'
                : filters.case === 'in'
                  ? 'Case: in'
                  : filters.case?.startsWith('id:')
                    ? 'Case: 1'
                    : 'Case'
            }
            active={Boolean(filters.case && filters.case !== 'any')}
            dashed
            width="w-72"
          >
            <SectionLabel>Case</SectionLabel>
            <RadioRow
              checked={!filters.case || filters.case === 'any'}
              onClick={() => patch({ case: undefined })}
              label="Any"
            />
            <RadioRow
              checked={filters.case === 'none'}
              onClick={() => patch({ case: 'none' })}
              label="No case"
              count={facets?.case.none}
            />
            <RadioRow
              checked={filters.case === 'in'}
              onClick={() => patch({ case: 'in' })}
              label="In a case"
              count={facets?.case.in}
            />
            {facets?.cases && facets.cases.length > 0 && (
              <>
                <SectionLabel>In case…</SectionLabel>
                {facets.cases.map((item) => (
                  <RadioRow
                    key={item.value}
                    checked={filters.case === item.value}
                    onClick={() => patch({ case: item.value })}
                    label={item.label}
                    count={item.count}
                  />
                ))}
              </>
            )}
          </Popover>

          <Popover
            label="AI verdict"
            active={selectedDispositions.length + selectedConfidence.length > 0}
            badge={selectedDispositions.length + selectedConfidence.length}
            dashed
            width="w-72"
          >
            <SectionLabel>AI disposition</SectionLabel>
            {dispositionOptions.map((value) => (
              <CheckRow
                key={value}
                checked={selectedDispositions.includes(value)}
                onClick={() =>
                  patch({ dispositions: toggleValue(selectedDispositions, value) })
                }
                label={value === 'waiting' ? 'No verdict' : humanize(value)}
                count={facetCount(facets?.disposition, value)}
              />
            ))}
            <SectionLabel>Confidence</SectionLabel>
            {['high', 'medium', 'low'].map((value) => (
              <CheckRow
                key={value}
                checked={selectedConfidence.includes(value)}
                onClick={() => patch({ confidence: toggleValue(selectedConfidence, value) })}
                label={humanize(value)}
                count={facetCount(facets?.confidence, value)}
              />
            ))}
          </Popover>

          <MitreFilterCombobox
            filters={filters}
            facets={facets}
            onChange={patch}
            dashed
          />

          <Popover
            label={
              filters.duplicates === 'hide'
                ? 'Duplicates: hide'
                : filters.duplicates === 'only'
                  ? 'Duplicates: only'
                  : filters.duplicates === 'has'
                    ? 'Duplicates: has'
                    : 'Duplicates'
            }
            active={Boolean(filters.duplicates)}
            dashed
            width="w-80"
          >
            <SectionLabel>Duplicates</SectionLabel>
            <RadioRow
              checked={!filters.duplicates || filters.duplicates === 'hide'}
              onClick={() => patch({ duplicates: 'hide' })}
              label="Hide duplicates"
              count={facets ? `${(facets.duplicates.hide ?? 0).toLocaleString('en-US')} shown` : undefined}
            />
            <RadioRow
              checked={filters.duplicates === 'only'}
              onClick={() => patch({ duplicates: 'only' })}
              label="Only duplicates"
              count={facets?.duplicates.only}
            />
            <RadioRow
              checked={filters.duplicates === 'has'}
              onClick={() => patch({ duplicates: 'has' })}
              label="Only alerts that have duplicates"
              count={facets?.duplicates.has}
            />
            <p className="mt-2 px-2 text-[11px] leading-relaxed text-fg-subtle">
              A row with duplicates shows ×N and the variety inside (processes,
              hashes, users). “Show members” opens the whole group.
            </p>
          </Popover>

          <Popover
            label={
              filters.signal === 'only'
                ? 'Signal: only'
                : filters.signal === 'exclude'
                  ? 'Signal: exclude'
                  : 'Signal'
            }
            active={Boolean(filters.signal)}
            dashed
            width="w-80"
          >
            <SectionLabel>Signal (Risk / RBA)</SectionLabel>
            <RadioRow
              checked={!filters.signal}
              onClick={() => patch({ signal: undefined })}
              label="Any"
            />
            <RadioRow
              checked={filters.signal === 'only'}
              onClick={() => patch({ signal: 'only' })}
              label="Only Risk signals"
              count={facets?.signal?.only}
            />
            <RadioRow
              checked={filters.signal === 'exclude'}
              onClick={() => patch({ signal: 'exclude' })}
              label="Exclude Risk signals"
              count={facets?.signal?.exclude}
            />
            <p className="mt-2 px-2 text-[11px] leading-relaxed text-fg-subtle">
              Signals are aggregated Risk alerts (Rule starts with “Risk -”).
              They show a Signal badge and are summaries, not evidence. Attach
              them to the case of the same host or user.
            </p>
          </Popover>

          <Popover
            label="More"
            active={
              selectedRules.length +
                selectedResolvedBy.length +
                selectedTags.length +
                (filters.host ? 1 : 0) +
                (filters.user ? 1 : 0) +
                (filters.assigned_to ? 1 : 0) >
              0
            }
            dashed
            width="w-80"
          >
            <SectionLabel>Rule</SectionLabel>
            <div className="max-h-40 overflow-y-auto">
              {(facets?.rules ?? []).length === 0 && (
                <p className="px-2 py-1 text-xs text-fg-subtle">No rules in the current filter.</p>
              )}
              {(facets?.rules ?? []).map((item) => (
                <CheckRow
                  key={item.value}
                  checked={selectedRules.includes(item.value)}
                  onClick={() => patch({ rule: toggleValue(selectedRules, item.value) })}
                  label={item.label}
                  count={item.count}
                />
              ))}
            </div>
            <SectionLabel>Host</SectionLabel>
            <div className="px-2 pb-1">
              <TextCommitInput
                value={filters.host ?? ''}
                placeholder="win-dc-807"
                ariaLabel="Filter by host"
                onCommit={(value) => patch({ host: value || undefined })}
              />
            </div>
            <SectionLabel>User</SectionLabel>
            <div className="px-2 pb-1">
              <TextCommitInput
                value={filters.user ?? ''}
                placeholder="administrator"
                ariaLabel="Filter by user"
                onCommit={(value) => patch({ user: value || undefined })}
              />
            </div>
            <SectionLabel>Resolved by</SectionLabel>
            {resolvedByOptions.map((value) => (
              <CheckRow
                key={value}
                checked={selectedResolvedBy.includes(value)}
                onClick={() =>
                  patch({ resolved_by: toggleValue(selectedResolvedBy, value) })
                }
                label={value === 'ai' ? 'AI' : humanize(value)}
                count={facetCount(facets?.resolved_by, value)}
              />
            ))}
            <SectionLabel>Tag</SectionLabel>
            <div className="px-2 pb-1">
              <TextCommitInput
                value={selectedTags.join(', ')}
                placeholder="false_positive, reopened_by_human"
                ariaLabel="Filter by tags (comma separated)"
                onCommit={(value) => {
                  const tags = value
                    .split(',')
                    .map((tag) => tag.trim())
                    .filter(Boolean);
                  patch({ tag: tags.length ? tags : undefined });
                }}
              />
            </div>
            <SectionLabel>Assigned to</SectionLabel>
            <div className="px-2 pb-1">
              <select
                aria-label="Assigned to"
                value={filters.assigned_to ?? ''}
                onChange={(e) => patch({ assigned_to: e.target.value || undefined })}
                className="h-8 w-full rounded-lg border border-surface-border bg-surface-card px-2 text-xs text-fg-primary"
              >
                <option value="">Any</option>
                <option value="me">Me</option>
                <option value="none">Unassigned</option>
              </select>
            </div>
          </Popover>
        </div>
        {resultCount !== undefined && (
          <span
            className="ml-auto inline-flex h-[38px] items-center rounded-full border border-surface-border bg-surface-card px-3.5 text-xs text-fg-secondary tabular-nums"
            data-testid="alerts-result-count"
          >
            {resultCount.toLocaleString('en-US')}{' '}
            {resultCount === 1 ? 'result' : 'results'}
          </span>
        )}
      </div>

      {!hideChips && hasAnyFilter && (
        <div className="flex flex-wrap items-center gap-1.5">
          {chips.map((chip) => (
            <span
              key={chip.key}
              className="inline-flex items-center gap-1 rounded-full border border-surface-border bg-surface-card px-2.5 py-1 text-[11px] text-fg-secondary"
            >
              {chip.label}
              <button
                type="button"
                onClick={chip.remove}
                aria-label={`Remove ${chip.key} filter`}
                className="text-fg-subtle hover:text-fg-primary"
              >
                <X className="h-3 w-3" aria-hidden />
              </button>
            </span>
          ))}
          <button
            type="button"
            onClick={() =>
              onChange({
                page: 1,
                pageSize: filters.pageSize ?? 25,
                sort: filters.sort,
              })
            }
            className="ml-1 text-[11px] text-teal-10 hover:underline"
          >
            Clear
          </button>
        </div>
      )}
    </div>
  );
}
