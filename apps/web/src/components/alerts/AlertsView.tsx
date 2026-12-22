'use client';

import { useCallback, useEffect, useMemo, useRef, useState, type CSSProperties } from 'react';
import useSWR from 'swr';
import Link from 'next/link';
import { useRouter, useSearchParams } from 'next/navigation';
import toast from 'react-hot-toast';
import { clsx } from 'clsx';
import { format, formatDistanceToNow } from 'date-fns';
import { ChevronLeft, ChevronRight } from 'lucide-react';
import {
  alertsApi,
  type Alert,
  type AlertFilters,
} from '@/lib/api';
import { useMitreCatalog } from '@/lib/mitreCatalog';
import { TACTICS } from '@/lib/mitreTactics';
import { HoverTooltip } from '@/components/ui/HoverTooltip';
import { EntityRiskQueue } from './EntityRiskQueue';
import { CreateCaseModal } from './CreateCaseModal';
import { EmptyState, EmptyStateIcons } from '@/components/ui/EmptyState';
import { ErrorState } from '@/components/ui/ErrorState';
import { Card } from '@/components/dashboard/ui';
import { AlertsViewsBar } from './AlertsViewsBar';
import { AlertsFilterBar } from './AlertsFilterBar';
import {
  DEFAULT_VIEW_ID,
  filtersFromSearchParams,
  filtersToSearchParams,
  facetFilters,
  getSystemView,
  type SystemViewDef,
} from './alertsSystemViews';

// ─── Config ───────────────────────────────────────────────────────────────────

function tint(hex: string, text = hex): CSSProperties {
  return { borderColor: `${hex}B3`, backgroundColor: `${hex}1F`, color: text };
}

const PILL =
  'inline-flex items-center justify-center whitespace-nowrap rounded-md border px-2 py-[3px] text-[11px] leading-none';

const SEVERITY_CONFIG = {
  critical: { label: 'Critical', hex: '#FD4E4E' },
  high: { label: 'High', hex: '#F98B3E' },
  medium: { label: 'Medium', hex: '#F2AC49', text: '#D98A1E' },
  low: { label: 'Low', hex: '#4FD2C2', text: '#1C9E8F' },
  info: { label: 'Info', hex: '#939DAD' },
} as const;

const SEVERITY_EDGE: Record<string, string> = {
  critical: '#FD4E4E',
  high: '#F98B3E',
  medium: '#F2AC49',
  low: '#4FD2C2',
  info: '#939DAD',
};

const SEVERITY_TOOLTIP =
  'Severity from the detection rule (Critical > High > Medium > Low). AI confidence is shown separately.';

function humanize(value: string): string {
  return value.replace(/_/g, ' ');
}

function humanizeTactic(value: string): string {
  return value
    .replace(/[-_]/g, ' ')
    .replace(/\b\w/g, (char) => char.toUpperCase());
}

function SeverityBadge({ severity }: { severity: string }) {
  const cfg =
    SEVERITY_CONFIG[severity as keyof typeof SEVERITY_CONFIG] || SEVERITY_CONFIG.info;
  return (
    <span
      className="inline-flex min-w-[58px] items-center justify-center rounded-md px-2.5 py-1 text-[12px] font-gilroy-medium"
      style={{
        backgroundColor: `${cfg.hex}26`,
        color: 'text' in cfg ? cfg.text : cfg.hex,
      }}
      title={SEVERITY_TOOLTIP}
    >
      {cfg.label}
    </span>
  );
}

function Chip({
  children,
  title,
  className,
}: {
  children: React.ReactNode;
  title?: string;
  className?: string;
}) {
  return (
    <span
      title={title}
      className={clsx(
        'inline-flex items-center rounded-full border border-surface-border bg-surface-subtle px-2 py-0.5 text-[11px] text-fg-secondary',
        className,
      )}
    >
      {children}
    </span>
  );
}

function alertConfidence(alert: Alert): number | null {
  const verdict = alert.aiVerdict;
  return verdict?.confidence ?? alert.confidenceScore ?? null;
}

// ─── Default row ──────────────────────────────────────────────────────────────

/** Compact raw SIDs for the context line; the tooltip keeps the full value. */
function displayContextPart(part: string): string {
  if (/^s-1-\d+-\d+-/i.test(part)) {
    return part.replace(/^(s-1-\d+-\d+)-.*-(\d+)$/i, '$1-…-$2');
  }
  return part;
}

function buildContextParts({
  ctx,
  techniqueId,
  techniqueName,
  riskBits = [],
  includeArtifact = true,
}: {
  ctx: Alert['context'];
  techniqueId?: string;
  techniqueName?: string;
  riskBits?: string[];
  includeArtifact?: boolean;
}): string[] {
  const techniquePart = techniqueId
    ? `${techniqueId}${techniqueName ? ` ${techniqueName}` : ''}`
    : undefined;
  // Identity/cloud alerts show user · src IP · app · country · technique.
  // Technique stays BEFORE artifact so a truncated row never hides MITRE
  // context; duplicate parts are removed after ordering (keep both rules when
  // editing; see docs/plans/REPORT-20261220-alerts-grouping-dedupe-fa.md).
  const identityContext = Boolean(ctx?.app || ctx?.country);
  const rawParts = identityContext
    ? [
        ctx?.user,
        ctx?.src_ip,
        ctx?.app,
        ctx?.country,
        ...riskBits,
        techniquePart,
      ]
    : [
        ctx?.host,
        ctx?.user,
        ...riskBits,
        techniquePart,
        includeArtifact ? ctx?.artifact : undefined,
      ];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of rawParts) {
    const text = part ? String(part).trim() : '';
    if (!text) continue;
    const key = text.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(text);
  }
  return out;
}

function AlertRow({
  alert,
  density,
  techniqueNames,
  isGroupView,
  isDuplicatesView,
  reopening,
  onReopen,
  onShowMembers,
  onOpenGroup,
  onCaseAction,
}: {
  alert: Alert;
  density: 'comfortable' | 'compact';
  techniqueNames: Map<string, string>;
  isGroupView: boolean;
  isDuplicatesView: boolean;
  reopening: boolean;
  onReopen: (alert: Alert) => void;
  onShowMembers: (alertId: string) => void;
  onOpenGroup: (alertId: string) => void;
  onCaseAction: (alert: Alert) => void;
}) {
  const router = useRouter();
  const href = `/alerts/${alert.id}`;
  const ctx = alert.context;
  const techniqueId =
    ctx?.technique_id || alert.mitreAttack?.[0]?.techniqueId || undefined;
  const techniqueName =
    ctx?.technique_name ||
    (techniqueId ? techniqueNames.get(techniqueId.toUpperCase()) : undefined) ||
    undefined;
  const isSignal = /^Risk -/i.test(alert.ruleName || alert.title || '');
  const riskBits = isSignal
    ? [
        ctx?.risk_score !== null && ctx?.risk_score !== undefined
          ? `risk ${Number(ctx.risk_score).toLocaleString('en-US')}`
          : undefined,
        ctx?.rule_count
          ? `${ctx.rule_count} ${ctx.rule_count === 1 ? 'rule' : 'rules'}`
          : undefined,
      ].filter((part): part is string => Boolean(part))
    : [];
  const contextParts = buildContextParts({
    ctx,
    techniqueId,
    techniqueName,
    riskBits,
  });

  const verdict = alert.aiVerdict;
  const disposition = verdict?.disposition ?? alert.disposition ?? null;
  const confidence = verdict?.confidence ?? alert.confidenceScore ?? null;
  const confidenceLabel = verdict?.confidence_label ?? alert.confidenceLabel ?? null;
  const reason = verdict?.one_line_reason ?? null;

  const occurrence = Math.max(
    1,
    alert.occurrenceCount ?? alert.dupSummary?.count ?? 1,
  );
  const dup = alert.dupSummary;
  const varietyBadges: string[] = [];
  if (dup?.distinct_processes && dup.distinct_processes > 1) {
    varietyBadges.push(`${dup.distinct_processes} processes`);
  }
  if (dup?.distinct_hashes && dup.distinct_hashes > 1) {
    varietyBadges.push(`${dup.distinct_hashes} hashes`);
  }
  if (dup?.distinct_users && dup.distinct_users > 1) {
    varietyBadges.push(`${dup.distinct_users} users`);
  }

  const rawStatus = String(alert.status || '');
  const resolvedByAi =
    alert.resolvedByType === 'ai' ||
    ((rawStatus === 'resolved' ||
      rawStatus === 'false_positive' ||
      rawStatus === 'closed') &&
      alert.resolvedByType !== 'human');
  const resolvedByHuman = alert.resolvedByType === 'human';

  const timeLabel = (() => {
    const first = alert.firstSeen || alert.createdAt;
    const last = alert.lastSeen || alert.updatedAt || alert.createdAt;
    if (occurrence > 1 && first && last) {
      try {
        return `${format(new Date(first), 'HH:mm')} – ${format(new Date(last), 'HH:mm')}`;
      } catch {
        /* fall through */
      }
    }
    return formatDistanceToNow(new Date(alert.createdAt), { addSuffix: true });
  })();

  return (
    <div
      onClick={(e) => {
        if ((e.target as HTMLElement).closest('a,button')) return;
        router.push(href);
      }}
      className={clsx(
        'flex cursor-pointer gap-3 rounded-xl border border-surface-border border-l-[3px] bg-surface-card transition-colors hover:bg-surface-subtle',
        density === 'compact' ? 'px-4 py-2.5' : 'px-4 py-3.5',
      )}
      style={{ borderLeftColor: SEVERITY_EDGE[alert.severity] ?? SEVERITY_EDGE.info }}
    >
      <div className="pt-0.5">
        <SeverityBadge severity={alert.severity} />
      </div>

      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-1.5">
          <Link
            href={href}
            className="truncate text-[15px] text-fg-primary hover:text-teal-10"
            title={alert.title}
          >
            {alert.title}
          </Link>
          {occurrence > 1 && (
            <span
              className="inline-flex items-center rounded-md border border-teal-20/50 bg-teal-20/10 px-1.5 py-0.5 text-[11px] font-gilroy-medium text-teal-10 tabular-nums"
              title={`${occurrence.toLocaleString('en-US')} occurrences grouped into this row`}
            >
              ×{occurrence.toLocaleString('en-US')}
            </span>
          )}
          {varietyBadges.slice(0, 2).map((badge) => (
            <Chip key={badge} title="Variety inside this duplicate group">
              {badge}
            </Chip>
          ))}
          {isSignal && (
            <Chip
              className="border-[#F5C451]/70 bg-[#FEF0C7] text-[#6B2C0A]"
              title="Risk-Based Alerting / Risk rule signal"
            >
              Signal
            </Chip>
          )}
        </div>

        {contextParts.length > 0 && (
          <p
            className="mt-1 truncate text-xs text-fg-secondary"
            title={contextParts.join(' · ')}
          >
            {contextParts.map(displayContextPart).join(' · ')}
          </p>
        )}
        {isDuplicatesView && (
          <p
            className="mt-1 truncate text-[11px] text-fg-muted"
            title={`Duplicate of ${alert.ruleName || alert.title}${ctx?.host ? `, ${ctx.host}` : ''}`}
          >
            Duplicate of {alert.ruleName || alert.title}
            {ctx?.host ? `, ${ctx.host}` : ''}
          </p>
        )}

        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
          {(disposition || confidence !== null) && !resolvedByAi && (
            <Chip
              title="AI verdict and confidence"
              className="border-[#7B5EE6]/30 bg-[#7B5EE6]/10 text-[#5B3FD1]"
            >
              AI: {disposition ? humanize(disposition) : 'unrated'}
              {confidence !== null ? ` · ${Math.round(confidence)}%` : ''}
            </Chip>
          )}
          {dup?.rare_count && dup.rare_count > 0 ? (
            <Chip
              title="Members whose process/hash is rare inside this burst"
              className="border-[#F5C451]/70 bg-[#FEF0C7] text-[#6B2C0A]"
            >
              Rare member: {dup.rare_count}
            </Chip>
          ) : null}
          {resolvedByAi && (
            <span className="inline-flex flex-wrap items-center gap-1.5 text-[11px] text-fg-secondary">
              <span className="inline-flex items-center rounded-full border border-[#939DAD]/50 bg-[#939DAD]/10 px-2 py-0.5 font-gilroy-medium text-fg-secondary">
                Closed by AI
              </span>
              {confidence !== null && (
                <span className="tabular-nums">
                  {Math.round(confidence)}%{confidenceLabel ? ` · ${confidenceLabel}` : ''}
                </span>
              )}
              {reason && <span className="truncate text-fg-muted">· {reason}</span>}
            </span>
          )}
          {resolvedByHuman && (
            <Chip className="border-[#4ADE80]/50 bg-[#4ADE80]/10 text-[#16A34A]">
              Resolved by human
            </Chip>
          )}
          {resolvedByAi && (
            <button
              type="button"
              disabled={reopening}
              onClick={(e) => {
                e.stopPropagation();
                onReopen(alert);
              }}
              className="inline-flex items-center rounded-md border border-teal-20/70 bg-teal-20/10 px-2 py-1 text-[11px] text-teal-10 transition-colors hover:bg-teal-20/20 disabled:opacity-50"
              title="Reopen: return this alert to Needs attention"
            >
              {reopening ? 'Reopening…' : 'Reopen'}
            </button>
          )}
        </div>
      </div>

      <div className="flex shrink-0 flex-col items-end gap-1.5 pl-2 text-right">
        <span className="whitespace-nowrap text-[11px] text-fg-muted" suppressHydrationWarning>
          {timeLabel}
        </span>
        <span
          className="max-w-[220px] truncate whitespace-nowrap text-[11px] text-fg-subtle"
          title={
            alert.caseId
              ? `${alert.caseNumber ? `${alert.caseNumber} · ` : ''}${alert.caseTitle ?? ''}`.trim() || undefined
              : undefined
          }
        >
          {alert.caseId
            ? `Case ${alert.caseId.slice(0, 8)}${alert.caseTitle ? ` · ${alert.caseTitle}` : ''}`
            : 'No case'}
        </span>
        <div className="flex items-center gap-1.5">
          {occurrence > 1 && !isGroupView && !isDuplicatesView && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onShowMembers(alert.id);
              }}
              className="inline-flex items-center justify-center whitespace-nowrap rounded-md border border-surface-border bg-surface-card px-2 py-[3px] text-[11px] leading-none text-fg-muted transition-colors hover:border-teal-20/60 hover:text-teal-10"
              title="Open the whole duplicate group"
            >
              Show members
            </button>
          )}
          {isDuplicatesView ? (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onOpenGroup(alert.canonicalAlertId ?? alert.id);
              }}
              className={clsx(
                PILL,
                'border-teal-20/70 bg-teal-20/10 text-teal-10 transition-colors hover:bg-teal-20/20',
              )}
              title="Open the kept alert's duplicate group"
            >
              Open group
            </button>
          ) : alert.caseId ? (
            <Link
              href={`/cases/${alert.caseId}`}
              className={clsx(
                PILL,
                'border-teal-20/70 bg-teal-20/10 text-teal-10 transition-colors hover:bg-teal-20/20',
              )}
            >
              Open case
            </Link>
          ) : (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                onCaseAction(alert);
              }}
              className={clsx(
                PILL,
                'border-teal-20/70 bg-teal-20/10 text-teal-10 transition-colors hover:bg-teal-20/20',
              )}
              title={
                isSignal
                  ? 'Attach this signal to a case (existing case workflow)'
                  : occurrence > 1
                    ? `Create a case from all ${occurrence.toLocaleString('en-US')} alerts in this group (existing case workflow)`
                    : 'Create a case from this alert (existing case workflow)'
              }
            >
              {isSignal
                ? 'Attach to case'
                : occurrence > 1
                  ? `Create case from ${occurrence.toLocaleString('en-US')} alerts`
                  : 'Create case'}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

// ─── Audit row (AI-closed views) ──────────────────────────────────────────────

function AuditRow({
  alert,
  techniqueNames,
  reopening,
  onReopen,
}: {
  alert: Alert;
  techniqueNames: Map<string, string>;
  reopening: boolean;
  onReopen: (alert: Alert) => void;
}) {
  const router = useRouter();
  const href = `/alerts/${alert.id}`;
  const ctx = alert.context;
  const techniqueId =
    ctx?.technique_id || alert.mitreAttack?.[0]?.techniqueId || undefined;
  const techniqueName =
    ctx?.technique_name ||
    (techniqueId ? techniqueNames.get(techniqueId.toUpperCase()) : undefined) ||
    undefined;
  const severityLabel =
    SEVERITY_CONFIG[alert.severity as keyof typeof SEVERITY_CONFIG]?.label ||
    alert.severity;
  const contextParts = [
    ...buildContextParts({
      ctx,
      techniqueId,
      techniqueName,
      includeArtifact: false,
    }),
    severityLabel,
  ];

  const occurrence = Math.max(
    1,
    alert.occurrenceCount ?? alert.dupSummary?.count ?? 1,
  );
  const verdict = alert.aiVerdict;
  const disposition = verdict?.disposition ?? alert.disposition ?? 'likely_benign';
  const confidence = Math.max(0, Math.min(100, alertConfidence(alert) ?? 0));
  const confidenceLabel = verdict?.confidence_label ?? alert.confidenceLabel ?? null;
  const reason = verdict?.one_line_reason ?? 'Closed by AI without a written reason.';
  const barColor =
    confidence >= 80 ? '#1C9E8F' : confidence >= 50 ? '#D98A1E' : '#C2410C';

  return (
    <div
      onClick={(e) => {
        if ((e.target as HTMLElement).closest('a,button')) return;
        router.push(href);
      }}
      className="flex cursor-pointer items-center gap-4 rounded-xl border border-surface-border bg-surface-card px-4 py-3.5 transition-colors hover:bg-surface-subtle"
    >
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-1.5">
          <Link
            href={href}
            className="min-w-0 truncate text-[15px] text-fg-primary hover:text-teal-10"
            title={alert.title}
          >
            {alert.title}
          </Link>
          {occurrence > 1 && (
            <span
              className="inline-flex shrink-0 items-center rounded-md border border-teal-20/50 bg-teal-20/10 px-1.5 py-0.5 text-[11px] font-gilroy-medium text-teal-10 tabular-nums"
              title={`${occurrence.toLocaleString('en-US')} occurrences grouped into this row`}
            >
              ×{occurrence.toLocaleString('en-US')}
            </span>
          )}
        </div>
        {contextParts.length > 0 && (
          <p className="mt-1 truncate text-xs text-fg-secondary" title={contextParts.join(' · ')}>
            {contextParts.join(' · ')}
          </p>
        )}
      </div>

      <div className="w-[120px] shrink-0 text-xs text-fg-secondary">
        {humanize(disposition)}
      </div>

      <div className="w-[150px] shrink-0">
        <div className="h-1.5 w-full overflow-hidden rounded-full bg-surface-hover">
          <div
            className="h-full rounded-full"
            style={{ width: `${confidence}%`, backgroundColor: barColor }}
          />
        </div>
        <p className="mt-1 text-[11px] text-fg-secondary tabular-nums">
          {Math.round(confidence)}%{confidenceLabel ? ` · ${confidenceLabel}` : ''}
        </p>
      </div>

      <div className="min-w-0 flex-1 text-xs leading-relaxed text-fg-secondary">
        {reason}
      </div>

      <div className="flex w-[90px] shrink-0 justify-end">
        <button
          type="button"
          disabled={reopening}
          onClick={(e) => {
            e.stopPropagation();
            onReopen(alert);
          }}
          className="inline-flex items-center justify-center rounded-lg border border-[#FD4E4E]/70 bg-surface-card px-3 py-1.5 text-xs font-gilroy-medium text-[#D93636] transition-colors hover:bg-[#FD4E4E]/10 disabled:opacity-50"
          title="Reopen: return this alert to Needs attention"
        >
          {reopening ? 'Reopening…' : 'Reopen'}
        </button>
      </div>
    </div>
  );
}

// ─── Pagination ───────────────────────────────────────────────────────────────

const PAGE_SIZES = [10, 25, 50, 100];

function pageWindow(current: number, last: number): (number | null)[] {
  const pages = new Set([1, last, current - 1, current, current + 1]);
  const sorted = [...pages].filter((p) => p >= 1 && p <= last).sort((a, b) => a - b);
  const out: (number | null)[] = [];
  sorted.forEach((p, i) => {
    if (i > 0 && p - sorted[i - 1] > 1) out.push(null);
    out.push(p);
  });
  return out;
}

function AlertsPagination({
  alerts,
  total,
  filters,
  onFilterChange,
  onSortChange,
}: {
  alerts: Alert[];
  total: number;
  filters: AlertFilters;
  onFilterChange: (f: AlertFilters) => void;
  onSortChange: (sort: NonNullable<AlertFilters['sort']>) => void;
}) {
  const page = filters.page || 1;
  const pageSize = filters.pageSize || 25;
  const lastPage =
    total > 0
      ? Math.max(1, Math.ceil(total / pageSize))
      : alerts.length < pageSize
        ? page
        : page + 1;
  const go = (p: number) =>
    onFilterChange({ ...filters, page: Math.min(Math.max(1, p), lastPage) });
  const btn =
    'inline-flex h-6 min-w-6 items-center justify-center rounded-md border px-1.5 text-[11px] transition-colors disabled:cursor-not-allowed disabled:opacity-40';

  return (
    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-surface-border px-1 py-4 text-xs text-fg-muted">
      <nav aria-label="Pagination" className="flex items-center gap-1.5">
        <button
          type="button"
          onClick={() => go(page - 1)}
          disabled={page <= 1}
          aria-label="Previous page"
          className={clsx(btn, 'border-surface-border text-fg-muted hover:text-fg-primary')}
        >
          <ChevronLeft className="h-3.5 w-3.5" aria-hidden />
        </button>
        {pageWindow(page, lastPage).map((p, i) =>
          p === null ? (
            <span key={`gap-${i}`} className={clsx(btn, 'border-surface-border')}>
              …
            </span>
          ) : (
            <button
              key={p}
              type="button"
              onClick={() => go(p)}
              aria-current={p === page ? 'page' : undefined}
              className={clsx(
                btn,
                p === page
                  ? 'border-teal-20/70 bg-teal-20/[0.15] text-teal-10'
                  : 'border-surface-border text-fg-muted hover:text-fg-primary',
              )}
            >
              {p}
            </button>
          ),
        )}
        <button
          type="button"
          onClick={() => go(page + 1)}
          disabled={page >= lastPage}
          aria-label="Next page"
          className={clsx(btn, 'border-surface-border text-fg-muted hover:text-fg-primary')}
        >
          <ChevronRight className="h-3.5 w-3.5" aria-hidden />
        </button>
      </nav>
      <div className="flex flex-wrap items-center gap-2">
        <label className="flex items-center gap-2">
          <span className="sr-only">Sort alerts</span>
          <select
            aria-label="Sort alerts"
            value={filters.sort ?? 'priority'}
            onChange={(e) =>
              onSortChange(e.target.value as NonNullable<AlertFilters['sort']>)
            }
            className="h-7 cursor-pointer rounded-md border border-surface-border bg-surface-card px-2 text-xs text-fg-secondary"
          >
            <option value="priority">Sort: Priority</option>
            <option value="time">Sort: Newest</option>
            <option value="severity">Sort: Severity</option>
          </select>
        </label>
        <span>Showing</span>
        <select
          aria-label="Alerts per page"
          value={pageSize}
          onChange={(e) =>
            onFilterChange({ ...filters, pageSize: Number(e.target.value), page: 1 })
          }
          className="h-7 rounded-md border border-surface-border bg-surface-card pl-2 text-xs text-fg-secondary"
        >
          {PAGE_SIZES.map((n) => (
            <option key={n} value={n}>
              {n}
            </option>
          ))}
        </select>
        <span>
          of {total.toLocaleString('en-US')} {total === 1 ? 'entry' : 'entries'}
        </span>
      </div>
    </div>
  );
}

// ─── Main View ────────────────────────────────────────────────────────────────

type ViewMode = 'entities' | 'alerts';

function filtersSignature(filters: AlertFilters): string {
  const {
    page: _page,
    pageSize: _pageSize,
    sort: _sort,
    ...rest
  } = filters;
  return JSON.stringify(rest);
}

export function AlertsView() {
  const searchParams = useSearchParams();
  const router = useRouter();

  const [initial] = useState<{ filters: AlertFilters; viewId: string | null }>(() => {
    const viewParam = searchParams.get('view');
    const urlView = getSystemView(viewParam);
    const urlFilters = filtersFromSearchParams(searchParams);
    const hasUrlFilters = Object.keys(urlFilters).length > 0;
    if (urlView) {
      return {
        viewId: urlView.id,
        filters: {
          ...urlView.filter,
          sort: urlFilters.sort ?? 'priority',
          page: urlFilters.page ?? 1,
          pageSize: 25,
        },
      };
    }
    if (hasUrlFilters) {
      return {
        viewId: null,
        filters: {
          ...urlFilters,
          sort: urlFilters.sort ?? 'priority',
          page: urlFilters.page ?? 1,
          pageSize: 25,
        },
      };
    }
    const def = getSystemView(DEFAULT_VIEW_ID)!;
    return {
      viewId: def.id,
      filters: { ...def.filter, sort: 'priority', page: 1, pageSize: 25 },
    };
  });

  const [filters, setFilters] = useState<AlertFilters>(initial.filters);
  const [activeViewId, setActiveViewId] = useState<string | null>(initial.viewId);
  const [viewMode, setViewMode] = useState<ViewMode>('alerts');
  const [caseAlert, setCaseAlert] = useState<Alert | null>(null);
  const [reopeningId, setReopeningId] = useState<string | null>(null);
  const groupReturnRef = useRef<{ filters: AlertFilters; viewId: string | null } | null>(
    null,
  );

  const facetQuery = useMemo(() => facetFilters(filters), [filters]);

  const { data, error, isLoading, mutate } = useSWR(
    ['alerts', filters],
    () => alertsApi.list(filters),
    { refreshInterval: 30000, shouldRetryOnError: true },
  );
  const { data: facets, mutate: mutateFacets } = useSWR(
    ['alert-facets', facetQuery],
    () => alertsApi.facets(facetQuery),
    { refreshInterval: 60000 },
  );
  const { data: viewCounts, mutate: mutateCounts } = useSWR(
    'alert-view-counts',
    () => alertsApi.viewCounts(),
    { refreshInterval: 30000 },
  );
  const { techniques: catalogTechniques } = useMitreCatalog(5000);
  const techniqueNames = useMemo(() => {
    const map = new Map<string, string>();
    for (const item of catalogTechniques) {
      if (item.domain !== 'enterprise-attack') continue;
      const key = item.external_id.toUpperCase();
      if (!map.has(key)) map.set(key, item.name);
    }
    return map;
  }, [catalogTechniques]);

  // Keep the URL shareable: the active view and filters are reflected there.
  useEffect(() => {
    const params = filtersToSearchParams(filters, activeViewId);
    const qs = params.toString();
    if (window.location.search.replace(/^\?/, '') === qs) return;
    router.replace(qs ? `/alerts?${qs}` : '/alerts', { scroll: false });
  }, [filters, activeViewId, router]);

  const applySystemView = useCallback((view: SystemViewDef) => {
    setActiveViewId(view.id);
    setFilters((prev) => ({
      ...view.filter,
      sort: prev.sort ?? 'priority',
      page: 1,
      pageSize: prev.pageSize ?? 25,
    }));
  }, []);

  const handleFilterChange = useCallback((next: AlertFilters) => {
    setFilters(next);
    setActiveViewId(null);
  }, []);

  const handleSelectView = useCallback(
    (view: SystemViewDef) => applySystemView(view),
    [applySystemView],
  );

  const handleClearSystemView = useCallback(() => {
    setActiveViewId(null);
    setFilters((prev) => ({
      sort: prev.sort ?? 'priority',
      page: 1,
      pageSize: prev.pageSize ?? 25,
    }));
  }, []);

  const handleClearToDefault = useCallback(() => {
    const def = getSystemView(DEFAULT_VIEW_ID);
    if (def) applySystemView(def);
  }, [applySystemView]);

  const handleApplyUserFilters = useCallback((applied: AlertFilters) => {
    setActiveViewId(null);
    setFilters((prev) => ({
      ...applied,
      sort: applied.sort ?? prev.sort ?? 'priority',
      page: 1,
      pageSize: prev.pageSize ?? 25,
    }));
  }, []);

  const handleReopen = useCallback(
    async (alert: Alert) => {
      if (reopeningId) return;
      setReopeningId(alert.id);
      try {
        await alertsApi.reopen(alert.id);
        toast.success('Alert reopened and returned to Needs attention');
        await Promise.all([mutate(), mutateFacets(), mutateCounts()]);
      } catch (err) {
        toast.error(err instanceof Error ? err.message : 'Could not reopen the alert');
      } finally {
        setReopeningId(null);
      }
    },
    [mutate, mutateCounts, mutateFacets, reopeningId],
  );

  const handleShowMembers = useCallback(
    (alertId: string) => {
      if (!filters.group) {
        groupReturnRef.current = { filters, viewId: activeViewId };
      }
      // Load the whole group without conflicting view filters.
      setActiveViewId(null);
      setFilters({
        group: alertId,
        sort: filters.sort ?? 'priority',
        page: 1,
        pageSize: filters.pageSize ?? 25,
      });
    },
    [activeViewId, filters],
  );

  const handleClearGroup = useCallback(() => {
    const previous = groupReturnRef.current;
    groupReturnRef.current = null;
    if (previous) {
      setActiveViewId(previous.viewId);
      setFilters({ ...previous.filters, page: 1 });
      return;
    }
    setFilters((prev) => {
      const { group: _group, ...rest } = prev;
      return { ...rest, page: 1 };
    });
  }, []);

  const alerts = data?.alerts || [];
  const total = data?.total || 0;
  const activeView = getSystemView(activeViewId);
  const activeViewSignature = activeView ? filtersSignature(activeView.filter) : null;
  const currentSignature = filtersSignature(filters);
  const viewIsApplied = Boolean(activeView && activeViewSignature === currentSignature);
  const isAiAuditView = Boolean(
    activeView &&
      viewIsApplied &&
      activeView.group === 'audit' &&
      activeView.filter.resolved_by?.includes('ai'),
  );
  const isDuplicatesView = Boolean(
    (activeView?.id === 'duplicates' && viewIsApplied) ||
      filters.duplicates === 'only',
  );

  const tabClass = (active: boolean) =>
    clsx(
      'h-[34px] rounded-full px-5 text-[13px] transition-colors',
      active
        ? 'border border-teal-20/70 bg-teal-20/[0.15] text-teal-10 font-gilroy-medium'
        : 'text-fg-secondary hover:text-fg-primary',
    );

  const summary = viewCounts?.summary;
  const summaryTotal = facets?.total ?? total;

  const summaryButtons: {
    label: string;
    value: number | undefined;
    tooltip: string;
    onClick: () => void;
  }[] = [
    {
      label: 'Needs attention',
      value: summary?.needs_attention,
      tooltip:
        'Same as the Needs attention view. Total for your tenant; it does not change with the filters below.',
      onClick: () => applySystemView(getSystemView('needs_attention')!),
    },
    {
      label: 'In cases',
      value: summary?.in_cases,
      tooltip:
        'Alerts that belong to a case. Click to open the In cases view.',
      onClick: () => applySystemView(getSystemView('in_cases')!),
    },
    {
      label: 'Closed by AI',
      value: summary?.closed_by_ai,
      tooltip:
        'All alerts the AI closed or suppressed without an analyst, at any confidence. Click to review them.',
      onClick: () => applySystemView(getSystemView('ai_closed_review')!),
    },
    {
      label: 'Duplicates hidden',
      value: summary?.duplicates_hidden,
      tooltip:
        'Repeat copies not shown in the list. Each belongs to a visible alert marked ×N.',
      onClick: () => applySystemView(getSystemView('duplicates')!),
    },
  ];

  const overviewCards: {
    label: string;
    value: number | undefined;
    color?: string;
    tooltip: string;
    filter: AlertFilters;
  }[] = [
    {
      label: 'Total',
      value: summary?.total_visible,
      tooltip:
        'Every alert for your tenant, excluding hidden duplicate copies. It does not change with the filters below. Click to list them all.',
      filter: { duplicates: 'hide' },
    },
    {
      label: 'Critical',
      value: summary?.critical_total,
      color: SEVERITY_CONFIG.critical.hex,
      tooltip:
        'All Critical-severity alerts for your tenant, any status, excluding hidden duplicates. Click to list them.',
      filter: { severities: ['critical'], duplicates: 'hide' },
    },
    {
      label: 'High',
      value: summary?.high_total,
      color: SEVERITY_CONFIG.high.hex,
      tooltip:
        'All High-severity alerts for your tenant, any status, excluding hidden duplicates. Click to list them.',
      filter: { severities: ['high'], duplicates: 'hide' },
    },
    {
      label: 'Unresolved',
      value: summary?.unresolved,
      color: '#7B5EE6',
      tooltip:
        'All alerts for your tenant still New or In progress, in a case or not, excluding hidden duplicates. Click to list them.',
      filter: { statuses: ['new', 'in_progress'], duplicates: 'hide' },
    },
  ];

  const hasActiveFilter = filtersSignature(filters) !== '{}';
  const hideChips = Boolean(filters.group) || Boolean(activeView && viewIsApplied);

  const pageTitle =
    isAiAuditView && activeView ? `Alerts · ${activeView.name}` : 'Alerts';
  const pageSubtitle =
    viewMode === 'entities'
      ? 'Risk-Based Alerting · entity-centric triage queue'
      : isAiAuditView
        ? 'Audit view: alerts the AI closed on its own. Nothing here was decided by an analyst.'
        : 'Work queue for Tier-2: what needs a decision, and what is hidden and why';

  const confidenceLabelText = (filters.confidence ?? []).join(', ');
  const tacticNameMap = new Map<string, string>();
  for (const item of facets?.tactics ?? []) {
    tacticNameMap.set(item.value.toLowerCase(), item.label);
  }
  for (const tactic of TACTICS) {
    tacticNameMap.set(tactic.name.toLowerCase().replace(/ /g, '-'), tactic.name);
  }
  const tacticLabelText = (filters.mitre_tactic ?? [])
    .map((value) => tacticNameMap.get(value.toLowerCase()) ?? humanizeTactic(value))
    .join(', ');
  const auditBanner = (() => {
    if (!isAiAuditView || !activeView) return null;
    const count = summaryTotal.toLocaleString('en-US');
    if (activeView.id === 'low_conf_benign') {
      return (
        <>
          <strong className="font-gilroy-semibold">{count} alerts</strong> were
          judged benign with low confidence. This is the most likely place for a
          missed attack. Review all of them.
        </>
      );
    }
    if (activeView.id === 'high_risk_tactics_ai_closed') {
      return (
        <>
          <strong className="font-gilroy-semibold">{count} alerts</strong> in
          high-risk tactics were closed by the AI at any confidence. These should
          not be closed without an analyst.
        </>
      );
    }
    return (
      <>
        <strong className="font-gilroy-semibold">{count} alerts</strong> were
        closed by the AI with confidence below 80%. Review a sample every shift
        and reopen anything suspicious.
      </>
    );
  })();
  const duplicatesLabelText =
    filters.duplicates === 'only'
      ? 'only'
      : filters.duplicates === 'has'
        ? 'has'
        : filters.duplicates === 'hide'
          ? 'hide'
          : undefined;
  const sortLabel =
    filters.sort === 'time'
      ? 'newest'
      : filters.sort === 'severity'
        ? 'severity'
        : 'priority';

  return (
    <div className="space-y-4">
      {/* Header */}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <h1 className="text-[26px] leading-tight font-gilroy-semibold text-fg-primary">
            {viewMode === 'entities' ? 'Alerts' : pageTitle}
          </h1>
          <p className="mt-2 text-xs text-fg-secondary">{pageSubtitle}</p>
        </div>
        <div className="flex items-center gap-2">
          <div
            role="tablist"
            aria-label="View mode"
            className="inline-flex h-[42px] items-center gap-1 rounded-full border border-surface-border bg-surface-card p-1"
          >
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'alerts'}
              onClick={() => setViewMode('alerts')}
              className={tabClass(viewMode === 'alerts')}
              title="Per-alert triage grid (one row per notable / detection)"
            >
              Alerts
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'entities'}
              onClick={() => setViewMode('entities')}
              className={tabClass(viewMode === 'entities')}
              title="Risk-Based Alerting: hosts/users/IPs rolled up from contributing alerts"
            >
              Entities
            </button>
          </div>
        </div>
      </div>

      {viewMode === 'entities' ? (
        <EntityRiskQueue />
      ) : (
        <div className="space-y-4">
          <div
            className="grid grid-cols-2 gap-3 lg:grid-cols-4"
            aria-label="Tenant-wide alert totals"
          >
            {overviewCards.map((item) => (
              <HoverTooltip
                key={item.label}
                text={item.tooltip}
                className="block"
                width="w-64"
                align="left"
              >
                <button
                  type="button"
                  onClick={() => handleApplyUserFilters(item.filter)}
                  className="h-full w-full rounded-xl border border-surface-border bg-surface-card px-5 py-4 text-left transition-colors hover:border-teal-20/60"
                >
                  <p className="text-[13px] text-fg-secondary">{item.label}</p>
                  <p
                    className="mt-2 text-[26px] leading-none font-gilroy-semibold tabular-nums text-fg-primary"
                    style={item.color ? { color: item.color } : undefined}
                  >
                    {item.value === undefined ? '—' : item.value.toLocaleString('en-US')}
                  </p>
                </button>
              </HoverTooltip>
            ))}
          </div>

          <AlertsViewsBar
            activeViewId={viewIsApplied ? activeViewId : null}
            counts={viewCounts?.views}
            filters={filters}
            onSelectView={handleSelectView}
            onClearSystemView={handleClearSystemView}
            onApplyFilters={handleApplyUserFilters}
          />

          <AlertsFilterBar
            filters={filters}
            facets={facets}
            onChange={handleFilterChange}
            hideChips={hideChips}
            resultCount={isLoading ? undefined : total}
          />

          {!isAiAuditView && (
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              {summaryButtons.map((item) => (
                <HoverTooltip
                  key={item.label}
                  text={item.tooltip}
                  className="block"
                  width="w-64"
                  align="left"
                >
                  <button
                    type="button"
                    onClick={item.onClick}
                    className="h-full w-full rounded-xl border border-surface-border bg-surface-card px-4 py-3 text-left transition-colors hover:border-teal-20/60"
                  >
                    <p className="text-xs text-fg-secondary">{item.label}</p>
                    <p className="mt-1.5 text-xl leading-none font-gilroy-semibold text-fg-primary tabular-nums">
                      {item.value === undefined ? '—' : item.value.toLocaleString('en-US')}
                    </p>
                  </button>
                </HoverTooltip>
              ))}
            </div>
          )}

          {auditBanner && (
            <div className="rounded-xl border border-[#F5C451] bg-[#FEF0C7] px-4 py-3 text-sm text-[#6B2C0A]">
              {auditBanner}
            </div>
          )}

          {isAiAuditView && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center rounded-full border border-[#86EFAC] bg-[#DCFCE7] px-3 py-1 text-xs text-[#166534]">
                Status: Closed by AI
              </span>
              {confidenceLabelText && (
                <span className="inline-flex items-center rounded-full border border-[#86EFAC] bg-[#DCFCE7] px-3 py-1 text-xs text-[#166534]">
                  Confidence: {confidenceLabelText}
                </span>
              )}
              {tacticLabelText && (
                <span className="inline-flex items-center rounded-full border border-[#86EFAC] bg-[#DCFCE7] px-3 py-1 text-xs text-[#166534]">
                  Tactic: {tacticLabelText}
                </span>
              )}
              {duplicatesLabelText && (
                <span className="inline-flex items-center rounded-full border border-[#86EFAC] bg-[#DCFCE7] px-3 py-1 text-xs text-[#166534]">
                  Duplicates: {duplicatesLabelText}
                </span>
              )}
              <span className="text-xs text-fg-muted">
                Showing {total.toLocaleString('en-US')} of{' '}
                {summaryTotal.toLocaleString('en-US')} · sorted by {sortLabel}
              </span>
            </div>
          )}

          {filters.group && (
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-teal-20/50 bg-teal-20/[0.08] px-4 py-2.5 text-xs text-fg-secondary">
              <span>
                Showing duplicate group members for{' '}
                <span className="font-mono text-fg-primary">{filters.group.slice(0, 8)}</span>
              </span>
              <button
                type="button"
                onClick={handleClearGroup}
                className="rounded-md border border-teal-20/60 bg-surface-card px-2.5 py-1 text-[11px] text-teal-10 hover:bg-teal-20/10"
              >
                Back to view
              </button>
            </div>
          )}

          {isLoading ? (
            <Card>
              <div className="flex h-32 items-center justify-center">
                <div className="h-6 w-6 animate-spin rounded-full border-2 border-brand-500 border-t-transparent" />
              </div>
            </Card>
          ) : error ? (
            <Card className="p-4">
              <ErrorState
                title="Couldn't load alerts"
                description="The alerts feed didn't respond. Check the API service or try again."
                error={error}
              />
            </Card>
          ) : alerts.length === 0 ? (
            <Card className="p-4">
              {hasActiveFilter || filters.group ? (
                <EmptyState
                  icon={EmptyStateIcons.search}
                  title="No alerts match these filters"
                  description="Try clearing the search or filters, or open the default view."
                  action={
                    <button
                      onClick={handleClearToDefault}
                      className="rounded-full border border-teal-20/60 bg-teal-20/10 px-3 py-1.5 text-xs text-teal-10 transition-colors hover:bg-teal-20/20"
                    >
                      Clear to default
                    </button>
                  }
                />
              ) : (
                <EmptyState
                  icon={EmptyStateIcons.alert}
                  title="No alerts yet"
                  description="Once a connector ingests events that trip a detection, alerts will appear here. Connect a data source from Settings → Connectors to start streaming."
                />
              )}
            </Card>
          ) : isAiAuditView ? (
            <div className="overflow-x-auto">
              <div className="min-w-[900px] space-y-2">
                <div className="flex items-center gap-4 px-4 py-1 text-[11px] font-gilroy-medium uppercase tracking-wide text-fg-muted">
                  <span className="min-w-0 flex-1">Alert</span>
                  <span className="w-[120px] shrink-0">AI verdict</span>
                  <span className="w-[150px] shrink-0">Confidence</span>
                  <span className="min-w-0 flex-1">Why the AI closed it</span>
                  <span className="w-[90px] shrink-0" />
                </div>
                {alerts.map((alert) => (
                  <AuditRow
                    key={alert.id}
                    alert={alert}
                    techniqueNames={techniqueNames}
                    reopening={reopeningId === alert.id}
                    onReopen={handleReopen}
                  />
                ))}
              </div>
            </div>
          ) : (
            <div className="space-y-2">
              {alerts.map((alert) => (
                <AlertRow
                  key={alert.id}
                  alert={alert}
                  density="comfortable"
                  techniqueNames={techniqueNames}
                  isGroupView={Boolean(filters.group)}
                  isDuplicatesView={isDuplicatesView}
                  reopening={reopeningId === alert.id}
                  onReopen={handleReopen}
                  onShowMembers={handleShowMembers}
                  onOpenGroup={handleShowMembers}
                  onCaseAction={setCaseAlert}
                />
              ))}
            </div>
          )}

          <AlertsPagination
            alerts={alerts}
            total={total}
            filters={filters}
            onFilterChange={(next) => setFilters(next)}
            onSortChange={(sort) =>
              setFilters((prev) => ({ ...prev, sort, page: 1 }))
            }
          />
        </div>
      )}

      {caseAlert && (
        <CreateCaseModal
          open={Boolean(caseAlert)}
          onClose={() => setCaseAlert(null)}
          alert={caseAlert}
        />
      )}
    </div>
  );
}
