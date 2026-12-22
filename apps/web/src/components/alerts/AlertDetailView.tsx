'use client';

import { investigationPollDelay, investigationRetryKey, useInvestigationPolling } from '@/lib/investigationPolling';
import { useTenant } from '@/components/layout/TenantProvider';
import { useCallback, useEffect, useRef, useState } from 'react';
import useSWR from 'swr';
import Link from 'next/link';
import toast from 'react-hot-toast';
import {
  alertsApi,
  agentsApi,
  ledgerApi,
  feedbackApi,
  ApiError,
  type Alert,
  type AgentInvestigation,
  type ConfidenceFactor,
  type ConfidenceLabel,
  type AnalystVerdict,
  type RedispositionCandidate,
} from '@/lib/api';
import { format, isValid } from 'date-fns';
import { clsx } from 'clsx';
import { ContextualActions } from '@/components/copilot/ContextualActions';
import { InvestigationActivity, queueLabels } from '@/components/InvestigationActivity';
import { TkgCoverage, TkgRunHistory } from '@/components/cases/TkgKnowledgePanel';
import { ExplainDrawer } from '@/components/alerts/ExplainDrawer';
import { CreateCaseModal } from '@/components/alerts/CreateCaseModal';
import { ErrorState } from '@/components/ui/ErrorState';
import { RunbookPage } from '@/components/runbook/RunbookPage';
import { request } from '@/lib/api';
import type { RunbookEnvelope } from '@/components/runbook/runbook.types';
import {
  TIER2_ADAPTIVE_PLACEHOLDER_STEPS,
  type Tier2AdaptiveMeta,
  type Tier2StepView,
  adaptLegacyStepsIfNeeded,
  correlationExplanations,
  extractEntitiesFromAdaptive,
  formatCaseDecision,
  groupEntitiesByType,
  isAdaptiveStepCatalog,
  isMultiAlertInvestigation,
  resolveTier2Placeholders,
  tier2StatusLabel,
  tier2StatusTone,
} from '@/lib/tier2-adaptive';

// ─── Helpers ──────────────────────────────────────────────────────────────────

const SEVERITY_CONFIG = {
  critical: { label: 'Critical', badge: 'bg-red-500/10 text-red-400 ring-red-500/20', dot: 'bg-red-500' },
  high: { label: 'High', badge: 'bg-orange-500/10 text-orange-400 ring-orange-500/20', dot: 'bg-orange-500' },
  medium: { label: 'Medium', badge: 'bg-yellow-500/10 text-yellow-400 ring-yellow-500/20', dot: 'bg-yellow-500' },
  low: { label: 'Low', badge: 'bg-brand-500/10 text-brand-400 ring-brand-500/20', dot: 'bg-brand-500' },
  info: { label: 'Info', badge: 'bg-gray-500/10 text-gray-400 ring-gray-500/20', dot: 'bg-gray-500' },
} as const;

const STATUS_CONFIG = {
  new: { label: 'New', badge: 'bg-brand-500/10 text-brand-400 ring-brand-500/20' },
  triaged: { label: 'Triaged', badge: 'bg-purple-500/10 text-purple-400 ring-purple-500/20' },
  investigating: { label: 'Investigating', badge: 'bg-yellow-500/10 text-yellow-400 ring-yellow-500/20' },
  resolved: { label: 'Resolved', badge: 'bg-green-500/10 text-green-400 ring-green-500/20' },
  false_positive: { label: 'False Positive', badge: 'bg-gray-500/10 text-gray-400 ring-gray-500/20' },
} as const;

const CONFIDENCE_CONFIG: Record<ConfidenceLabel, { label: string; badge: string; dot: string; description: string }> = {
  high: {
    label: 'High Confidence',
    badge: 'bg-emerald-500/10 text-emerald-400 ring-emerald-500/20',
    dot: 'bg-emerald-500',
    description: 'Multiple corroborating signals; low risk of false positive.',
  },
  medium: {
    label: 'Medium Confidence',
    badge: 'bg-amber-500/10 text-amber-400 ring-amber-500/20',
    dot: 'bg-amber-500',
    description: 'Mixed signals; review supporting evidence before action.',
  },
  low: {
    label: 'Low Confidence',
    badge: 'bg-slate-500/10 text-slate-300 ring-slate-500/20',
    dot: 'bg-slate-400',
    description: 'Weak or partial signal; likely needs analyst validation.',
  },
};

function formatAlertTime(raw: string | undefined, pattern: string): string {
  if (!raw) return '—';
  const cleaned = raw.replace(/([+-]\d{2}:\d{2})Z$/, '$1');
  const date = new Date(cleaned);
  if (!isValid(date)) return '—';
  try {
    return format(date, pattern);
  } catch {
    return '—';
  }
}

const NOTABLE_VALUE_MAX_CHARS = 480;
const NOTABLE_EXTRA_FIELD_CAP = 24;
const NOTABLE_BLOB_MAX_CHARS = 2_000;

function formatRawValue(value: unknown): string {
  if (value === null || value === undefined) {
    return '';
  }
  if (typeof value === 'string') {
    return value.trim();
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  if (Array.isArray(value)) {
    // Splunk multivalue fields often repeat the same token — keep unique order.
    const parts: string[] = [];
    const seen = new Set<string>();
    for (const item of value) {
      const text = formatRawValue(item);
      if (!text || seen.has(text)) continue;
      seen.add(text);
      parts.push(text);
    }
    return parts.join(', ');
  }
  if (typeof value === 'object') {
    try {
      const encoded = JSON.stringify(value);
      return encoded === '{}' || encoded === '[]' ? '' : encoded;
    } catch {
      return '';
    }
  }
  return String(value);
}

function rawField(alert: Alert, ...keys: string[]): string {
  const raw = alert.rawEvent ?? {};
  for (const key of keys) {
    const text = formatRawValue(raw[key]);
    if (text) {
      return text;
    }
  }
  return '';
}

const NOTABLE_DETAIL_FIELDS: ReadonlyArray<{ key: string; label: string }> = [
  { key: 'search_name', label: 'Search name' },
  { key: 'orig_rule_title', label: 'Rule title' },
  { key: 'notable_id', label: 'Notable ID' },
  { key: 'detection_id', label: 'Detection ID' },
  { key: 'source_event_id', label: 'Source event ID' },
  { key: 'source_guid', label: 'Source GUID' },
  { key: 'dvc', label: 'Asset' },
  { key: 'dest', label: 'Dest' },
  { key: 'dest_port', label: 'Dest port' },
  { key: 'src', label: 'Src' },
  { key: 'src_ip', label: 'Src IP' },
  { key: 'src_port', label: 'Src port' },
  { key: 'transport', label: 'Transport' },
  { key: 'severity', label: 'Severity' },
  { key: 'security_domain', label: 'Security domain' },
  { key: 'status', label: 'Notable status' },
  { key: 'owner', label: 'Owner' },
  { key: 'disposition', label: 'Disposition' },
  { key: 'is_prohibited', label: 'Prohibited' },
  { key: '_time', label: 'Event time' },
];

const NOTABLE_SKIP_KEYS = new Set([
  ...NOTABLE_DETAIL_FIELDS.map((field) => field.key),
  'orig_rule_description',
  '_raw',
  '_bkt',
  '_cd',
  '_serial',
  '_si',
  '_indextime',
  '_kv',
  'punct',
  'linecount',
  'splunk_server',
  'timestamp',
  'eventtype',
  'timeendpos',
  'timestartpos',
  'index',
  'sourcetype',
  'source',
  'host',
  'search',
  'orig_search',
  'orig_sid',
  'sid',
  'savedsearch_name',
  'extractor',
  'extract',
  'annotations',
  'action',
  'app',
  'owner_realname',
  'mod_time',
  'rule_name',
  'rule_title',
  'orig_time',
  'orig_action',
]);

function shouldSkipNotableKey(key: string): boolean {
  if (NOTABLE_SKIP_KEYS.has(key)) return true;
  if (key.startsWith('date_') || key.startsWith('tag::') || key.startsWith('info_')) return true;
  if (key.startsWith('drilldown_') || (key.startsWith('orig_') && key !== 'orig_rule_title')) {
    return true;
  }
  return false;
}

function extraNotableFields(alert: Alert): ReadonlyArray<{ key: string; label: string; value: string }> {
  const raw = alert.rawEvent ?? {};
  const rows: Array<{ key: string; label: string; value: string }> = [];
  for (const [key, value] of Object.entries(raw)) {
    if (shouldSkipNotableKey(key)) {
      continue;
    }
    const text = formatRawValue(value);
    if (!text || text.length > NOTABLE_BLOB_MAX_CHARS) {
      continue;
    }
    rows.push({
      key,
      label: key.replace(/^_+/, '').replace(/_/g, ' '),
      value: text,
    });
  }
  return rows
    .sort((left, right) => left.key.localeCompare(right.key))
    .slice(0, NOTABLE_EXTRA_FIELD_CAP);
}

// ─── Sections ─────────────────────────────────────────────────────────────────

function Section({
  title,
  children,
  action,
}: {
  title: string;
  children: React.ReactNode;
  /** Optional control on the heading row (e.g. a copy button for the body). */
  action?: React.ReactNode;
}) {
  return (
    <div className="bg-dark-60 border border-[#374151]/60 rounded-xl p-5 min-w-0 overflow-hidden">
      <div className="mb-4 flex items-center justify-between gap-3">
        <h3 className="text-xs font-semibold text-gray-400 uppercase tracking-wider">{title}</h3>
        {action}
      </div>
      {children}
    </div>
  );
}

/**
 * Copies a whole payload to the clipboard.
 *
 * The raw event and the LLM payload are JSON blobs analysts paste into tickets
 * and chat; selecting them by hand out of a scrolling `<pre>` is error-prone
 * (and drag-selection misses the tail of a 400 KB payload).
 */
/**
 * Copy without requiring a secure context.
 *
 * `navigator.clipboard` only exists on HTTPS or localhost; the console is also
 * served over plain HTTP on a LAN address (e.g. http://192.168.x.x:5000), where
 * it is undefined and the browser reports "Clipboard is not available". The
 * hidden-textarea + `execCommand('copy')` path still works there and is only
 * reached when the async API is missing or refuses the write.
 */
async function writeClipboard(text: string): Promise<void> {
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Permission denied or an insecure context: fall back below.
    }
  }

  const textarea = document.createElement('textarea');
  textarea.value = text;
  textarea.setAttribute('readonly', '');
  // Off-screen rather than `display:none` — a hidden element cannot be selected.
  textarea.style.position = 'fixed';
  textarea.style.top = '-10000px';
  textarea.style.left = '-10000px';
  textarea.style.opacity = '0';
  document.body.appendChild(textarea);

  const selection = document.getSelection();
  const previousRange =
    selection && selection.rangeCount > 0 ? selection.getRangeAt(0) : null;

  let copied = false;
  try {
    textarea.select();
    textarea.setSelectionRange(0, textarea.value.length);
    copied = document.execCommand('copy');
  } catch {
    copied = false;
  } finally {
    document.body.removeChild(textarea);
    if (previousRange && selection) {
      selection.removeAllRanges();
      selection.addRange(previousRange);
    }
  }

  if (!copied) throw new Error('copy failed');
}

function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const copy = () => {
    writeClipboard(text)
      .then(() => {
        setCopied(true);
        toast.success('Copied to clipboard');
        window.setTimeout(() => setCopied(false), 2000);
      })
      .catch(() => toast.error('Could not copy to the clipboard'));
  };

  return (
    <button
      type="button"
      onClick={copy}
      title={`Copy the ${label.toLowerCase()} JSON to the clipboard`}
      className={clsx(
        'shrink-0 rounded-md border px-2.5 py-1 text-[11px] font-medium transition-colors',
        copied
          ? 'border-green-500/50 bg-green-500/10 text-green-300'
          : 'border-[#374151] text-gray-300 hover:border-gray-500 hover:text-gray-100'
      )}
    >
      {copied ? 'Copied' : label}
    </button>
  );
}

function TruncatedText({ text }: { text: string }) {
  const [expanded, setExpanded] = useState(false);
  const needsTruncate = text.length > NOTABLE_VALUE_MAX_CHARS;
  const shown =
    !needsTruncate || expanded ? text : `${text.slice(0, NOTABLE_VALUE_MAX_CHARS).trimEnd()}…`;
  return (
    <span className="text-sm text-gray-200 break-words [overflow-wrap:anywhere] whitespace-pre-wrap min-w-0">
      {shown}
      {needsTruncate && (
        <button
          type="button"
          onClick={() => setExpanded((prev) => !prev)}
          className="ml-2 text-xs text-brand-400 hover:text-brand-300 whitespace-nowrap"
        >
          {expanded ? 'Show less' : 'Show more'}
        </button>
      )}
    </span>
  );
}

function Field({ label, value }: { label: string; value: React.ReactNode }) {
  const body =
    typeof value === 'string' ? <TruncatedText text={value} /> : (
      <span className="text-sm text-gray-200 break-words [overflow-wrap:anywhere] min-w-0">
        {value}
      </span>
    );
  return (
    <div className="flex items-start gap-4 min-w-0">
      <span className="text-xs text-gray-500 w-28 sm:w-36 shrink-0 pt-0.5">{label}</span>
      <div className="min-w-0 flex-1">{body}</div>
    </div>
  );
}

function IOCBadge({ type, value, malicious }: { type: string; value: string; malicious?: boolean }) {
  return (
    <div className={clsx(
      'flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-mono',
      malicious
        ? 'bg-red-500/10 border border-red-500/20 text-red-300'
        : 'bg-dark-20/60 border border-[#333A47]/60 text-gray-300'
    )}>
      <span className={clsx(
        'px-1.5 py-0.5 rounded text-xs font-bold uppercase',
        malicious ? 'bg-red-500/20 text-red-400' : 'bg-gray-700 text-gray-400'
      )}>
        {type}
      </span>
      <span className="truncate max-w-xs">{value}</span>
      {malicious && <span className="ml-auto text-red-400 shrink-0 text-[10px] font-semibold uppercase tracking-wide">malicious</span>}
    </div>
  );
}

// ─── Detection Confidence ─────────────────────────────────────────────────────

/**
 * Fusion wire `confidence` is an integer 0–100. Some paths still emit a
 * 0–1 fraction (`ai_score`). Never multiply a 0–100 value by 100 again
 * (that produced badges like "High Confidence · 7000%").
 */
function confidencePercent(score: number): number {
  const raw = score <= 1 ? score * 100 : score;
  return Math.max(0, Math.min(100, Math.round(raw)));
}

function ConfidenceChip({ label, score }: { label: ConfidenceLabel; score?: number }) {
  const cfg = CONFIDENCE_CONFIG[label];
  const pct = typeof score === 'number' ? confidencePercent(score) : null;
  return (
    <span
      className={clsx(
        'inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded ring-1 ring-inset',
        cfg.badge,
      )}
      title={cfg.description}
    >
      <span className={clsx('w-2 h-2 rounded-full', cfg.dot)} />
      {cfg.label}
      {pct !== null && <span className="opacity-70 font-mono">· {pct}%</span>}
    </span>
  );
}

function ConfidenceFactorBar({ factor }: { factor: ConfidenceFactor }) {
  const pct = Math.max(0, Math.min(1, factor.contribution / Math.max(factor.weight, 0.001)));
  const widthPct = Math.round(pct * 100);
  return (
    <div>
      <div className="flex items-baseline justify-between gap-3 mb-1">
        <span className="text-sm text-gray-200">{factor.label}</span>
        <span className="text-xs font-mono text-gray-500 shrink-0">
          +{factor.contribution.toFixed(2)} / {factor.weight.toFixed(2)}
        </span>
      </div>
      <div className="h-1.5 bg-dark-20 rounded overflow-hidden">
        <div
          className="h-full bg-emerald-500/70"
          style={{ width: `${widthPct}%` }}
          aria-hidden="true"
        />
      </div>
      <div className="text-[10px] text-gray-600 uppercase tracking-wider mt-1 font-mono">
        {factor.factor}
      </div>
    </div>
  );
}

function ConfidenceExplainability({
  label,
  score,
  rationale,
  ledgerRunId,
}: {
  label: ConfidenceLabel;
  score?: number;
  rationale: ConfidenceFactor[];
  ledgerRunId?: string;
}) {
  const cfg = CONFIDENCE_CONFIG[label];
  const sortedRationale = [...rationale].sort((a, b) => b.contribution - a.contribution);

  return (
    <Section title="Detection Confidence">
      <div className="space-y-4">
        <div className="flex items-start gap-3">
          <span className={clsx('w-2.5 h-2.5 rounded-full mt-1.5 shrink-0', cfg.dot)} />
          <div className="flex-1">
            <div className="flex items-baseline gap-3">
              <span className="text-sm font-semibold text-gray-100">{cfg.label}</span>
              {typeof score === 'number' && (
                <span className="text-xs font-mono text-gray-500">
                  {confidencePercent(score)}%
                </span>
              )}
            </div>
            <p className="text-xs text-gray-500 mt-0.5">{cfg.description}</p>
          </div>
        </div>

        {sortedRationale.length > 0 && (
          <div className="space-y-3 pt-2 border-t border-[#374151]/60">
            <p className="text-xs font-medium text-gray-400">
              Why this score
            </p>
            <div className="space-y-3">
              {sortedRationale.map((factor) => (
                <ConfidenceFactorBar key={factor.factor} factor={factor} />
              ))}
            </div>
          </div>
        )}

        {ledgerRunId && (
          <div className="pt-3 border-t border-[#374151]/60">
            <LedgerEvidenceChain runId={ledgerRunId} />
          </div>
        )}
      </div>
    </Section>
  );
}

function LedgerEvidenceChain({ runId }: { runId: string }) {
  const { data, error, isLoading } = useSWR(
    ['ledger-events', runId],
    () => ledgerApi.listEvents(runId, { limit: 8 }),
  );

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <p className="text-xs font-medium text-gray-400">Investigation Ledger evidence chain</p>
        <Link
          href={`/investigations/${runId}`}
          className="text-xs text-brand-400 hover:text-brand-300"
        >
          Open full ledger →
        </Link>
      </div>

      {isLoading && (
        <p className="text-xs text-gray-600">Loading evidence chain…</p>
      )}

      {error && !data && (
        <p className="text-xs text-gray-500">
          Evidence chain not yet available for this alert.
        </p>
      )}

      {data && data.items.length === 0 && (
        <p className="text-xs text-gray-500">
          No ledger events recorded yet — start an investigation to populate the chain.
        </p>
      )}

      {data && data.items.length > 0 && (
        <ol className="space-y-2">
          {data.items.map((event) => (
            <li key={event.id} className="flex gap-3">
              <div className="flex flex-col items-center shrink-0 pt-1">
                <span className="w-1.5 h-1.5 bg-brand-500 rounded-full" />
              </div>
              <div className="flex-1 min-w-0">
                <div className="flex items-baseline gap-2">
                  <span className="text-[10px] font-mono text-gray-600 shrink-0">
                    #{event.seq}
                  </span>
                  <span className="text-xs font-mono text-brand-400 shrink-0">
                    {event.kind}
                  </span>
                  <span className="text-xs text-gray-200 truncate">
                    {event.summary}
                  </span>
                </div>
                <div className="text-[10px] text-gray-600 mt-0.5" suppressHydrationWarning>
                  {event.agent} · {formatAlertTime(event.ts, 'HH:mm:ss')}
                </div>
              </div>
            </li>
          ))}
        </ol>
      )}
    </div>
  );
}

// ─── Bilingual incident Report (true-positive only) ───────────────────────────

function AlertIncidentReportPanel({
  alertId,
  initialHandoff,
}: {
  alertId: string;
  initialHandoff?: Alert['reportHandoff'];
}) {
  const [handoff, setHandoff] = useState({
    audience: initialHandoff?.audience ?? '',
    prepared_by: initialHandoff?.prepared_by ?? '',
    project_name: initialHandoff?.project_name ?? '',
    analyst: initialHandoff?.analyst ?? '',
    approved_by: initialHandoff?.approved_by ?? '',
  });
  const [savingHandoff, setSavingHandoff] = useState(false);
  const {
    data: markdown,
    error,
    isLoading,
    mutate,
  } = useSWR(
    ['alert-incident-report', alertId],
    () => alertsApi.getIncidentReportMarkdown(alertId),
    { revalidateOnFocus: false },
  );

  const saveHandoffAndRefresh = async () => {
    setSavingHandoff(true);
    try {
      await alertsApi.saveReportHandoff(alertId, handoff);
      toast.success('Handoff fields saved');
      await mutate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to save handoff fields');
    } finally {
      setSavingHandoff(false);
    }
  };

  return (
    <div className="space-y-4">
      <div className="rounded-xl border border-slate-800/80 bg-slate-900/40 p-4">
        <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-300">
          Handoff header (operator-filled)
        </h3>
          <p className="mt-1 text-[10px] text-slate-500">
            هدر را خودتان پر کنید. بدنه فارسی از Explain + Investigate + شواهد LLM +
            Tier-2 ساخته می‌شود. «اقدامات پیشنهادی» راهنماست و باید در تب Runbook اجرا/ثبت شوند؛
            «اقدامات انجام‌شده» همان خروجی Runbook است.
          </p>
        <div className="mt-3 grid grid-cols-1 gap-2 md:grid-cols-2">
          {(
            [
              ['audience', 'جهت ارائه به'],
              ['prepared_by', 'تهیه شده توسط'],
              ['project_name', 'پروژه'],
              ['analyst', 'کارشناس شیفت'],
              ['approved_by', 'تایید توسط'],
            ] as const
          ).map(([key, label]) => (
            <label key={key} className="block text-[11px] text-slate-400">
              {label}
              <input
                type="text"
                value={handoff[key]}
                onChange={(e) => setHandoff((prev) => ({ ...prev, [key]: e.target.value }))}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-slate-950/60 px-2.5 py-1.5 text-xs text-slate-200 outline-none focus:border-brand-500"
                placeholder="[پر شود توسط تحلیل‌گر]"
              />
            </label>
          ))}
        </div>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void saveHandoffAndRefresh()}
            disabled={savingHandoff}
            className="rounded-lg bg-brand-600 px-3 py-1.5 text-xs font-medium text-white hover:bg-brand-500 disabled:opacity-50"
          >
            {savingHandoff ? 'Saving…' : 'Save header & regenerate'}
          </button>
          <button
            type="button"
            onClick={() => void mutate()}
            className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
          >
            Refresh report
          </button>
        </div>
      </div>

      {isLoading && (
        <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-700/60 bg-slate-900/30 py-16 text-center">
          <p className="text-sm font-medium text-slate-300">در حال ساخت گزارش فارسی…</p>
          <p className="mt-1 text-xs text-slate-500">
            خلاصه Explain / Investigate + شواهد مفید
          </p>
        </div>
      )}

      {!isLoading && (error || !markdown) && (
        <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-slate-700/60 bg-slate-900/30 py-16 text-center">
          <p className="text-sm font-medium text-slate-300">
            {error instanceof ApiError && error.status === 409
              ? 'Mark disposition as True positive to unlock Report'
              : 'Could not load report'}
          </p>
          <p className="mt-1 max-w-md text-xs text-slate-500">
            {error instanceof Error
              ? error.message
              : 'Run Explain + Investigate (and enrich LLM Payload) then retry.'}
          </p>
          <button
            type="button"
            onClick={() => void mutate()}
            className="mt-3 text-[11px] text-teal-300 underline hover:text-teal-200"
          >
            Retry
          </button>
        </div>
      )}

      {!isLoading && markdown && (
        <div className="rounded-xl border border-slate-800/80 bg-slate-900/40">
          <div className="flex items-center justify-between border-b border-slate-800/80 px-4 py-2">
            <div>
              <h3 className="text-xs font-semibold uppercase tracking-wide text-slate-300">
                گزارش رخداد · فارسی
              </h3>
              <p className="mt-0.5 text-[10px] text-slate-500">
                شرح + جزئیات + Runbook انجام‌شده + اقدامات پیشنهادی (اجرا در Runbook)
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                const blob = new Blob([markdown], { type: 'text/markdown;charset=utf-8' });
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = `alert-${alertId.slice(0, 8)}-incident-report.md`;
                a.click();
                URL.revokeObjectURL(url);
              }}
              className="text-[11px] text-slate-400 hover:text-slate-200"
            >
              Download .md
            </button>
          </div>
          <pre className="max-h-[70vh] overflow-auto whitespace-pre-wrap p-4 font-mono text-[11px] leading-relaxed text-slate-300">
            {markdown}
          </pre>
        </div>
      )}
    </div>
  );
}

// ─── AI Investigation Panel ───────────────────────────────────────────────────

const INV_RUN_STORAGE_PREFIX = 'aisoc.alert.invRun:';

const INV_STAGE_LABEL: Record<string, string> = {
  siem_investigate: 'Reviewing SIEM evidence…',
  ...queueLabels,
  queued: 'Queued — starting agents…',
  recon: 'Recon — collecting IOCs & context…',
  forensic: 'Forensic — timeline & root-cause…',
  responder: 'Responder — containment plan…',
  report: 'Report — writing findings…',
};

function formatInvestigationRecommendation(rec: unknown): string {
  if (typeof rec === 'string') return rec;
  if (rec && typeof rec === 'object') {
    const row = rec as Record<string, unknown>;
    const action = row.description ?? row.action ?? row.type;
    if (typeof action === 'string' && action.trim()) return action.trim();
  }
  return String(rec ?? '');
}

function investigationStageLabel(inv: AgentInvestigation): string {
  if (inv.id === 'pending') {
    return 'Preparing case & contacting agents…';
  }
  const stage = (inv.stage || '').trim().toLowerCase();
  if (stage && INV_STAGE_LABEL[stage]) return INV_STAGE_LABEL[stage];
  return 'Running recon → forensic → responder → report…';
}

function waitForInvestigationPoll(ms: number, signal: AbortSignal): Promise<void> {
  if (signal.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const finish = () => {
      window.clearTimeout(timer);
      signal.removeEventListener('abort', finish);
      resolve();
    };
    const timer = window.setTimeout(finish, ms);
    signal.addEventListener('abort', finish, { once: true });
  });
}

export function AIInvestigation({ alertId }: { alertId: string }) {
  const workspace = useTenant().current?.id;
  return workspace ? <InvestigationForAlert key={`${workspace}/${alertId}`} alertId={alertId} workspace={workspace} /> : null;
}

function InvestigationForAlert({ alertId, workspace }: { alertId: string; workspace: string }) {
  const polling = useInvestigationPolling(workspace);
  const settingsRef = useRef(polling);
  useEffect(() => { settingsRef.current = polling; }, [polling]);

  const retryKey = useRef<string | undefined>(undefined);
  const operation = useRef<AbortController | null>(null);
  const [investigation, setInvestigation] = useState<AgentInvestigation | null>(null);
  const [isRunning, setIsRunning] = useState(false);
  const [elapsedSec, setElapsedSec] = useState(0);
  const storageKey = `${INV_RUN_STORAGE_PREFIX}${workspace}/${alertId}`;
  const legacyStorageKey = `${INV_RUN_STORAGE_PREFIX}${alertId}`;

  const trackRun = useCallback(async (savedRunId?: string) => {
    if (operation.current) return;
    const controller = new AbortController();
    const { signal } = controller;
    operation.current = controller;
    const headers = { 'X-Tenant-Id': workspace };
    let startedAt = Date.now();
    let runId = savedRunId;
    setIsRunning(true);
    setElapsedSec(0);
    const tick = window.setInterval(() => setElapsedSec(Math.max(0, Math.floor((Date.now() - startedAt) / 1000))), 1000);
    try {
      let current: AgentInvestigation | undefined;
      if (!runId) {
        setInvestigation({
          id: 'pending', alertId, status: 'running', startedAt: new Date(startedAt).toISOString(),
          recommendations: [], actions: [], stage: 'queued',
        });
        retryKey.current ??= investigationRetryKey();
        current = await agentsApi.investigate(alertId, { ...headers, 'X-Idempotency-Key': retryKey.current }, signal);
        if (signal.aborted) return;
        if (current.alertId !== alertId || current.id === 'pending' || !current.id) {
          throw new Error('Investigation launch did not return a matching run');
        }
        retryKey.current = undefined;
        runId = current.id;
      }

      let announced = false;
      let observedActive = false;
      while (!signal.aborted) {
        if (current) {
          if (current.id !== runId || current.alertId !== alertId) return;
          setInvestigation(current);
          const active = current.status === 'running' || current.status === 'pending';
          observedActive ||= active;
          const started = Date.parse(current.startedAt);
          if (Number.isFinite(started)) startedAt = started;
          try {
            window.sessionStorage.setItem(storageKey, runId);
            if (window.sessionStorage.getItem(legacyStorageKey) === runId) {
              window.sessionStorage.removeItem(legacyStorageKey);
            }
          } catch {
            /* Session storage is optional. */
          }
          if (!savedRunId && !announced) {
            announced = true;
            const relatedCount = current.pivot?.related_count ?? Math.max(0, (current.relatedAlertIds?.length ?? 1) - 1);
            if (current.caseId && relatedCount > 0) {
              toast.success(`Tier-2: ${relatedCount} هشدار مرتبط (۲۴ساعت) در کیس جمع شد — Investigate روی کیس اجرا می‌شود`);
            } else if (current.pivot?.dest_ips?.length || current.pivot?.src_ips?.length) {
              toast(`Tier-2 IP: src=${(current.pivot.src_ips || []).join(',') || '—'} · dest=${(current.pivot.dest_ips || []).join(',') || '—'}`);
            }
          }
          if (!active) {
            if ((!savedRunId || observedActive) && current.status === 'failed') toast.error(current.error || 'Investigation failed');
            if ((!savedRunId || observedActive) && current.status === 'completed' && !current.parent_id && current.findings && current.findings.trim().length >= 40) {
              await alertsApi.saveInvestigationReport(alertId, { markdown: current.findings, investigation_id: runId },
                { headers, signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]) })
                .catch(() => { /* The ledger already has the report artifact. */ });
            }
            return;
          }
        }

        if (current) await waitForInvestigationPoll(investigationPollDelay(Date.now() - startedAt, settingsRef.current), signal);
        if (signal.aborted) return;
        try {
          const next = await agentsApi.getInvestigation(runId, { headers, signal: AbortSignal.any([signal, AbortSignal.timeout(10000)]) });
          if (next.id === runId && next.alertId === alertId &&
              (next.generation ?? 0) >= (current?.generation ?? 0)) current = next;
          else if (!current) return;
        } catch (error) {
          if (signal.aborted) return;
          if (error instanceof ApiError && [401, 403, 404].includes(error.status)) {
            try {
              window.sessionStorage.removeItem(storageKey);
            } catch {
              /* Session storage is optional. */
            }
            throw error;
          }
          if (!current) await waitForInvestigationPoll(settingsRef.current.interval_ms, signal);
        }
      }
    } catch (error) {
      if (signal.aborted) return;
      setInvestigation(null);
      toast.error(error instanceof Error ? error.message : 'Investigation failed');
    } finally {
      window.clearInterval(tick);
      if (operation.current === controller) {
        operation.current = null;
        if (!signal.aborted) setIsRunning(false);
      }
    }
  }, [alertId, legacyStorageKey, storageKey, workspace]);

  useEffect(() => {
    let stored: string | null = null;
    try {
      stored = window.sessionStorage.getItem(storageKey) || window.sessionStorage.getItem(legacyStorageKey);
    } catch {
      /* Session storage is optional. */
    }
    if (stored && stored !== 'pending') void trackRun(stored);
    return () => {
      operation.current?.abort();
      operation.current = null;
    };
  }, [legacyStorageKey, storageKey, trackRun]);

  const startInvestigation = () => void trackRun();

  if (!investigation) {
    return (
      <div className="text-center py-8">
        <p className="text-sm text-gray-400 mb-1">Agent investigation · Tier-2 Runbook</p>
        <p className="text-xs text-gray-600 mb-4">
          اول src_ip / dest_ip چک می‌شود؛ هشدارهای ۲۴ساعت اخیر روی همان dest_ip در یک کیس جمع
          می‌شوند و Investigate روی کل کیس اجرا می‌گردد.
        </p>
        <button
          onClick={startInvestigation}
          disabled={isRunning}
          className="bg-brand-600 hover:bg-brand-500 text-white text-sm font-medium px-6 py-2 rounded-lg transition-colors disabled:opacity-50 disabled:cursor-not-allowed"
        >
          {isRunning ? 'Restoring investigation…' : 'Start AI Investigation'}
        </button>
      </div>
    );
  }

  const running = investigation.status === 'running' || investigation.status === 'pending';
  const recommendationLines = (investigation.recommendations || [])
    .map(formatInvestigationRecommendation)
    .filter((line) => line && !investigation.actions?.some((action) => action.type === line));

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2">
          <span className={clsx(
            'w-2 h-2 rounded-full',
            investigation.status === 'completed' ? 'bg-green-500' :
            running ? 'bg-brand-500 animate-pulse' :
            'bg-red-500'
          )} />
          <span className="text-xs text-gray-400 capitalize">{investigation.status}</span>
          {running && (
            <span className="text-xs text-gray-600">
              {elapsedSec > 0 ? ` · ${elapsedSec}s` : ''}
            </span>
          )}
        </div>
        <button
          onClick={startInvestigation}
          disabled={isRunning}
          className="text-xs text-brand-400 hover:text-brand-300 disabled:opacity-50"
        >
          Re-investigate
        </button>
      </div>

      {running && !investigation.findings && (
        <div role="status" className="flex items-center gap-2 text-xs text-gray-500 py-2">
          <span className="w-3 h-3 border-2 border-brand-500/30 border-t-brand-400 rounded-full animate-spin" />
          {investigationStageLabel(investigation)}
        </div>
      )}

      <InvestigationActivity run={investigation} running={running} onOpen={id => void trackRun(id)} />

      {/* Findings */}
      {investigation.findings && (
        <div className="bg-dark-80/60 rounded-lg p-4 text-xs text-gray-300 font-mono leading-relaxed whitespace-pre-wrap max-h-64 overflow-y-auto">
          {investigation.findings}
        </div>
      )}
      {investigation.id !== 'pending' && <TkgRunHistory kind="alert" resourceId={alertId} runId={investigation.id} compact />}

      {/* Recommendations */}
      {recommendationLines.length > 0 && (
        <div className="space-y-2">
          <p className="text-xs font-medium text-gray-400">Recommended Actions</p>
          {recommendationLines.map((rec, i) => (
            <div key={i} className="flex items-start gap-2 text-xs text-gray-300">
              <span className="text-brand-400 shrink-0 mt-0.5">→</span>
              {rec}
            </div>
          ))}
        </div>
      )}

      {/* Actions */}
      {investigation.actions && investigation.actions.length > 0 && (
        <div className="space-y-2 min-w-0">
          <p className="text-xs font-medium text-gray-400">Proposed actions for analyst review</p>
          {investigation.actions.map((action, i) => (
            <div
              key={i}
              className="flex items-start gap-3 bg-dark-20/60 rounded-lg px-3 py-2 min-w-0 overflow-hidden"
            >
              <div className="min-w-0 flex-1 space-y-1">
                <p className="text-xs text-brand-400 font-mono break-words whitespace-normal">
                  {action.type}
                </p>
                {action.target && action.target !== action.type && (
                  <p className="text-xs text-gray-400 break-words whitespace-normal">
                    <span className="text-gray-500 mr-1">→</span>
                    {action.target}
                  </p>
                )}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

// ─── Analyst Override Panel — Tier 1.5 feedback loop ────────────────────────
//
// When the AI agent gets a verdict wrong, the analyst clicks the corrected
// verdict here. The override:
//   1. updates the alert's ``disposition`` server-side
//   2. is persisted to ``aisoc_institutional_memory`` so future investigations
//      of similar alerts pull this up
//   3. surfaces *retroactive candidates* — past alerts that share the same
//      coarse signature (category + connector + primary MITRE technique) and
//      would now flip disposition. The analyst can bulk-apply with one click.
//
// This is the single highest-leverage learning loop in the platform: every
// override = one teaching moment that re-grades the past *and* improves the
// future. Without this UI, the backend pipeline is invisible to the SOC.

const VERDICT_OPTIONS: Array<{
  value: AnalystVerdict;
  label: string;
  description: string;
  badge: string;
}> = [
  {
    value: 'true_positive',
    label: 'True Positive',
    description: 'Real threat — the AI got it right or under-called it',
    badge: 'bg-red-500/10 text-red-300 ring-red-500/30',
  },
  {
    value: 'false_positive',
    label: 'False Positive',
    description: 'Not a threat — the AI over-called it',
    badge: 'bg-emerald-500/10 text-emerald-300 ring-emerald-500/30',
  },
  {
    value: 'benign',
    label: 'Benign',
    description: 'Expected behaviour — suppress for the same signature in future',
    badge: 'bg-sky-500/10 text-sky-300 ring-sky-500/30',
  },
  {
    value: 'escalate',
    label: 'Escalate',
    description: 'Needs human follow-up beyond what the agent can do',
    badge: 'bg-amber-500/10 text-amber-300 ring-amber-500/30',
  },
];

const VERDICT_LABEL: Record<AnalystVerdict, string> = {
  true_positive: 'True Positive',
  false_positive: 'False Positive',
  benign: 'Benign',
  escalate: 'Escalate',
};

function AnalystOverridePanel({
  alert,
  onMutate,
}: {
  alert: Alert;
  onMutate: () => void;
}) {
  const currentDisposition = alert.disposition ?? null;
  const [verdict, setVerdict] = useState<AnalystVerdict | null>(null);
  const [reason, setReason] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [candidates, setCandidates] = useState<RedispositionCandidate[]>([]);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [applying, setApplying] = useState(false);
  const [memoryKey, setMemoryKey] = useState<string | null>(null);

  const submit = async () => {
    if (!verdict) return;
    setSubmitting(true);
    try {
      const resp = await feedbackApi.submitOverride({
        alert_id: alert.id,
        // We record the AI's confidence band as the original_verdict — it's
        // the most honest summary of what the AI thought before the analyst
        // intervened. Falls back to "unverified" when the AI never produced
        // a labelled output.
        original_verdict:
          currentDisposition ??
          alert.confidenceLabel ??
          'unverified',
        corrected_verdict: verdict,
        reason: reason.trim() || undefined,
      });
      setCandidates(resp.redisposition_candidates);
      setMemoryKey(resp.memory_key);
      // Pre-select every candidate; the analyst opts *out* by unchecking.
      setSelectedIds(new Set(resp.redisposition_candidates.map((c) => c.alert_id)));
      toast.success(
        resp.redisposition_candidates.length > 0
          ? `Recorded — ${resp.redisposition_candidates.length} similar past alerts found`
          : 'Recorded — institutional memory updated',
      );
      onMutate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to submit override');
    } finally {
      setSubmitting(false);
    }
  };

  const applyAll = async () => {
    if (!verdict || selectedIds.size === 0) return;
    setApplying(true);
    try {
      const resp = await feedbackApi.applyRedisposition({
        alert_ids: Array.from(selectedIds),
        new_disposition: verdict,
      });
      toast.success(
        `Re-dispositioned ${resp.updated} past alert${resp.updated === 1 ? '' : 's'}`,
      );
      // Drop applied candidates from the panel so we don't bulk-apply twice.
      setCandidates((prev) =>
        prev.filter((c) => !selectedIds.has(c.alert_id)),
      );
      setSelectedIds(new Set());
    } catch (err) {
      toast.error(err instanceof Error ? err.message : 'Failed to apply re-disposition');
    } finally {
      setApplying(false);
    }
  };

  const toggle = (id: string) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectAll = () => {
    setSelectedIds(new Set(candidates.map((c) => c.alert_id)));
  };
  const clearAll = () => setSelectedIds(new Set());

  return (
    <div className="space-y-4">
      <div className="flex items-start justify-between gap-3">
        <div>
          <p className="text-xs font-medium text-gray-300">
            Was the AI right?
          </p>
          <p className="text-[11px] text-gray-500 mt-0.5">
            Your correction is written to institutional memory and re-grades
            similar past alerts.
          </p>
        </div>
        {currentDisposition && (
          <span className="text-[10px] uppercase tracking-wider text-gray-500 shrink-0">
            current ·{' '}
            <span className="text-gray-300">
              {VERDICT_LABEL[currentDisposition as AnalystVerdict] ??
                currentDisposition}
            </span>
          </span>
        )}
      </div>

      <div className="grid grid-cols-2 gap-2">
        {VERDICT_OPTIONS.map((opt) => {
          const active = verdict === opt.value;
          return (
            <button
              key={opt.value}
              type="button"
              onClick={() => setVerdict(opt.value)}
              className={clsx(
                'text-left p-2.5 rounded-md ring-1 transition-colors',
                active
                  ? `${opt.badge} ring-inset`
                  : 'bg-dark-70/80 text-gray-300 ring-gray-800 hover:bg-dark-70/80 hover:ring-gray-700',
              )}
            >
              <div className="text-xs font-medium">{opt.label}</div>
              <div
                className={clsx(
                  'text-[10px] mt-0.5 leading-snug',
                  active ? 'opacity-90' : 'text-gray-500',
                )}
              >
                {opt.description}
              </div>
            </button>
          );
        })}
      </div>

      <div>
        <label className="text-[11px] text-gray-500 block mb-1">
          Reason (optional, surfaced in institutional memory)
        </label>
        <textarea
          value={reason}
          onChange={(e) => setReason(e.target.value)}
          placeholder="e.g. matches our weekly vuln-scanner sweep — known benign"
          rows={2}
          className="w-full bg-dark-60 border border-[#374151] rounded-md px-2.5 py-1.5 text-xs text-gray-200 placeholder-gray-600 focus:outline-none focus:border-brand-500 resize-none"
        />
      </div>

      <button
        type="button"
        onClick={submit}
        disabled={!verdict || submitting}
        className={clsx(
          'w-full text-sm font-medium px-3 py-2 rounded-md transition-colors',
          !verdict || submitting
            ? 'bg-dark-20 text-gray-500 cursor-not-allowed'
            : 'bg-brand-600 hover:bg-brand-500 text-white',
        )}
      >
        {submitting ? 'Recording…' : 'Record correction'}
      </button>

      {memoryKey && (
        <p className="text-[10px] text-gray-500 font-mono break-all">
          memory key · {memoryKey}
        </p>
      )}

      {candidates.length > 0 && (
        <div className="space-y-2 pt-3 border-t border-[#374151]">
          <div className="flex items-center justify-between gap-2">
            <div>
              <p className="text-xs font-medium text-amber-300">
                {candidates.length} past alert
                {candidates.length === 1 ? '' : 's'} match this signature
              </p>
              <p className="text-[10px] text-gray-500 mt-0.5">
                Apply &ldquo;{verdict ? VERDICT_LABEL[verdict] : ''}&rdquo; to
                everything still selected.
              </p>
            </div>
            <div className="flex items-center gap-1.5 text-[10px]">
              <button
                type="button"
                onClick={selectAll}
                className="text-brand-400 hover:text-brand-300"
              >
                all
              </button>
              <span className="text-gray-700">·</span>
              <button
                type="button"
                onClick={clearAll}
                className="text-gray-400 hover:text-gray-300"
              >
                none
              </button>
            </div>
          </div>

          <div className="max-h-56 overflow-y-auto space-y-1 pr-1">
            {candidates.map((c) => {
              const checked = selectedIds.has(c.alert_id);
              return (
                <label
                  key={c.alert_id}
                  className={clsx(
                    'flex items-start gap-2 p-2 rounded-md ring-1 cursor-pointer transition-colors',
                    checked
                      ? 'bg-brand-500/5 ring-brand-500/40'
                      : 'bg-dark-70/80 ring-gray-800 hover:bg-dark-70/80',
                  )}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => toggle(c.alert_id)}
                    className="mt-0.5 accent-blue-500"
                  />
                  <div className="flex-1 min-w-0">
                    <div className="flex items-center gap-2 mb-0.5">
                      <span className="text-[10px] uppercase tracking-wider text-gray-500">
                        {c.severity}
                      </span>
                      <span className="text-[10px] text-gray-600">·</span>
                      <span className="text-[10px] text-gray-500" suppressHydrationWarning>
                        {format(new Date(c.event_time), 'MMM d, HH:mm')}
                      </span>
                      {c.current_disposition && (
                        <>
                          <span className="text-[10px] text-gray-600">·</span>
                          <span className="text-[10px] text-gray-500">
                            was{' '}
                            <span className="text-gray-300">
                              {VERDICT_LABEL[
                                c.current_disposition as AnalystVerdict
                              ] ?? c.current_disposition}
                            </span>
                          </span>
                        </>
                      )}
                    </div>
                    <Link
                      href={`/alerts/${c.alert_id}`}
                      onClick={(e) => e.stopPropagation()}
                      className="text-xs text-gray-200 hover:text-brand-300 line-clamp-2 leading-snug block"
                    >
                      {c.title}
                    </Link>
                  </div>
                </label>
              );
            })}
          </div>

          <button
            type="button"
            onClick={applyAll}
            disabled={selectedIds.size === 0 || applying}
            className={clsx(
              'w-full text-xs font-medium px-3 py-2 rounded-md transition-colors',
              selectedIds.size === 0 || applying
                ? 'bg-dark-20 text-gray-500 cursor-not-allowed'
                : 'bg-amber-500/20 text-amber-200 hover:bg-amber-500/30 ring-1 ring-amber-500/30',
            )}
          >
            {applying
              ? 'Applying…'
              : `Re-disposition ${selectedIds.size} alert${
                  selectedIds.size === 1 ? '' : 's'
                }`}
          </button>
        </div>
      )}
    </div>
  );
}

// ─── Runbook Alert Panel ──────────────────────────────────────────────────────
//
// Wraps RunbookPage with an "Enrich LLM Payload" action button.
// Shown when the alert has no llm_payload (common for simple-mode Splunk
// connectors or custom SPL queries that don't produce the enriched payload).

function Tier2RunbookPanel({
  alertId,
  onLedgerChanged,
}: {
  alertId: string;
  onLedgerChanged?: () => void;
}) {
  const [steps, setSteps] = useState<Tier2StepView[]>(TIER2_ADAPTIVE_PLACEHOLDER_STEPS);
  const [adaptive, setAdaptive] = useState<Tier2AdaptiveMeta | null>(null);
  const [booting, setBooting] = useState(true);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const onLedgerChangedRef = useRef(onLedgerChanged);
  onLedgerChangedRef.current = onLedgerChanged;

  useEffect(() => {
    let cancelled = false;
    setBooting(true);
    setError(null);
    void (async () => {
      try {
        // Auto-run once on the server (persists to alert enrichment even if
        // AISOC_RUNBOOK_ENABLED is off).
        let data = await request<{
          steps: Tier2StepView[];
          ran?: boolean;
          auto_ran?: boolean;
          adaptive?: Tier2AdaptiveMeta | null;
        }>(`/api/v1/runbook/alerts/${alertId}/tier2-steps?auto=true`);
        if (cancelled) return;
        const stillPending =
          !data.ran &&
          (data.steps || []).every((s) => (s.status || 'pending') === 'pending');
        if (stillPending) {
          // Fallback POST once if GET auto-run could not persist (older API / race).
          data = await request<{
            steps: Tier2StepView[];
            ran?: boolean;
            auto_ran?: boolean;
            status?: string;
            adaptive?: Tier2AdaptiveMeta | null;
          }>(`/api/v1/runbook/alerts/${alertId}/tier2-pivot?once=true`, {
            method: 'POST',
          });
        }
        if (cancelled) return;
        setSteps(adaptLegacyStepsIfNeeded(resolveTier2Placeholders(data.steps)));
        setAdaptive(data.adaptive || null);
        if (data.auto_ran || data.ran) {
          onLedgerChangedRef.current?.();
        }
      } catch (err) {
        if (cancelled) return;
        setError(err instanceof Error ? err.message : String(err));
      } finally {
        if (!cancelled) setBooting(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, [alertId]);

  const runPivot = async () => {
    setRunning(true);
    setError(null);
    try {
      const data = await request<{ steps?: Tier2StepView[]; adaptive?: Tier2AdaptiveMeta | null }>(
        `/api/v1/runbook/alerts/${alertId}/tier2-pivot?once=false`,
        { method: 'POST' },
      );
      if (data.steps?.length) {
        setSteps(adaptLegacyStepsIfNeeded(data.steps));
        setAdaptive(data.adaptive || null);
      } else {
        const refresh = await request<{ steps: Tier2StepView[]; adaptive?: Tier2AdaptiveMeta | null }>(
          `/api/v1/runbook/alerts/${alertId}/tier2-steps?auto=false`,
        );
        setSteps(adaptLegacyStepsIfNeeded(resolveTier2Placeholders(refresh.steps)));
        setAdaptive(refresh.adaptive || null);
      }
      toast.success('Tier-2 steps re-run and saved');
      onLedgerChangedRef.current?.();
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      setError(msg);
      toast.error(msg);
    } finally {
      setRunning(false);
    }
  };

  const adaptiveMode = isAdaptiveStepCatalog(steps);
  const entities = extractEntitiesFromAdaptive(adaptive);
  const entitiesByType = groupEntitiesByType(entities);
  const corrLines = correlationExplanations(adaptive);
  const multiAlert = isMultiAlertInvestigation(adaptive);

  return (
    <div className="rounded-lg border border-slate-800/70 bg-slate-950/40 p-4 space-y-3">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h3 className="text-sm font-semibold text-slate-200">
            Tier-2 Investigate · {adaptiveMode ? 'Adaptive Runbook' : 'Runbook'}
          </h3>
          <p className="mt-1 text-[11px] text-slate-500 leading-relaxed">
            {adaptiveMode
              ? 'Alert context → entities → profiles → correlation → case → investigation → report. Missing IP is not an error.'
              : 'Extract IPs → related alerts (24h) → Case → Investigate → Case report.'}{' '}
            Runs automatically once and is saved; use the button only to re-run.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void runPivot()}
          disabled={running || booting}
          className="shrink-0 px-3 py-1.5 text-xs font-medium rounded bg-brand-600/80 hover:bg-brand-500 text-white disabled:opacity-50"
        >
          {running ? 'Running…' : booting ? 'Preparing…' : 'Re-run Tier-2'}
        </button>
      </div>
      {error && (
        <p className="text-xs text-red-300 bg-red-500/10 border border-red-500/20 rounded px-2 py-1.5">{error}</p>
      )}
      {booting && steps.every((s) => s.status === 'pending') ? (
        <p className="text-xs text-slate-500">Auto-running Tier-2 and loading results…</p>
      ) : null}
      {adaptive?.profiles && adaptive.profiles.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {adaptive.profiles.map((profile) => (
            <span
              key={profile}
              className="rounded border border-slate-700/70 bg-slate-900/60 px-2 py-0.5 text-[10px] uppercase tracking-wide text-slate-300"
            >
              {profile}
            </span>
          ))}
          <span className="rounded border border-slate-700/70 bg-slate-900/60 px-2 py-0.5 text-[10px] text-slate-400">
            {multiAlert ? 'Multi-alert' : 'Single-alert'}
          </span>
        </div>
      ) : null}
      <ol className="space-y-2">
        {steps.map((step) => (
          <li
            key={step.action_name}
            className={`rounded-lg border px-3 py-2.5 text-xs ${tier2StatusTone(step.status)}`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="font-medium text-slate-100">{step.label}</span>
              <span className="text-[10px] uppercase tracking-wide opacity-90">
                {tier2StatusLabel(step.status)}
              </span>
            </div>
            <p className="mt-1.5 text-slate-300/90 leading-relaxed">{step.summary}</p>
            {step.detail ? (
              <pre className="mt-2 text-[10px] text-slate-400 bg-black/20 rounded p-2 overflow-x-auto whitespace-pre-wrap">
                {step.detail}
              </pre>
            ) : null}
          </li>
        ))}
      </ol>
      {Object.keys(entitiesByType).length > 0 ? (
        <div className="rounded-lg border border-slate-800/60 bg-black/20 p-3 space-y-2">
          <h4 className="text-[11px] font-semibold uppercase tracking-wide text-slate-400">
            Extracted entities
          </h4>
          {Object.entries(entitiesByType).map(([type, items]) => (
            <div key={type} className="text-[11px] text-slate-300">
              <span className="font-medium text-slate-200">{type}</span>
              <ul className="mt-1 space-y-0.5 pl-3">
                {items.slice(0, 6).map((ent, idx) => (
                  <li key={`${type}-${idx}`}>
                    {ent.normalized_value}
                    {ent.source_field ? (
                      <span className="text-slate-500"> · {ent.source_field}</span>
                    ) : null}
                    {ent.confidence != null ? (
                      <span className="text-slate-500"> · conf {ent.confidence}</span>
                    ) : null}
                    {ent.is_inferred ? (
                      <span className="text-amber-400/80"> · inferred</span>
                    ) : null}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      ) : null}
      {adaptive?.case_decision ? (
        <div className="rounded-lg border border-slate-800/60 bg-black/20 p-3 text-[11px] text-slate-300">
          <h4 className="font-semibold uppercase tracking-wide text-slate-400">Case decision</h4>
          <p className="mt-1">{formatCaseDecision(adaptive)}</p>
        </div>
      ) : null}
      {corrLines.length > 0 ? (
        <div className="rounded-lg border border-slate-800/60 bg-black/20 p-3 text-[11px] text-slate-300 space-y-1">
          <h4 className="font-semibold uppercase tracking-wide text-slate-400">Correlation</h4>
          {corrLines.map((line) => (
            <p key={line}>{line}</p>
          ))}
        </div>
      ) : null}
      {adaptive?.report?.timeline && adaptive.report.timeline.length > 0 ? (
        <div className="rounded-lg border border-slate-800/60 bg-black/20 p-3 text-[11px] text-slate-300 space-y-1">
          <h4 className="font-semibold uppercase tracking-wide text-slate-400">Evidence timeline</h4>
          {adaptive.report.timeline.slice(0, 12).map((evt, idx) => (
            <p key={`tl-${idx}`}>
              {evt.ts || '—'} · {evt.kind || 'event'} · {evt.label || ''}
            </p>
          ))}
        </div>
      ) : null}
    </div>
  );
}

function RunbookAlertPanel({ alert, onMutate }: { alert: Alert; onMutate: () => void }) {
  const [enriching, setEnriching] = useState(false);
  const [enrichResult, setEnrichResult] = useState<{ status: string; source: string; caveats: string[] } | null>(null);
  const [runbookKey, setRunbookKey] = useState(0);
  const rulePayload = alert.llmPayload?.rule;
  const ruleRecord = rulePayload && typeof rulePayload === 'object'
    ? rulePayload as Record<string, unknown>
    : null;
  const missingSplunkRuleContext = alert.connectorType?.toLowerCase() === 'splunk'
    && (
      !ruleRecord
      || typeof ruleRecord.spl !== 'string'
      || !ruleRecord.spl.trim()
    );
  const needsPayloadEnrichment = !alert.llmPayload || missingSplunkRuleContext;

  const handleLedgerChanged = useCallback(() => {
    setRunbookKey((n) => n + 1);
  }, []);

  const handleEnrich = async () => {
    setEnriching(true);
    setEnrichResult(null);
    try {
      const result = await request<{ status: string; source: string; caveats: string[] }>(
        `/api/v1/runbook/alerts/${alert.id}/enrich-payload?force=true`,
        { method: 'POST' },
      );
      setEnrichResult(result);
      onMutate();
      setRunbookKey((n) => n + 1);
    } catch (err) {
      setEnrichResult({ status: 'error', source: 'unknown', caveats: [err instanceof Error ? err.message : String(err)] });
    } finally {
      setEnriching(false);
    }
  };

  return (
    <div className="space-y-3">
      <Tier2RunbookPanel
        alertId={alert.id}
        onLedgerChanged={handleLedgerChanged}
      />

      {needsPayloadEnrichment && (
        <div className="flex items-start justify-between gap-3 p-3 rounded-lg border border-amber-500/20 bg-amber-500/5">
          <div className="text-xs text-amber-300 leading-relaxed">
            <span className="font-semibold">
              {missingSplunkRuleContext ? 'Splunk rule context missing.' : 'LLM payload missing.'}
            </span>
            {' '}{missingSplunkRuleContext
              ? 'Refresh the live saved-search definition, templates, and macros.'
              : 'This alert was ingested without an enriched evidence envelope. Build it now to enable AI investigation.'}
          </div>
          <button
            type="button"
            onClick={handleEnrich}
            disabled={enriching}
            className="shrink-0 flex items-center gap-1.5 px-3 py-1.5 text-xs bg-amber-500/20 hover:bg-amber-500/30 text-amber-200 rounded ring-1 ring-amber-500/30 transition-colors disabled:opacity-50"
          >
            {enriching ? (
              <span className="flex items-center gap-1.5">
                <span className="w-3 h-3 border-2 border-amber-300/30 border-t-amber-300 rounded-full animate-spin" />
                Enriching…
              </span>
            ) : missingSplunkRuleContext ? (
              'Refresh LLM Payload'
            ) : (
              'Build LLM Payload'
            )}
          </button>
        </div>
      )}

      {enrichResult && (
        <div className={`text-xs px-3 py-2 rounded border ${
          enrichResult.status === 'ok'
            ? 'text-emerald-300 bg-emerald-500/10 border-emerald-500/20'
            : 'text-red-300 bg-red-500/10 border-red-500/20'
        }`}>
          {enrichResult.status === 'ok'
            ? `✓ Payload built from ${enrichResult.source === 'splunk_rest' ? 'Splunk REST API' : 'alert fields'}.`
            : `✗ ${(enrichResult.caveats || []).join(', ') || 'Enrichment failed.'}`}
          {(enrichResult.caveats || []).length > 0 && enrichResult.status === 'ok' && (
            <span className="text-amber-400 ml-2">Caveats: {enrichResult.caveats.join(', ')}</span>
          )}
        </div>
      )}

      <RunbookPage
        key={runbookKey}
        subjectType="alert"
        subjectId={alert.id}
        fetchRunbook={() => request<RunbookEnvelope>(`/api/v1/runbook/alert/${alert.id}`)}
      />
    </div>
  );
}

// ─── Main Component ───────────────────────────────────────────────────────────

export function AlertDetailView({
  alertId,
  title,
  host,
}: {
  alertId: string;
  title?: string;
  host?: string;
}) {
  const [activeTab, setActiveTab] = useState<'overview' | 'runbook' | 'raw' | 'llm' | 'report'>('overview');
  // Side drawer for the "Explain this alert" structured walkthrough
  // (`POST /api/v1/explain`). Kept local to the detail view because it
  // only makes sense while a single alert is on screen.
  const [explainOpen, setExplainOpen] = useState(false);
  // Alert→case promotion modal (issue #293). Opened from the header
  // "Create Case" affordance; lets the analyst spin up a new case or attach
  // the alert to an existing one before running a playbook.
  const [createCaseOpen, setCreateCaseOpen] = useState(false);

  const resolve = {
    title:
      title ??
      (typeof window === 'undefined'
        ? undefined
        : new URLSearchParams(window.location.search).get('title') ?? undefined),
    host:
      host ??
      (typeof window === 'undefined'
        ? undefined
        : new URLSearchParams(window.location.search).get('host') ?? undefined),
  };
  const { data: alert, error, isLoading, mutate } = useSWR(
    ['alert', alertId, resolve.title, resolve.host],
    () => alertsApi.get(alertId, resolve),
    {
      shouldRetryOnError: (err: unknown) =>
        !(err instanceof ApiError && err.status === 404),
      errorRetryCount: 2,
      revalidateOnFocus: false,
    },
  );

  const handleStatusChange = async (newStatus: Alert['status']) => {
    try {
      await alertsApi.update(alertId, { status: newStatus });
      mutate();
    } catch {
      toast.error('Could not update alert status');
    }
  };

  if (isLoading && !alert) {
    return (
      <div className="flex items-center justify-center h-64 text-gray-500 animate-pulse">
        Loading alert...
      </div>
    );
  }

  if (error || !alert) {
    return (
      <ErrorState
        title="Alert not found"
        description="This ID is not in the live alert store for the current tenant. No demo alert is shown — open the Alerts list for Splunk notables."
        error={error}
        onRetry={() => mutate()}
        action={
          <Link
            href="/alerts"
            className="rounded-md border border-[#374151] bg-dark-60 px-4 py-2 text-sm font-medium text-gray-200 hover:bg-dark-20"
          >
            Back to alerts
          </Link>
        }
      />
    );
  }

  const isTruePositive =
    alert.disposition === 'true_positive' || alert.disposition === 'escalate';
  const sevCfg =
    SEVERITY_CONFIG[alert.severity as keyof typeof SEVERITY_CONFIG] ??
    SEVERITY_CONFIG.info;
  const stsCfg = STATUS_CONFIG[alert.status as keyof typeof STATUS_CONFIG] || STATUS_CONFIG.new;
  const ruleTitle = rawField(alert, 'orig_rule_title');
  // Serialised once per render so the copy button and the <pre> always hold
  // byte-identical text — formatting the payload twice invited drift.
  const rawEventText = JSON.stringify(
    alert.rawEvent || { message: 'Raw event data not available for this alert.' },
    null,
    2
  );
  const llmPayloadText = alert.llmPayload ? JSON.stringify(alert.llmPayload, null, 2) : '';

  return (
    <div className="space-y-5 max-w-6xl">
      {/* Breadcrumb */}
      <div className="flex items-center gap-2 text-xs text-gray-500">
        <Link href="/alerts" className="hover:text-gray-300">Alerts</Link>
        <span>›</span>
        <span className="text-gray-300">{alert.id}</span>
      </div>

      {/* Header */}
      <div className="flex items-start justify-between gap-4">
        <div>
          <div className="flex items-center gap-3 mb-1 flex-wrap">
            <span className={clsx('inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded ring-1 ring-inset', sevCfg.badge)}>
              <span className={clsx('w-2 h-2 rounded-full', sevCfg.dot)} />
              {sevCfg.label}
            </span>
            <span className={clsx('inline-flex px-2.5 py-1 text-xs font-medium rounded ring-1 ring-inset', stsCfg.badge)}>
              {stsCfg.label}
            </span>
            {alert.confidenceLabel && (
              <ConfidenceChip
                label={alert.confidenceLabel}
                score={alert.confidenceScore}
              />
            )}
            <span className="text-xs text-gray-500">Risk Score: <span className="text-white font-bold">{alert.riskScore}</span></span>
          </div>
          <h1 className="text-lg font-semibold text-gray-100">{alert.title}</h1>
          {ruleTitle && ruleTitle !== alert.title && (
            <p className="text-sm text-gray-400 mt-1">{ruleTitle}</p>
          )}
          <p className="text-sm text-gray-500 mt-1" suppressHydrationWarning>{alert.source} · {formatAlertTime(alert.createdAt, 'MMM d, yyyy HH:mm:ss')}</p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <select
            value={alert.status}
            onChange={(e) => handleStatusChange(e.target.value as Alert['status'])}
            className="bg-dark-20 border border-[#333A47] text-sm text-gray-200 rounded-lg px-3 py-1.5 focus:outline-none focus:border-brand-500"
          >
            {Object.entries(STATUS_CONFIG).map(([key, cfg]) => (
              <option key={key} value={key}>{cfg.label}</option>
            ))}
          </select>
          {/*
            Primary L1/L2 affordance: open the structured "What happened
            and what should I do?" drawer. Placed in the header so it's
            the first thing a triaging analyst sees, ahead of the heavier
            Create Case action.
          */}
          <button
            type="button"
            onClick={() => setExplainOpen(true)}
            className="bg-purple-600/90 hover:bg-purple-500 text-white text-sm font-medium px-4 py-1.5 rounded-lg transition-colors inline-flex items-center gap-1.5"
          >
            <svg
              xmlns="http://www.w3.org/2000/svg"
              width="14"
              height="14"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              aria-hidden="true"
            >
              <path d="M12 2a7 7 0 0 0-4 12.74V17a2 2 0 0 0 2 2h4a2 2 0 0 0 2-2v-2.26A7 7 0 0 0 12 2z" />
              <line x1="9" y1="22" x2="15" y2="22" />
            </svg>
            Explain
          </button>
          <button
            type="button"
            onClick={() => setCreateCaseOpen(true)}
            className="bg-brand-600 hover:bg-brand-500 text-white text-sm font-medium px-4 py-1.5 rounded-lg transition-colors"
          >
            Create Case
          </button>
        </div>
      </div>

      {/* Tabs */}
      <div className="flex items-center gap-1 border-b border-[#374151]">
        {(['overview', 'runbook', 'raw'] as const).map((tab) => (
          <button
            key={tab}
            onClick={() => setActiveTab(tab)}
            className={clsx(
              'px-4 py-2 text-sm font-medium capitalize transition-colors border-b-2 -mb-px',
              activeTab === tab
                ? 'text-brand-400 border-blue-400'
                : 'text-gray-500 border-transparent hover:text-gray-300'
            )}
          >
            {tab}
          </button>
        ))}
        {isTruePositive && (
          <button
            type="button"
            onClick={() => setActiveTab('report')}
            className={clsx(
              'px-4 py-2 text-sm font-medium transition-colors border-b-2 -mb-px',
              activeTab === 'report'
                ? 'text-brand-400 border-blue-400'
                : 'text-gray-500 border-transparent hover:text-gray-300'
            )}
          >
            Report
          </button>
        )}
        {alert.llmPayload && (
          <button
            onClick={() => setActiveTab('llm')}
            className={clsx(
              'px-4 py-2 text-sm font-medium transition-colors border-b-2 -mb-px',
              activeTab === 'llm'
                ? 'text-brand-400 border-blue-400'
                : 'text-gray-500 border-transparent hover:text-gray-300'
            )}
          >
            LLM Payload
          </button>
        )}
      </div>

      {/* Content */}
      {activeTab === 'overview' && (
        <div className="grid grid-cols-3 gap-4 min-w-0">
          {/* Left column - 2/3 */}
          <div className="col-span-2 space-y-4 min-w-0">
            {/*
              Ambient Copilot — quick contextual AI buttons. Backed by the
              `services/agents` `/api/v1/contextual` endpoints. We pass a
              compact snapshot of the alert (no rawEvent blob) so the LLM has
              grounding without ballooning token usage.
            */}
            <ContextualActions
              page="alerts"
              entityId={alert.id}
              entity={{
                title: alert.title,
                description: alert.description,
                severity: alert.severity,
                status: alert.status,
                disposition: alert.disposition ?? null,
                funnel_stage: alert.funnelStage ?? null,
                analyst_disposition: alert.disposition ?? null,
                source: alert.source,
                source_ref: alert.sourceRef,
                risk_score: alert.riskScore,
                tags: alert.tags,
                mitre_attack: alert.mitreAttack,
                iocs: alert.iocs,
                created_at: alert.createdAt,
              }}
              eyebrow="Ask AiSOC about this alert"
            />

            <Section title="Description">
              <p className="text-sm text-gray-300 leading-relaxed break-words [overflow-wrap:anywhere]">
                {rawField(alert, 'orig_rule_description') || alert.description}
              </p>
            </Section>

            <Section title="Notable">
              <div className="space-y-3 max-h-[32rem] overflow-y-auto overflow-x-hidden pr-1 min-w-0">
                {NOTABLE_DETAIL_FIELDS.map((field) => {
                  const value = rawField(alert, field.key);
                  if (!value) {
                    return null;
                  }
                  return <Field key={field.key} label={field.label} value={value} />;
                })}
                {extraNotableFields(alert).map((field) => (
                  <Field key={field.key} label={field.label} value={field.value} />
                ))}
                <Field label="Source" value={alert.source} />
                <Field label="Source Ref" value={alert.sourceRef || rawField(alert, 'notable_id', 'source_guid') || '—'} />
                <Field label="Tenant" value={alert.tenantId} />
                <Field label="Assignee" value={alert.assignee || <span className="text-gray-500">Unassigned</span>} />
                <Field label="Created" value={<span suppressHydrationWarning>{formatAlertTime(alert.createdAt, 'MMM d, yyyy HH:mm:ss')}</span>} />
                {alert.resolvedAt && (
                  <Field label="Resolved" value={<span suppressHydrationWarning>{formatAlertTime(alert.resolvedAt, 'MMM d, yyyy HH:mm:ss')}</span>} />
                )}
                {alert.tags && alert.tags.length > 0 && (
                  <Field label="Tags" value={
                    <div className="flex flex-wrap gap-1">
                      {alert.tags.map((tag) => (
                        <span key={tag} className="px-2 py-0.5 bg-dark-20 text-gray-300 text-xs rounded">{tag}</span>
                      ))}
                    </div>
                  } />
                )}
              </div>
            </Section>

            {alert.relatedEntities && alert.relatedEntities.length > 0 && (
              <Section title="Related entities">
                <div className="flex flex-wrap gap-2">
                  {alert.relatedEntities.map((entity) => (
                    <span
                      key={`${entity.type}:${entity.value}`}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-dark-20 text-xs text-gray-200 ring-1 ring-inset ring-[#374151]"
                    >
                      <span className="uppercase tracking-wide text-gray-500">{entity.type}</span>
                      {entity.value}
                    </span>
                  ))}
                </div>
              </Section>
            )}

            {alert.confidenceLabel && (
              <ConfidenceExplainability
                label={alert.confidenceLabel}
                score={alert.confidenceScore}
                rationale={alert.confidenceRationale ?? []}
                ledgerRunId={alert.ledgerRunId}
              />
            )}

            {/* MITRE ATT&CK */}
            {alert.mitreAttack && alert.mitreAttack.length > 0 && (
              <Section title="MITRE ATT&CK">
                <div className="space-y-2">
                  {alert.mitreAttack.map((m, i) => (
                    <div key={i} className="flex items-center gap-3 p-3 bg-purple-500/5 border border-purple-500/20 rounded-lg">
                      <span className="text-xs font-mono text-purple-400 bg-purple-500/10 px-2 py-1 rounded">{m.techniqueId}</span>
                      <div>
                        <div className="text-sm text-gray-200">{m.technique}</div>
                        <div className="text-xs text-gray-500">Tactic: {m.tactic}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </Section>
            )}

            {/* IOCs */}
            {alert.iocs && alert.iocs.length > 0 && (
              <Section title="Indicators of Compromise">
                <div className="space-y-2">
                  {alert.iocs.map((ioc, i) => (
                    <IOCBadge key={i} {...ioc} />
                  ))}
                </div>
              </Section>
            )}
          </div>

          {/* Right column - 1/3 */}
          <div className="space-y-4">
            <Section title="AI Investigation">
              <AIInvestigation alertId={alertId} />
            </Section>
            <TkgCoverage kind="alert" resourceId={alert.id || alertId} />

            <Section title="Verdict & feedback">
              <AnalystOverridePanel alert={alert} onMutate={mutate} />
            </Section>
          </div>
        </div>
      )}

      {activeTab === 'runbook' && (
        <RunbookAlertPanel alert={alert} onMutate={mutate} />
      )}

      {activeTab === 'raw' && (
        <Section title="Raw Event Data" action={<CopyButton text={rawEventText} label="Copy raw JSON" />}>
          <pre className="text-xs text-gray-400 font-mono bg-dark-80/60 rounded-lg p-4 overflow-x-auto">
            {rawEventText}
          </pre>
        </Section>
      )}

      {activeTab === 'report' && isTruePositive && (
        <AlertIncidentReportPanel
          alertId={alert.id}
          initialHandoff={alert.reportHandoff}
        />
      )}

      {activeTab === 'llm' && alert.llmPayload && (
        <Section title="LLM Payload" action={<CopyButton text={llmPayloadText} label="Copy payload" />}>
          <pre className="text-xs text-gray-400 font-mono rounded-lg bg-dark-80/60 p-4 overflow-x-auto">
            {llmPayloadText}
          </pre>
        </Section>
      )}

      {/*
        Explain drawer is mounted at the root of the detail view so it
        can overlay tabs without unmounting on tab switch. It only fires
        a network call when `open` flips true (see useEffect inside).
      */}
      <ExplainDrawer
        open={explainOpen}
        onClose={() => setExplainOpen(false)}
        alert={alert}
        onRunPlaybook={(pid) => {
          toast.success(`Queued playbook ${pid}`);
          setExplainOpen(false);
        }}
      />

      <CreateCaseModal
        open={createCaseOpen}
        onClose={() => setCreateCaseOpen(false)}
        alert={alert}
      />
    </div>
  );
}
