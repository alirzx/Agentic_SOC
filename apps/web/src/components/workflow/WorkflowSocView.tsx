"use client";

/**
 * SOC Funnel Board — live stage tracking for the product path
 * Ingested → Triaged / Suppressed → Investigating → Cased → Ready for Jira → Jira.
 *
 * The page has two tabs (workflow-soc design): "Lifecycle" (WorkflowLifecycleTab, defined below)
 * and "SOC Funnel".
 *
 * Funnel tab: toolbar, window stats, a selectable grid of the
 * funnel stages, and the selected stage's alerts (one representative per
 * title, with how many share it) as a severity-filterable table with a
 * Previous / Next pager, followed by the "Ready for Jira" criteria.
 */

import { useCallback, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import useSWR from "swr";
import Link from "next/link";
import { clsx } from "clsx";
import { format } from "date-fns";
import { BookOpenCheck, ChevronRight, Clock, Copy, History, RotateCcw } from "lucide-react";
import { socFunnelApi, type FunnelBoardAlert, type FunnelBoardStage } from "@/lib/api";
import { Card, StatTile } from "@/components/dashboard/ui";

const TASK_BADGE: Record<string, { label: string; className: string }> = {
  manual_review: {
    label: "needs review",
    className: "border-[#F2BD57]/70 bg-[#F2BD57]/10 text-[#D99A1E]",
  },
  approval_gate: {
    label: "approval",
    className: "border-[#F98B3E]/70 bg-[#F98B3E]/10 text-[#F98B3E]",
  },
  mssp_sla_check: {
    label: "SLA",
    className: "border-[#7B5EE6]/70 bg-[#7B5EE6]/10 text-[#7B5EE6]",
  },
};

const SEVERITY_HEX: Record<string, { hex: string; text?: string; label: string }> = {
  critical: { hex: "#FD4E4E", label: "Critical" },
  high: { hex: "#F98B3E", label: "High" },
  medium: { hex: "#F2BD57", text: "#D99A1E", label: "Med" },
  low: { hex: "#939DAD", label: "Low" },
  info: { hex: "#939DAD", label: "Info" },
};

const SEVERITY_TABS = ["all", "critical", "high", "medium", "low"] as const;
type SeverityTab = (typeof SEVERITY_TABS)[number];

const WINDOWS: { hours: number; label: string }[] = [
  { hours: 24, label: "24h" },
  { hours: 48, label: "48h" },
  { hours: 168, label: "7d" },
  { hours: 720, label: "30d" },
];

const PAGE_SIZES = [7, 10, 25];

/** Stages where the primary object is the case, not the alert row. */
const CASE_LINK_STAGES = new Set(["cased", "ready_for_jira", "jira_pushed"]);

function alertCardHref(stageId: string, alert: FunnelBoardAlert): string {
  if (CASE_LINK_STAGES.has(stageId) && alert.case_id) {
    return `/cases/${alert.case_id}`;
  }
  return `/alerts/${alert.id}`;
}

function stageListHref(stageId: string): string {
  if (CASE_LINK_STAGES.has(stageId)) {
    return "/cases";
  }
  return `/alerts?funnel_stage=${encodeURIComponent(stageId)}`;
}

const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

function sevKey(severity: string): string {
  const s = (severity || "").toLowerCase();
  return s in SEVERITY_HEX ? s : "info";
}

/** Shared look for toolbar controls, pager buttons and the "View all" link. */
const TOOL_BUTTON =
  "inline-flex h-9 items-center gap-2 whitespace-nowrap rounded-lg border px-3 text-xs font-gilroy-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50";
const TOOL_BUTTON_NEUTRAL =
  "border-surface-border bg-surface-card text-fg-secondary hover:text-fg-primary";

// ─── Stage selector card ──────────────────────────────────────────────────────

function StageCard({
  stage,
  selected,
  onSelect,
}: {
  stage: FunnelBoardStage;
  selected: boolean;
  onSelect: () => void;
}) {
  return (
    <button
      type="button"
      onClick={onSelect}
      aria-pressed={selected}
      className={clsx(
        "flex min-w-0 flex-col gap-1 rounded-xl border p-3.5 text-left transition-colors",
        selected
          ? "border-teal-20/80 bg-teal-20/[0.12]"
          : "border-surface-border bg-surface-card hover:border-teal-20/40"
      )}
    >
      <span className="block truncate text-[13px] font-gilroy-semibold text-fg-primary">
        {stage.label}
      </span>
      <span className="block text-xs text-fg-muted" title={`${stage.count} alerts`}>
        {stage.count > 0 ? compact.format(stage.count) : "No alerts in window"}
      </span>
      {(stage.open_tasks ?? 0) > 0 ? (
        <span
          className="block text-[11px] text-[#D99A1E]"
          title="These alerts are waiting on an analyst in the Runbook — that is what is holding this stage up."
        >
          {stage.open_tasks} waiting on an analyst
        </span>
      ) : null}
    </button>
  );
}

// ─── Selected stage table ─────────────────────────────────────────────────────

const CELL = "border-b border-surface-border px-2 py-3 align-middle text-[13px]";

function AlertRow({ stageId, alert }: { stageId: string; alert: FunnelBoardAlert }) {
  const copies = alert.same_title_count ?? 1;
  const tasks = alert.open_tasks ?? [];
  const href = alertCardHref(stageId, alert);
  const opensCase = href.startsWith("/cases/");
  const sev = SEVERITY_HEX[sevKey(alert.severity)];
  let lastSeen = "—";
  let lastSeenTitle: string | undefined;
  if (alert.created_at) {
    try {
      const d = new Date(alert.created_at);
      lastSeen = format(d, "HH:mm:ss");
      lastSeenTitle = format(d, "PPpp");
    } catch {
      lastSeen = alert.created_at;
    }
  }
  return (
    <tr className="hover:bg-surface-subtle [&:last-child>td]:border-b-0">
      <td className={CELL}>
        <div className="flex min-w-0 max-w-[420px] items-start gap-2.5">
          <span
            className="mt-1.5 h-2 w-2 shrink-0 rounded-full"
            style={{ backgroundColor: sev.hex }}
          />
          <div className="min-w-0">
            <Link
              href={href}
              className="block truncate text-[13px] text-fg-primary hover:text-teal-10"
              title={opensCase ? "Open case" : "Open alert"}
            >
              {alert.title}
            </Link>
            {/* The reason this alert is stuck, and the way out of it. */}
            <div className="mt-1 flex flex-wrap items-center gap-1.5 empty:hidden">
              {opensCase ? <span className="text-[10px] text-fg-subtle">case</span> : null}
              {tasks.map((task) => {
                const badge = TASK_BADGE[task.task_type] ?? TASK_BADGE.manual_review;
                return (
                  <span
                    key={`${task.task_type}-${task.title}`}
                    title={task.title}
                    className={`rounded-md border px-1.5 py-[1px] text-[10px] ${badge.className}`}
                  >
                    {badge.label}
                  </span>
                );
              })}
            </div>
          </div>
        </div>
      </td>
      <td className={CELL}>
        <span
          className="inline-flex items-center rounded-md border px-2 py-[3px] text-[11px] leading-none"
          style={{
            borderColor: `${sev.hex}B3`,
            backgroundColor: `${sev.hex}1F`,
            color: sev.text ?? sev.hex,
          }}
        >
          {sev.label}
        </span>
      </td>
      <td className={clsx(CELL, "text-xs capitalize text-fg-secondary")}>
        {(alert.disposition ?? alert.status ?? "—").replace(/_/g, " ")}
      </td>
      <td
        className={clsx(
          CELL,
          "text-xs tabular-nums",
          copies > 1 ? "text-fg-primary" : "text-fg-muted"
        )}
        title={`${copies} alert${copies === 1 ? "" : "s"} share this title in this stage`}
      >
        {copies > 1 ? `×${copies.toLocaleString("en-US")}` : "1"}
      </td>
      <td
        className={clsx(CELL, "text-xs tabular-nums text-fg-secondary")}
        title={lastSeenTitle}
        suppressHydrationWarning
      >
        {lastSeen}
      </td>
      <td className={CELL}>
        <div className="flex items-center justify-end gap-3">
          <Link
            href={`/runbook/alert/${alert.id}`}
            className="text-[11px] text-fg-muted hover:text-teal-10"
            title="Open this alert's Runbook: procedure, ledger, and the task blocking it"
          >
            Runbook →
          </Link>
          <Link
            href={href}
            aria-label={opensCase ? "Open case" : "Open alert"}
            className="text-fg-subtle hover:text-teal-10"
          >
            <ChevronRight className="h-4 w-4" aria-hidden />
          </Link>
        </div>
      </td>
    </tr>
  );
}

const TH =
  "border-b border-surface-border bg-surface-subtle px-2 py-3 text-left text-xs font-normal text-fg-secondary";

function StageTable({
  stage,
  alerts,
}: {
  stage: FunnelBoardStage | undefined;
  alerts: FunnelBoardAlert[];
}) {
  const [tab, setTab] = useState<SeverityTab>("all");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(PAGE_SIZES[0]);
  // Paging/filter reset per stage via the `key` the parent passes.

  const counts = useMemo(() => {
    const c: Record<SeverityTab, number> = { all: 0, critical: 0, high: 0, medium: 0, low: 0 };
    for (const a of alerts) {
      const n = a.same_title_count ?? 1;
      c.all += n;
      const k = sevKey(a.severity);
      if (k in c) c[k as SeverityTab] += n;
    }
    return c;
  }, [alerts]);

  const filtered = tab === "all" ? alerts : alerts.filter((a) => sevKey(a.severity) === tab);
  const lastPage = Math.max(1, Math.ceil(filtered.length / pageSize));
  const current = Math.min(page, lastPage);
  const rows = filtered.slice((current - 1) * pageSize, current * pageSize);
  const listed = alerts.reduce((n, a) => n + (a.same_title_count ?? 1), 0);

  if (!stage) return null;
  const listHref = stageListHref(stage.id);

  return (
    <div>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-gilroy-semibold text-fg-primary">{stage.label}</h2>
        <Link
          href={listHref}
          className={clsx(TOOL_BUTTON, TOOL_BUTTON_NEUTRAL)}
          title={
            CASE_LINK_STAGES.has(stage.id)
              ? `Open cases (${stage.count} alerts in this stage)`
              : `Open all ${stage.count} alerts in Alerts`
          }
        >
          View all {stage.count.toLocaleString("en-US")} in {stage.label} →
        </Link>
      </div>

      <div className="mb-3 flex flex-wrap items-center gap-2">
        {SEVERITY_TABS.map((t) => (
          <button
            key={t}
            type="button"
            onClick={() => {
              setTab(t);
              setPage(1);
            }}
            aria-pressed={tab === t}
            className={clsx(
              "h-8 rounded-lg border px-3 text-xs capitalize transition-colors",
              tab === t
                ? "border-teal-20/70 bg-teal-20/[0.12] text-teal-10"
                : "border-surface-border bg-surface-card text-fg-secondary hover:text-fg-primary"
            )}
          >
            {t} ({compact.format(counts[t])})
          </button>
        ))}
      </div>

      <div className="overflow-x-auto rounded-xl border border-surface-border">
        <table className="w-full min-w-[760px] border-collapse whitespace-nowrap">
          <thead>
            <tr>
              <th className={TH}>Alert</th>
              <th className={TH}>Severity</th>
              <th className={TH}>Disposition</th>
              <th className={TH}>Occurrences</th>
              <th className={TH}>Last seen</th>
              <th className={clsx(TH, "text-right")}>Detail</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((alert) => (
              <AlertRow key={alert.id} stageId={stage.id} alert={alert} />
            ))}
          </tbody>
        </table>
        {rows.length === 0 ? (
          <p className="px-4 py-8 text-center text-xs text-fg-muted">
            {alerts.length === 0
              ? "No alerts in window"
              : "No alerts with this severity in this stage."}
          </p>
        ) : null}
      </div>

      <div className="mt-3 flex flex-wrap items-center gap-2.5 text-xs text-fg-muted">
        <span>{filtered.length > 0 ? `Page ${current} of ${lastPage}` : "0 titles"}</span>
        <nav aria-label="Pagination" className="flex items-center gap-2">
          <button
            type="button"
            onClick={() => setPage(current - 1)}
            disabled={current <= 1}
            className={clsx(TOOL_BUTTON, TOOL_BUTTON_NEUTRAL)}
          >
            Previous
          </button>
          <button
            type="button"
            onClick={() => setPage(current + 1)}
            disabled={current >= lastPage}
            className={clsx(TOOL_BUTTON, TOOL_BUTTON_NEUTRAL)}
          >
            Next
          </button>
        </nav>
        <label className="flex items-center gap-2">
          <span>Rows</span>
          <select
            aria-label="Rows per page"
            value={pageSize}
            onChange={(e) => {
              setPageSize(Number(e.target.value));
              setPage(1);
            }}
            className="h-9 rounded-lg border border-surface-border bg-surface-card pl-2 text-xs text-fg-secondary"
          >
            {PAGE_SIZES.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </label>
        <small className="ml-auto text-xs">
          {filtered.length} title{filtered.length === 1 ? "" : "s"}
          {listed < stage.count ? ` · ${stage.count.toLocaleString("en-US")} alerts total` : ""}
        </small>
      </div>
    </div>
  );
}

// ─── Lifecycle tab (Workflow SOC) ─────────────────────────────────────────────

/**
 * Workflow SOC lifecycle tab — executive animated view of the Agentic SOC lifecycle.
 * Start: connectors / ingest → End: Jira ticket. Presentational only.
 */

interface WorkflowStep {
  id: string;
  number: string;
  title: string;
  summary: string;
  detail: string;
  /** Stage accent colour (hex). */
  accent: string;
  /**
   * The live surface where this stage actually stops and waits for a human.
   * Only stages that own a real queue get one: this page is a diagram, and a
   * link that opens an unrelated screen would make the diagram a lie.
   */
  link?: { href: string; label: string; note: string };
  /** The SOC Funnel stage that shows this step's alerts, when there is one. */
  funnelStage?: { id: string; label: string };
}

const STEPS: WorkflowStep[] = [
  {
    id: "ingest",
    number: "01",
    title: "Connectors & Ingest",
    summary: "SIEM, EDR, cloud, and identity sources stream into AiSOC.",
    detail: "Live connectors poll and push events into the ingest spine (OCSF normalize).",
    accent: "#086999",
    funnelStage: { id: "ingested", label: "Ingested" },
  },
  {
    id: "detect",
    number: "02",
    title: "Detect & Fuse",
    summary: "Rules and correlation promote noise into high-signal alerts.",
    detail: "Fusion correlates related events, scores confidence, and attaches a narrative.",
    accent: "#087b62",
    link: {
      href: "/runbook?tab=detect",
      label: "Open detect & fuse activity",
      note: "Each recent alert with the rule that fired, its source, and what fusion did with it.",
    },
    funnelStage: { id: "triaged", label: "Triaged" },
  },
  {
    id: "investigate",
    number: "03",
    title: "AI Investigation",
    summary: "DeepSeek agents run recon → forensic → responder → report.",
    detail: "Every step is written to the case ledger with MITRE mapping and evidence.",
    accent: "#087b72",
    funnelStage: { id: "investigating", label: "Investigating" },
  },
  {
    id: "decide",
    number: "04",
    title: "Verdict & Copilot",
    summary: "The agent proposes a verdict; analysts confirm in copilot mode.",
    detail: "Default posture is human-approved — high-blast actions never auto-fire.",
    accent: "#156c91",
    link: {
      href: "/runbook?tab=action-plan&task_type=manual_review",
      label: "Open the manual-review queue",
      note: "Every needs_review verdict your analysts have not confirmed yet is a task here.",
    },
  },
  {
    id: "respond",
    number: "05",
    title: "Approved Response",
    summary: "Playbooks execute only after policy / analyst sign-off.",
    detail: "Containment and remediation stay dry-run until autonomy policy allows.",
    accent: "#A5470A",
    link: {
      href: "/runbook?tab=action-plan&task_type=approval_gate",
      label: "Open pending approval gates",
      note: "Governed actions the autonomy ceiling blocked are waiting for sign-off here.",
    },
  },
  {
    id: "jira",
    number: "06",
    title: "Jira Ticket",
    summary: "The enriched case is pushed to Jira for tracking and handoff.",
    detail: "Ticket carries severity, MITRE, narrative, and recommended actions.",
    accent: "#7A4B53",
    funnelStage: { id: "ready_for_jira", label: "Ready for Jira" },
  },
];

/** Wave the orb travels along (viewBox 0 0 1070 197). */
const TRACK_PATH =
  "M70 117 C145 117 169 63 231 63 S333 173 400 173 S515 63 577 63 S688 173 751 173 S876 63 946 63 L1000 63";

/** Time spent on each stage while the walkthrough plays. */
const CYCLE_MS = 2800;
const TOTAL_MS = CYCLE_MS * STEPS.length;

const CONTROL_BUTTON =
  "inline-flex h-9 items-center gap-2 whitespace-nowrap rounded-lg border border-surface-border bg-surface-card px-3 text-xs font-gilroy-medium text-fg-secondary transition-colors hover:text-fg-primary";
const ACCENT_LINK =
  "inline-flex h-9 items-center gap-1.5 whitespace-nowrap rounded-lg border border-teal-20/60 bg-teal-20/10 px-3 text-xs font-gilroy-medium text-teal-10 transition-colors hover:bg-teal-20/20";

function StepIcon({ stepId, className }: { stepId: string; className?: string }) {
  const common = clsx("w-6 h-6", className);
  switch (stepId) {
    case "ingest":
      return (
        <svg className={common} fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            d="M4 7h16M4 12h10M4 17h7"
          />
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            d="M18 12v6m0 0l-2-2m2 2l2-2"
          />
        </svg>
      );
    case "detect":
      return (
        <svg className={common} fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"
          />
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            d="M2.458 12C3.732 7.943 7.523 5 12 5c4.478 0 8.268 2.943 9.542 7-1.274 4.057-5.064 7-9.542 7-4.477 0-8.268-2.943-9.542-7z"
          />
        </svg>
      );
    case "investigate":
      return (
        <svg className={common} fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            d="M9.813 15.904L9 18.75l-.813-2.846a4.5 4.5 0 00-3.09-3.09L2.25 12l2.846-.813a4.5 4.5 0 003.09-3.09L9 5.25l.813 2.846a4.5 4.5 0 003.09 3.09L15.75 12l-2.847.813a4.5 4.5 0 00-3.09 3.09z"
          />
        </svg>
      );
    case "decide":
      return (
        <svg className={common} fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            d="M8.625 12a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0H8.25m4.125 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0H12m4.125 0a.375.375 0 11-.75 0 .375.375 0 01.75 0zm0 0h-.375M21 12c0 4.556-4.03 8.25-9 8.25a9.764 9.764 0 01-2.555-.337A5.972 5.972 0 015.25 20.25v-1.372c0-.516-.351-.966-.852-1.091A7.5 7.5 0 013 12c0-4.556 4.03-8.25 9-8.25s9 3.694 9 8.25z"
          />
        </svg>
      );
    case "respond":
      return (
        <svg className={common} fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            d="M9 12.75L11.25 15 15 9.75m-3-7.036A11.959 11.959 0 013.598 6 11.99 11.99 0 003 9.749c0 5.592 3.824 10.29 9 11.623 5.176-1.332 9-6.03 9-11.622 0-1.31-.21-2.571-.598-3.751h-.152c-3.196 0-6.1-1.248-8.25-3.285z"
          />
        </svg>
      );
    case "jira":
      return (
        <svg className={common} fill="none" viewBox="0 0 24 24" stroke="currentColor" aria-hidden>
          <path
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeWidth={1.5}
            d="M16.5 3.75V16.5L12 21l-4.5-4.5V3.75m9 0H21A.75.75 0 0121.75 4.5v9.75a.75.75 0 01-.75.75h-4.5m-9-11.25H3A.75.75 0 002.25 4.5v9.75c0 .414.336.75.75.75h4.5"
          />
        </svg>
      );
    default:
      return null;
  }
}

export interface WorkflowLifecycleTabProps {
  /** Stage id to open on (the Runbook links back with ?stage=<id>). */
  initialStage?: string;
  /** Opens the SOC Funnel tab on the given funnel stage id. */
  onOpenFunnel?: (funnelStageId: string) => void;
  /** False while the tab is hidden, so the walkthrough stops animating. */
  visible?: boolean;
}

function WorkflowLifecycleTab({
  initialStage,
  onOpenFunnel,
  visible = true,
}: WorkflowLifecycleTabProps = {}) {
  // The Runbook links back here with ?stage=<id>, so the stage an operator came
  // from is the one already open — and the animation does not drift away from it.
  const initialIndex = Math.max(
    0,
    STEPS.findIndex((step) => step.id === initialStage)
  );

  const [activeIndex, setActiveIndex] = useState(initialIndex);
  const [paused, setPaused] = useState(initialIndex > 0);

  // Time into the walkthrough; the orb, progress bar and active stage all derive from it.
  const elapsedRef = useRef((initialIndex + 0.5) * CYCLE_MS);
  const trackRef = useRef<SVGPathElement>(null);
  const orbRef = useRef<SVGCircleElement>(null);
  const haloRef = useRef<SVGCircleElement>(null);
  const barRef = useRef<HTMLSpanElement>(null);
  const detailRef = useRef<HTMLDivElement>(null);

  const syncVisuals = useCallback(() => {
    const progress = elapsedRef.current / TOTAL_MS;
    const track = trackRef.current;
    if (track && typeof track.getTotalLength === "function") {
      const point = track.getPointAtLength(progress * track.getTotalLength());
      for (const marker of [orbRef.current, haloRef.current]) {
        marker?.setAttribute("cx", String(point.x));
        marker?.setAttribute("cy", String(point.y));
      }
    }
    if (barRef.current) barRef.current.style.transform = `scaleX(${progress})`;
    setActiveIndex(Math.min(STEPS.length - 1, Math.floor(elapsedRef.current / CYCLE_MS)));
  }, []);

  useEffect(() => {
    syncVisuals();
    if (paused || !visible) return;
    let frame = 0;
    let previous: number | null = null;
    const tick = (now: number) => {
      if (previous !== null) {
        elapsedRef.current = (elapsedRef.current + Math.min(now - previous, 100)) % TOTAL_MS;
      }
      previous = now;
      syncVisuals();
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [paused, visible, syncVisuals]);

  // Respect reduced-motion: show the walkthrough still until the operator plays it.
  useEffect(() => {
    if (
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    ) {
      setPaused(true);
    }
  }, []);

  const selectStage = (index: number) => {
    elapsedRef.current = (index + 0.5) * CYCLE_MS;
    setPaused(true);
    syncVisuals();
  };

  const active = STEPS[activeIndex];

  return (
    <div className="flex flex-col gap-4">
      <header>
        <p className="text-[11px] font-semibold uppercase tracking-[0.19em] text-teal-10">
          Executive brief
        </p>
        <p className="mt-2 max-w-[680px] text-[13px] leading-relaxed text-fg-secondary">
          End-to-end Agentic SOC lifecycle — from live connector ingest through AI investigation to
          an approved response and a tracked Jira ticket. Built for management walkthroughs.
        </p>
        <div className="mt-4 flex flex-wrap items-center gap-x-3.5 gap-y-2">
          <button
            type="button"
            onClick={() => setPaused((value) => !value)}
            className={CONTROL_BUTTON}
          >
            {paused ? "Resume animation" : "Pause animation"}
          </button>
          <span className="text-xs text-fg-muted">
            Active stage:{" "}
            <span className="font-gilroy-semibold" style={{ color: active.accent }}>
              {active.title}
            </span>
          </span>
        </div>
      </header>

      <div className="h-1.5 overflow-hidden rounded bg-[#E8EDF1]" aria-hidden>
        <span
          ref={barRef}
          className="block h-full w-full origin-left rounded-[inherit] bg-[linear-gradient(90deg,#008bce,#23b99e_51%,#f7ab37_83%,#e75921)]"
          style={{ transform: "scaleX(0)" }}
        />
      </div>

      <div onMouseEnter={() => setPaused(true)} onMouseLeave={() => setPaused(false)}>
        <Card className="p-4">
          <svg
            viewBox="0 0 1070 197"
            className="mx-auto mb-0.5 mt-5 block h-auto max-h-[168px] w-full overflow-visible"
            role="img"
            aria-label="Agentic SOC workflow pipeline"
          >
            <defs>
              <linearGradient id="wf-line-color" x1="0%" x2="100%">
                <stop offset="0%" stopColor="#18a8e2" />
                <stop offset="24%" stopColor="#19c598" />
                <stop offset="55%" stopColor="#73c9aa" />
                <stop offset="78%" stopColor="#ffc43e" />
                <stop offset="100%" stopColor="#fa8e40" />
              </linearGradient>
              <filter id="wf-glow" x="-15%" y="-65%" width="130%" height="230%">
                <feGaussianBlur stdDeviation="7" />
              </filter>
              <path id="wf-track" ref={trackRef} d={TRACK_PATH} />
            </defs>
            <g fill="none" stroke="url(#wf-line-color)" strokeLinecap="round">
              <use href="#wf-track" strokeWidth="13" opacity=".34" filter="url(#wf-glow)" />
              <use href="#wf-track" strokeWidth="12" opacity=".28" />
              <use href="#wf-track" strokeWidth="5" />
              <use
                href="#wf-track"
                stroke="#ebfffe"
                strokeWidth="2"
                strokeDasharray="11 14"
                opacity=".48"
              />
            </g>
            <circle
              ref={haloRef}
              cx="70"
              cy="117"
              r="17"
              fill="#50e8d8"
              opacity=".42"
              filter="url(#wf-glow)"
            />
            <circle ref={orbRef} cx="70" cy="117" r="8" fill="#63f0e1" />
          </svg>

          <div className="mt-4 grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6 lg:gap-3">
            {STEPS.map((step, index) => {
              const isActive = index === activeIndex;
              return (
                <button
                  key={step.id}
                  type="button"
                  aria-pressed={isActive}
                  onClick={() => selectStage(index)}
                  className={clsx(
                    "flex min-h-[137px] min-w-0 flex-col gap-1.5 rounded-xl border p-3 text-left transition-colors",
                    isActive
                      ? "border-teal-20/80 bg-teal-20/[0.12]"
                      : "border-surface-border bg-surface-card hover:border-teal-20/40"
                  )}
                >
                  <span className="mb-0.5 flex items-center gap-2">
                    <span
                      className="flex h-[31px] w-[31px] shrink-0 items-center justify-center rounded-full border border-surface-border bg-surface-subtle"
                      style={{ color: step.accent }}
                    >
                      <StepIcon stepId={step.id} className="h-[17px] w-[17px]" />
                    </span>
                    <span className="text-[11px] text-fg-muted">{step.number}</span>
                  </span>
                  <span
                    className={clsx(
                      "text-[13px] font-gilroy-semibold leading-snug",
                      !isActive && "text-fg-primary"
                    )}
                    style={isActive ? { color: step.accent } : undefined}
                  >
                    {step.title}
                  </span>
                  <span className="text-xs leading-snug text-fg-muted">{step.summary}</span>
                  {step.link ? (
                    <span
                      className="mt-auto flex items-center gap-1.5 pt-1 text-[11px] font-gilroy-semibold"
                      style={{ color: step.accent }}
                      title="This stage has a live queue in the Runbook"
                    >
                      <span
                        aria-hidden
                        className="h-1.5 w-1.5 rounded-full"
                        style={{ backgroundColor: step.accent }}
                      />
                      <span>live</span>
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>
        </Card>
      </div>

      <div ref={detailRef}>
        <Card className="p-6">
          <div className="grid gap-4 md:grid-cols-[64px_minmax(0,1fr)] md:gap-6">
            <div
              className="flex h-16 w-16 shrink-0 items-center justify-center rounded-2xl border border-surface-border bg-surface-subtle"
              style={{ color: active.accent }}
            >
              <StepIcon stepId={active.id} className="h-7 w-7" />
            </div>
            <div className="min-w-0 space-y-3">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="text-[11px] font-mono text-fg-muted">{active.number}</span>
                <span
                  aria-hidden
                  className="h-[7px] w-[7px] rounded-full"
                  style={{ backgroundColor: active.accent }}
                />
                <h2 className="text-xl font-gilroy-semibold text-fg-primary">{active.title}</h2>
              </div>
              <p className="text-[13px] leading-relaxed text-fg-secondary">{active.summary}</p>
              <p className="text-[13px] leading-relaxed text-fg-muted">{active.detail}</p>
              {active.link ? (
                <div className="space-y-2 pt-1">
                  <p className="text-xs text-fg-muted">{active.link.note}</p>
                  <Link href={active.link.href} className={ACCENT_LINK}>
                    {active.link.label}
                    <span aria-hidden>→</span>
                  </Link>
                </div>
              ) : null}
              {active.funnelStage && onOpenFunnel ? (
                <div>
                  <button
                    type="button"
                    onClick={() => onOpenFunnel(active.funnelStage!.id)}
                    className={CONTROL_BUTTON}
                  >
                    Open funnel · {active.funnelStage.label}
                  </button>
                </div>
              ) : null}
              {active.id === "jira" ? (
                <div className="inline-flex items-center gap-2 rounded-lg border border-[#F98B3E]/40 bg-[#F98B3E]/10 px-3 py-2 text-xs text-[#A5470A]">
                  <span aria-hidden className="h-1.5 w-1.5 rounded-full bg-[#F98B3E]" />
                  Outcome: enriched case opens as a Jira ticket for ITSM handoff
                </div>
              ) : null}
            </div>
          </div>
        </Card>
      </div>

      <Card className="p-5">
        <h3 className="mb-3.5 text-sm font-gilroy-semibold text-fg-primary">
          Lifecycle at a glance
        </h3>
        <ol className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
          {STEPS.map((step, index) => (
            <li key={step.id}>
              <button
                type="button"
                onClick={() => {
                  selectStage(index);
                  detailRef.current?.scrollIntoView?.({ behavior: "smooth", block: "nearest" });
                }}
                className="flex h-full w-full items-start gap-2.5 rounded-xl border border-surface-border p-3 text-left transition-colors hover:bg-surface-subtle"
              >
                <span className="mt-0.5 text-[11px] font-mono" style={{ color: step.accent }}>
                  {step.number}
                </span>
                <span className="min-w-0">
                  <span className="block text-[13px] font-gilroy-medium text-fg-primary">
                    {step.title}
                  </span>
                  <span className="mt-1 block text-xs leading-relaxed text-fg-muted">
                    {step.summary}
                  </span>
                </span>
              </button>
            </li>
          ))}
        </ol>
      </Card>
    </div>
  );
}

// ─── Page ─────────────────────────────────────────────────────────────────────

type PageTab = "lifecycle" | "funnel";

const PAGE_TABS: { id: PageTab; label: string }[] = [
  { id: "lifecycle", label: "Lifecycle" },
  { id: "funnel", label: "SOC Funnel" },
];

export interface SocFunnelBoardViewProps {
  /** Tab to open on. Defaults to the lifecycle tab when `initialStage` is set, otherwise the funnel. */
  initialTab?: PageTab;
  /** Lifecycle stage id to open on (the Runbook links back with ?stage=<id>). */
  initialStage?: string;
}

export function SocFunnelBoardView({ initialTab, initialStage }: SocFunnelBoardViewProps = {}) {
  const [tab, setTab] = useState<PageTab>(initialTab ?? (initialStage ? "lifecycle" : "funnel"));
  const [hours, setHours] = useState(24);
  const [backfillMsg, setBackfillMsg] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [selectedStage, setSelectedStage] = useState<string | null>(null);

  const { data, error, isLoading, mutate } = useSWR(
    ["soc-funnel-board", hours],
    () => socFunnelApi.board(hours),
    { refreshInterval: 30_000 }
  );

  const runBackfill = async () => {
    setBusy(true);
    setBackfillMsg(null);
    try {
      const result = await socFunnelApi.backfill(hours);
      const synced = result.stages_updated ?? 0;
      const deduped = Number(
        result.dedupe?.alerts_deduplicated ?? result.dedupe?.alerts_deleted ?? 0
      );
      setBackfillMsg(
        `Scanned ${result.alerts_scanned}: FP ${result.false_positive_tagged}, cases ${result.cases_created}, linked ${result.alerts_linked}, stages synced ${synced}, deduplicated ${deduped}`
      );
      await mutate();
    } catch (err) {
      setBackfillMsg(err instanceof Error ? err.message : "Backfill failed");
    } finally {
      setBusy(false);
    }
  };

  const runDedupe = async () => {
    setBusy(true);
    setBackfillMsg(null);
    try {
      const result = await socFunnelApi.dedupeExact(false);
      const alertMoved = result.alerts.alerts_deduplicated ?? result.alerts.alerts_deleted ?? 0;
      setBackfillMsg(
        `Alert occurrence — alerts: ${alertMoved} marked as occurrences ` +
          `(${result.alerts.groups_collapsed} groups), cases: ${result.cases.cases_deleted} merged ` +
          `(${result.cases.groups_collapsed} groups)`
      );
      await mutate();
    } catch (err) {
      setBackfillMsg(err instanceof Error ? err.message : "Dedupe failed");
    } finally {
      setBusy(false);
    }
  };

  const runReenrichSplunk = async () => {
    setBusy(true);
    setBackfillMsg(null);
    try {
      const result = await socFunnelApi.reenrichSplunk({ limit: 500, force: true });
      setBackfillMsg(
        `Splunk re-enrich — scanned ${result.scanned}, enriched ${result.enriched}, ` +
          `skipped ${result.skipped}, failed ${result.failed}, cases updated ${result.cases_updated}`
      );
      await mutate();
    } catch (err) {
      setBackfillMsg(err instanceof Error ? err.message : "Splunk re-enrich failed");
    } finally {
      setBusy(false);
    }
  };

  const stages = useMemo(() => data?.stages ?? [], [data]);
  const samples = useMemo(() => data?.samples_by_stage ?? {}, [data]);

  // Default to the first stage that has alerts to show; keep the analyst's
  // choice once they pick one.
  const activeStageId = useMemo(() => {
    if (selectedStage && stages.some((s) => s.id === selectedStage)) return selectedStage;
    return (
      stages.find((s) => (samples[s.id] ?? []).length > 0)?.id ??
      stages.find((s) => s.count > 0)?.id ??
      stages[0]?.id ??
      null
    );
  }, [selectedStage, stages, samples]);
  const activeStage = stages.find((s) => s.id === activeStageId);

  // The lifecycle tab jumps straight to the funnel stage that holds a step's alerts.
  const openFunnelStage = (stageId: string) => {
    setSelectedStage(stageId);
    setTab("funnel");
  };

  const actionButton = (
    label: string,
    icon: ReactNode,
    onClick: () => void,
    tone: string,
    title?: string
  ) => (
    <button
      type="button"
      disabled={busy}
      onClick={onClick}
      className={clsx(TOOL_BUTTON, tone)}
      title={title}
    >
      {icon}
      {busy ? "Running…" : label}
    </button>
  );

  return (
    <div className="flex flex-col gap-4">
      {/* <div>
        <h1 className="text-[30px] leading-tight tracking-[-0.035em] font-gilroy-semibold text-fg-primary">
          Workflow SOC
        </h1>
        <p className="mt-1 text-xs text-fg-muted">Agentic SOC lifecycle from ingest to Jira</p>
      </div> */}

      <div className="flex gap-1 border-b border-surface-border">
        {PAGE_TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTab(t.id)}
            aria-pressed={tab === t.id}
            aria-controls={`soc-panel-${t.id}`}
            className={clsx(
              "-mb-px border-b-[3px] px-4 py-2.5 text-[13px] transition-colors cursor-pointer",
              tab === t.id
                ? "border-teal-10 text-teal-10 font-gilroy-semibold"
                : "border-transparent text-fg-secondary hover:text-fg-primary"
            )}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div id="soc-panel-lifecycle" className={clsx(tab !== "lifecycle" && "hidden")}>
        <WorkflowLifecycleTab
          initialStage={initialStage}
          onOpenFunnel={openFunnelStage}
          visible={tab === "lifecycle"}
        />
      </div>

      <div
        id="soc-panel-funnel"
        className={clsx("flex flex-col gap-4", tab !== "funnel" && "hidden")}
      >
        <header>
          <h2 className="text-[22px] leading-tight tracking-[-0.035em] font-gilroy-semibold text-fg-primary">
            SOC Funnel
          </h2>
          <p className="mt-2 max-w-[680px] text-[13px] leading-relaxed text-fg-secondary">
            Track alerts from ingest through triage → investigation → case → gated Jira. Triage
            decides if investigation is worth it; Ready for Jira needs evidence, not every TP.
          </p>
        </header>

        <div className="flex flex-wrap items-center gap-2.5">
          <label className={clsx(TOOL_BUTTON, TOOL_BUTTON_NEUTRAL, "pr-1")}>
            <Clock className="h-4 w-4 shrink-0" strokeWidth={1.5} aria-hidden />
            <select
              aria-label="Time range"
              value={hours}
              onChange={(e) => setHours(Number(e.target.value))}
              className="h-full cursor-pointer appearance-none bg-transparent pl-0 text-xs font-gilroy-medium text-fg-secondary focus:outline-none"
            >
              {WINDOWS.map((w) => (
                <option key={w.hours} value={w.hours}>
                  Time range · {w.label}
                </option>
              ))}
            </select>
          </label>
          <Link
            href="/runbook?tab=action-plan"
            aria-label="Open Runbook"
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg border border-surface-border bg-surface-card text-fg-secondary transition-colors hover:text-teal-10"
            title="Open Runbook — the analyst queue: every task that is holding an alert in this funnel"
          >
            <BookOpenCheck className="h-[18px] w-[18px]" strokeWidth={1.5} aria-hidden />
          </Link>
          {actionButton(
            "Run Backfill",
            <History className="h-4 w-4" strokeWidth={1.5} aria-hidden />,
            () => void runBackfill(),
            TOOL_BUTTON_NEUTRAL
          )}
          {actionButton(
            "Remove Duplicates",
            <Copy className="h-4 w-4" strokeWidth={1.5} aria-hidden />,
            () => void runDedupe(),
            "border-[#FD4E4E]/60 bg-[#FD4E4E]/10 text-[#FD4E4E] hover:bg-[#FD4E4E]/15",
            "Collapse same logical alert (entity-aware, 15m window) into Alert occurrence; auto-runs on board load"
          )}
          {actionButton(
            "Re-enrich Splunk",
            <RotateCcw className="h-4 w-4" strokeWidth={1.5} aria-hidden />,
            () => void runReenrichSplunk(),
            TOOL_BUTTON_NEUTRAL,
            "Re-fetch annotations_mitre_attack and other wide Splunk fields onto existing alerts/cases"
          )}
        </div>

        {data ? (
          <div className="grid grid-cols-2 gap-2.5 md:grid-cols-4">
            <StatTile label="Alerts in window" value={data.alerts_total.toLocaleString("en-US")} />
            <StatTile
              label="Suppression rate"
              value={`${Math.round((data.ratios.suppression_rate || 0) * 100)}%`}
            />
            <StatTile
              label="Ready / pushed"
              value={`${Math.round((data.ratios.ready_for_jira_rate || 0) * 100)}%`}
            />
            <StatTile label="Window" value={`${data.window_hours}h`} />
          </div>
        ) : null}

        {backfillMsg ? (
          <p className="rounded-xl border border-surface-border bg-surface-card px-4 py-3 text-xs text-fg-secondary">
            {backfillMsg}
          </p>
        ) : null}

        {error ? (
          <div className="rounded-xl border border-red-500/30 bg-red-500/5 px-4 py-3">
            <p className="text-sm text-[#FD4E4E]">Failed to load funnel board.</p>
            <p className="text-xs text-fg-muted font-mono mt-1 break-all">
              {error instanceof Error ? error.message : String(error)}
            </p>
            <p className="text-[11px] text-fg-subtle mt-1">
              If this is 404, rebuild/recreate the API container on the latest commit.
            </p>
          </div>
        ) : null}
        {isLoading && !data ? (
          <p className="text-sm text-fg-muted">Loading funnel stages…</p>
        ) : null}

        {stages.length > 0 ? (
          <div className="grid grid-cols-2 gap-2.5 md:grid-cols-4">
            {stages.map((stage) => (
              <StageCard
                key={stage.id}
                stage={stage}
                selected={stage.id === activeStageId}
                onSelect={() => setSelectedStage(stage.id)}
              />
            ))}
          </div>
        ) : null}

        {activeStage ? (
          <>
            <Card className="p-4">
              <StageTable
                key={activeStage.id}
                stage={activeStage}
                alerts={samples[activeStage.id] || []}
              />
            </Card>
            <details className="rounded-xl border border-surface-border bg-surface-card px-4 py-3">
              <summary className="cursor-pointer text-[13px] text-fg-primary">
                Ready for Jira criteria
              </summary>
              <p className="mt-3 text-xs leading-relaxed text-fg-secondary">
                Ready for Jira requires Case + TP/escalate plus an evidence bar: high/critical
                severity, or medium with confidence ≥70% and rule/MITRE metadata, or investigation
                summary — not every heuristic true_positive. needs_review needs analyst approval.
              </p>
            </details>
          </>
        ) : null}
      </div>
    </div>
  );
}

/**
 * Entry point for the old Workflow SOC route: it lands on this same tabbed page
 * (Lifecycle tab first), so the SOC Funnel tab is always one click away.
 */
export function WorkflowSocView({ initialStage }: { initialStage?: string } = {}) {
  return <SocFunnelBoardView initialTab="lifecycle" initialStage={initialStage} />;
}
