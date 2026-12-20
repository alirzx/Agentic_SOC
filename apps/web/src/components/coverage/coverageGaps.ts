/**
 * Coverage-gap ranking for the Coverage Advisor (pure, unit-tested).
 *
 * Joins two live sources per MITRE ATT&CK technique:
 *   - detection coverage (`/api/v1/detection/coverage`): how many rules map to
 *     the technique and how many of them are enabled;
 *   - observed prevalence (`/api/v1/graph/mitre/coverage`): how many of the
 *     tenant's alerts carried the technique.
 *
 * "Prevalence" is therefore *observed in this tenant's alerts* — never an
 * invented industry statistic. Techniques that appear in neither source are
 * unknown to the platform and are not listed.
 */
import type { DetectionCoverage, MitreCoverage } from '@/lib/api';

export type GapStatus = 'uncovered' | 'disabled' | 'thin' | 'covered';

export interface TechniqueGap {
  techniqueId: string;
  techniqueName: string | null;
  tactic: string | null;
  activeRules: number;
  totalRules: number;
  inactiveRules: number;
  /** Alerts in this tenant that carried the technique. */
  observedAlerts: number;
  status: GapStatus;
  /** Higher = fix first. */
  priority: number;
}

const STATUS_WEIGHT: Record<GapStatus, number> = {
  uncovered: 300,
  disabled: 200,
  thin: 100,
  covered: 0,
};

export function gapStatus(activeRules: number, totalRules: number): GapStatus {
  if (activeRules <= 0) return totalRules > 0 ? 'disabled' : 'uncovered';
  if (activeRules === 1) return 'thin';
  return 'covered';
}

/**
 * Priority: techniques actually seen in your alerts outrank theoretical gaps;
 * within each band, worse coverage and more alerts rank higher.
 */
export function gapPriority(status: GapStatus, observedAlerts: number): number {
  if (status === 'covered') return 0;
  const observedBand = observedAlerts > 0 ? 10_000 : 0;
  return observedBand + STATUS_WEIGHT[status] + Math.min(observedAlerts, 9_999) / 100;
}

export function buildTechniqueGaps(
  detection: DetectionCoverage | undefined,
  observed: MitreCoverage | undefined,
): TechniqueGap[] {
  const rows = new Map<string, TechniqueGap>();

  const upsert = (id: string): TechniqueGap => {
    const key = id.trim().toUpperCase();
    let row = rows.get(key);
    if (!row) {
      row = {
        techniqueId: key,
        techniqueName: null,
        tactic: null,
        activeRules: 0,
        totalRules: 0,
        inactiveRules: 0,
        observedAlerts: 0,
        status: 'uncovered',
        priority: 0,
      };
      rows.set(key, row);
    }
    return row;
  };

  for (const cell of detection?.cells ?? []) {
    if (!cell.techniqueId) continue;
    const row = upsert(cell.techniqueId);
    row.activeRules += cell.activeRules;
    row.totalRules += cell.totalRules;
    row.inactiveRules += cell.inactiveRules;
    row.techniqueName = row.techniqueName ?? cell.techniqueName ?? null;
    row.tactic = row.tactic ?? cell.tactic ?? null;
  }

  for (const cell of observed?.cells ?? []) {
    if (!cell.techniqueId) continue;
    const row = upsert(cell.techniqueId);
    row.observedAlerts += cell.alerts ?? 0;
    row.techniqueName = row.techniqueName ?? (cell.techniqueName || null);
    row.tactic = row.tactic ?? (cell.tactic || null);
  }

  for (const row of rows.values()) {
    row.status = gapStatus(row.activeRules, row.totalRules);
    row.priority = gapPriority(row.status, row.observedAlerts);
  }

  return [...rows.values()].sort(
    (a, b) => b.priority - a.priority || a.techniqueId.localeCompare(b.techniqueId),
  );
}

export interface GapSummary {
  techniques: number;
  covered: number;
  coveragePct: number;
  observedUncovered: number;
  disabledOnly: number;
  thin: number;
}

export function summarizeGaps(rows: TechniqueGap[]): GapSummary {
  const covered = rows.filter((r) => r.activeRules > 0).length;
  return {
    techniques: rows.length,
    covered,
    coveragePct: rows.length ? Math.round((covered / rows.length) * 100) : 0,
    observedUncovered: rows.filter(
      (r) => r.observedAlerts > 0 && (r.status === 'uncovered' || r.status === 'disabled'),
    ).length,
    disabledOnly: rows.filter((r) => r.status === 'disabled').length,
    thin: rows.filter((r) => r.status === 'thin').length,
  };
}
