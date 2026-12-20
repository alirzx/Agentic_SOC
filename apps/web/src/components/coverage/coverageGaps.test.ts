import { describe, expect, it } from 'vitest';
import type { DetectionCoverage, MitreCoverage } from '@/lib/api';
import { buildTechniqueGaps, gapStatus, summarizeGaps } from './coverageGaps';

const detection: DetectionCoverage = {
  tactics: ['Execution', 'Persistence'],
  cells: [
    { techniqueId: 'T1059', tactic: 'Execution', techniqueName: 'Command and Scripting Interpreter', totalRules: 3, activeRules: 3, inactiveRules: 0 },
    { techniqueId: 'T1053', tactic: 'Execution', techniqueName: 'Scheduled Task/Job', totalRules: 1, activeRules: 1, inactiveRules: 0 },
    { techniqueId: 'T1547', tactic: 'Persistence', techniqueName: 'Boot or Logon Autostart', totalRules: 2, activeRules: 0, inactiveRules: 2 },
  ],
  summary: { totalRules: 6, activeRules: 4, inactiveRules: 2, techniques: 3, coveredTechniques: 2 },
  generatedAt: '2026-11-16T00:00:00Z',
};

const observed: MitreCoverage = {
  tactics: ['Execution', 'Credential Access'],
  cells: [
    { techniqueId: 't1003', techniqueName: 'OS Credential Dumping', tactic: 'Credential Access', detections: 0, alerts: 42, intensity: 1 },
    { techniqueId: 'T1059', techniqueName: 'Command and Scripting Interpreter', tactic: 'Execution', detections: 3, alerts: 10, intensity: 0.5 },
    { techniqueId: 'T1547', techniqueName: 'Boot or Logon Autostart', tactic: 'Persistence', detections: 0, alerts: 0, intensity: 0 },
  ],
  generatedAt: '2026-11-16T00:00:00Z',
};

describe('gapStatus', () => {
  it('classifies coverage depth', () => {
    expect(gapStatus(0, 0)).toBe('uncovered');
    expect(gapStatus(0, 2)).toBe('disabled');
    expect(gapStatus(1, 1)).toBe('thin');
    expect(gapStatus(2, 3)).toBe('covered');
  });
});

describe('buildTechniqueGaps', () => {
  const rows = buildTechniqueGaps(detection, observed);

  it('joins both sources by technique id (case-insensitive)', () => {
    expect(rows.map((r) => r.techniqueId).sort()).toEqual(['T1003', 'T1053', 'T1059', 'T1547']);
    const t1003 = rows.find((r) => r.techniqueId === 'T1003')!;
    expect(t1003.observedAlerts).toBe(42);
    expect(t1003.status).toBe('uncovered');
    expect(t1003.tactic).toBe('Credential Access');
  });

  it('ranks observed-and-undetected techniques first, covered ones last', () => {
    expect(rows[0].techniqueId).toBe('T1003');
    expect(rows[rows.length - 1].techniqueId).toBe('T1059');
    // Disabled rules outrank a single active rule when neither was observed.
    const order = rows.map((r) => r.techniqueId);
    expect(order.indexOf('T1547')).toBeLessThan(order.indexOf('T1053'));
  });

  it('handles missing sources', () => {
    expect(buildTechniqueGaps(undefined, undefined)).toEqual([]);
    expect(buildTechniqueGaps(detection, undefined)).toHaveLength(3);
  });
});

describe('summarizeGaps', () => {
  it('counts coverage and gap categories', () => {
    const s = summarizeGaps(buildTechniqueGaps(detection, observed));
    expect(s).toEqual({
      techniques: 4,
      covered: 2,
      coveragePct: 50,
      observedUncovered: 1,
      disabledOnly: 1,
      thin: 1,
    });
  });
});
