/**
 * Attack-path step numbers for correlation graph observation nodes.
 *
 * Order: earliest first_seen / timeline time → kill-chain phase → role → key.
 * The resulting 1..N map is what the canvas paints inside / beside each
 * observation node so analysts can read the campaign as a numbered walk.
 */

export const PHASE_ORDER: Record<string, number> = {
  reconnaissance: 1,
  recon: 1,
  'weaponization': 2,
  delivery: 3,
  exploitation: 4,
  installation: 5,
  'command-and-control': 6,
  'command and control': 6,
  'actions-on-objectives': 7,
  'actions-on-objective': 7,
  'initial-access': 3,
  'initial access': 3,
  execution: 4,
  persistence: 5,
  'privilege-escalation': 6,
  'privilege escalation': 6,
  'defense-evasion': 7,
  'defense evasion': 7,
  'credential-access': 8,
  'credential access': 8,
  discovery: 9,
  'lateral-movement': 10,
  'lateral movement': 10,
  collection: 11,
  exfiltration: 13,
  impact: 14,
};

export interface AttackPathObservation {
  observation_key: string;
  first_seen?: string | null;
  kill_chain?: string[] | null;
  role?: string | null;
}

export interface AttackPathTimelineEvent {
  observation_key?: string | null;
  time?: string | null;
}

export function phaseRank(killChain: string[] | null | undefined): number {
  if (!killChain?.length) return 999;
  let best = 999;
  for (const phase of killChain) {
    const rank = PHASE_ORDER[String(phase).trim().toLowerCase()];
    if (rank !== undefined && rank < best) best = rank;
  }
  return best;
}

function parseTime(value: string | null | undefined): number {
  if (!value) return Number.POSITIVE_INFINITY;
  const at = Date.parse(value);
  return Number.isFinite(at) ? at : Number.POSITIVE_INFINITY;
}

/**
 * Assign 1-based attack-path step numbers to observation keys.
 *
 * When `timeline` is supplied, the earliest event time per observation wins
 * over `first_seen` (matches the graph reveal walk).
 */
export function assignAttackPathSteps(
  observations: readonly AttackPathObservation[],
  timeline?: readonly AttackPathTimelineEvent[] | null
): Map<string, number> {
  const fromTimeline = new Map<string, number>();
  for (const event of timeline ?? []) {
    if (!event.observation_key || !event.time) continue;
    const at = parseTime(event.time);
    if (!Number.isFinite(at)) continue;
    const current = fromTimeline.get(event.observation_key);
    fromTimeline.set(
      event.observation_key,
      current === undefined ? at : Math.min(current, at)
    );
  }

  const ranked = [...observations].sort((a, b) => {
    const ta = fromTimeline.get(a.observation_key) ?? parseTime(a.first_seen);
    const tb = fromTimeline.get(b.observation_key) ?? parseTime(b.first_seen);
    if (ta !== tb) return ta - tb;
    const pa = phaseRank(a.kill_chain);
    const pb = phaseRank(b.kill_chain);
    if (pa !== pb) return pa - pb;
    const roleCmp = (a.role ?? '').localeCompare(b.role ?? '');
    if (roleCmp !== 0) return roleCmp;
    return a.observation_key.localeCompare(b.observation_key);
  });

  const steps = new Map<string, number>();
  ranked.forEach((obs, index) => {
    steps.set(obs.observation_key, index + 1);
  });
  return steps;
}

/** Circled digits for steps 1–20; falls back to `#N` beyond that. */
export function formatPathStep(step: number): string {
  if (step >= 1 && step <= 20) {
    return String.fromCodePoint(0x2460 + step - 1);
  }
  return `#${step}`;
}
