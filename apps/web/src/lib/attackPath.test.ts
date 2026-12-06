import { describe, expect, it } from 'vitest';

import {
  assignAttackPathSteps,
  formatPathStep,
  phaseRank,
} from './attackPath';

describe('attackPath', () => {
  it('ranks kill-chain phases with reconnaissance first', () => {
    expect(phaseRank(['Exploitation'])).toBe(4);
    expect(phaseRank(['lateral-movement'])).toBe(10);
    expect(phaseRank([])).toBe(999);
  });

  it('numbers observations by time then kill-chain', () => {
    const steps = assignAttackPathSteps([
      {
        observation_key: 'later',
        first_seen: '2026-12-03T02:00:00Z',
        kill_chain: ['Initial Access'],
        role: 'initial_access:web',
      },
      {
        observation_key: 'earlier',
        first_seen: '2026-12-03T01:00:00Z',
        kill_chain: ['Delivery'],
        role: 'initial_access:web',
      },
      {
        observation_key: 'same-time-later-phase',
        first_seen: '2026-12-03T01:00:00Z',
        kill_chain: ['Exfiltration'],
        role: 'exfiltration:dns',
      },
    ]);
    expect(steps.get('earlier')).toBe(1);
    expect(steps.get('same-time-later-phase')).toBe(2);
    expect(steps.get('later')).toBe(3);
  });

  it('prefers timeline event times when supplied', () => {
    const steps = assignAttackPathSteps(
      [
        { observation_key: 'a', first_seen: '2026-12-03T05:00:00Z', role: 'x' },
        { observation_key: 'b', first_seen: '2026-12-03T01:00:00Z', role: 'y' },
      ],
      [
        { observation_key: 'a', time: '2026-12-03T00:30:00Z' },
        { observation_key: 'b', time: '2026-12-03T02:00:00Z' },
      ]
    );
    expect(steps.get('a')).toBe(1);
    expect(steps.get('b')).toBe(2);
  });

  it('formats circled steps for 1..20', () => {
    expect(formatPathStep(1)).toBe('①');
    expect(formatPathStep(20)).toBe('⑳');
    expect(formatPathStep(21)).toBe('#21');
  });
});
