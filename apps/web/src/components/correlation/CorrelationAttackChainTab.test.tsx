import { describe, expect, it } from 'vitest';

import { buildTimelineChain } from './CorrelationAttackChainTab';
import type {
  CandidateObservation,
  CandidateTimelineEvent,
} from '@/hooks/useCaseCandidates';

describe('buildTimelineChain', () => {
  it('orders unique alerts oldest → newest and marks the seed', () => {
    const timeline: CandidateTimelineEvent[] = [
      {
        alert_id: 'a2',
        title: 'Later execution',
        severity: 'high',
        time: '2026-06-01T12:10:00Z',
        observation_key: 'obs-b',
        techniques: ['T1059'],
      },
      {
        alert_id: 'a1',
        title: 'Initial delivery',
        severity: 'medium',
        time: '2026-06-01T12:00:00Z',
        observation_key: 'obs-a',
        techniques: ['T1566'],
      },
      {
        alert_id: 'a1',
        title: 'Initial delivery (dup)',
        severity: 'medium',
        time: '2026-06-01T12:00:00Z',
        observation_key: 'obs-a',
      },
    ];
    const observations: CandidateObservation[] = [
      {
        observation_key: 'obs-a',
        role: 'delivery',
        kill_chain: ['delivery'],
        first_seen: '2026-06-01T12:00:00Z',
        techniques: ['T1566'],
      },
      {
        observation_key: 'obs-b',
        role: 'execution',
        kill_chain: ['execution'],
        first_seen: '2026-06-01T12:10:00Z',
        techniques: ['T1059'],
      },
    ];

    const chain = buildTimelineChain(timeline, observations);
    expect(chain).toHaveLength(2);
    expect(chain[0].alertId).toBe('a1');
    expect(chain[0].isSeed).toBe(true);
    expect(chain[0].step).toBe(1);
    expect(chain[1].alertId).toBe('a2');
    expect(chain[1].step).toBe(2);
    expect(chain[1].dtSeconds).toBe(600);
  });

  it('returns empty for an empty timeline', () => {
    expect(buildTimelineChain([], [])).toEqual([]);
  });
});
