import { describe, expect, it } from 'vitest';

import {
  actorsFromLlmPayload,
  actorsFromObservation,
  actorStoryParts,
  buildTimelineChain,
  formatActorStory,
  mergeActors,
} from './CorrelationAttackChainTab';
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
        users: ['a-tavana'],
        hosts: ['cao01vw148.cao.ir'],
      },
      {
        observation_key: 'obs-b',
        role: 'execution',
        kill_chain: ['execution'],
        first_seen: '2026-06-01T12:10:00Z',
        techniques: ['T1059'],
        hosts: ['cao01vw148.cao.ir'],
        tokens: [{ token: 'process:powershell.exe', kind: 'process', value: 'powershell.exe', weight: 1 }],
      },
    ];

    const chain = buildTimelineChain(timeline, observations);
    expect(chain).toHaveLength(2);
    expect(chain[0].alertId).toBe('a1');
    expect(chain[0].isSeed).toBe(true);
    expect(chain[0].actors.users).toContain('a-tavana');
    expect(chain[0].actors.hosts).toContain('cao01vw148.cao.ir');
    expect(chain[1].actors.processes).toContain('powershell.exe');
    expect(chain[1].dtSeconds).toBe(600);
  });

  it('returns empty for an empty timeline', () => {
    expect(buildTimelineChain([], [])).toEqual([]);
  });
});

describe('actorsFromLlmPayload', () => {
  it('reads Splunk alert_fields into user → host → process story', () => {
    const actors = actorsFromLlmPayload({
      alert_fields: {
        dest: 'cao01vw148.cao.ir',
        user: 'a-tavana',
        process_name: 'NServiceBus.Host.exe',
        Image: 'D:\\Pargar\\Automation\\NServiceBus.Host.exe',
        src: '10.1.2.3',
      },
    });
    expect(actors.users).toEqual(['a-tavana']);
    expect(actors.hosts).toEqual(['cao01vw148.cao.ir']);
    expect(actors.ips).toEqual(['10.1.2.3']);
    expect(actors.processes).toContain('NServiceBus.Host.exe');
    expect(formatActorStory(actors)).toBe(
      'user a-tavana → ip 10.1.2.3 → host cao01vw148.cao.ir → process NServiceBus.Host.exe',
    );
    expect(actorStoryParts(actors).map((p) => p.kind)).toEqual([
      'user',
      'ip',
      'host',
      'process',
    ]);
  });
});

describe('mergeActors', () => {
  it('prefers observation + payload without duplicates', () => {
    const merged = mergeActors(
      actorsFromObservation({
        observation_key: 'x',
        users: ['a-tavana'],
        hosts: ['cao01vw148.cao.ir'],
      }),
      actorsFromLlmPayload({
        alert_fields: {
          user: 'a-tavana',
          dest: 'cao01vw148.cao.ir',
          process_exec: 'powershell.exe',
        },
      }),
    );
    expect(merged.users).toEqual(['a-tavana']);
    expect(merged.hosts).toEqual(['cao01vw148.cao.ir']);
    expect(merged.processes).toEqual(['powershell.exe']);
  });
});
