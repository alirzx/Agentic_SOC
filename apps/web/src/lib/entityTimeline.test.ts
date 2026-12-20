import { describe, expect, it } from 'vitest';

import { buildEntityTimeline, buildTimelineFromObservationKeys, observationHasEntity, type ObservationLike } from './entityTimeline';

const observation = (overrides: Partial<ObservationLike>): ObservationLike => ({
  observation_key: 'entity|T1003|aaa',
  role: 'credential_access:lsass',
  first_seen: '2026-11-14T08:00:00Z',
  ...overrides,
});

const entity = { id: 'host:b_104', kind: 'host', label: 'b_104', token: 'host:b_104' };

describe('observationHasEntity', () => {
  it('matches on the engine token', () => {
    expect(
      observationHasEntity(observation({ tokens: [{ token: 'host:b_104' }] }), entity)
    ).toBe(true);
  });

  it('falls back to the kind’s entity list', () => {
    expect(observationHasEntity(observation({ hosts: ['b_104'] }), entity)).toBe(true);
    expect(observationHasEntity(observation({ hosts: ['other'] }), entity)).toBe(false);
  });

  it('does not match a different value of the same kind', () => {
    expect(
      observationHasEntity(observation({ tokens: [{ token: 'host:b_105' }] }), entity)
    ).toBe(false);
  });
});

describe('buildEntityTimeline', () => {
  const observations = [
    observation({
      observation_key: 'later',
      first_seen: '2026-11-14T10:00:00Z',
      hosts: ['b_104'],
    }),
    observation({
      observation_key: 'first',
      first_seen: '2026-11-14T07:30:00Z',
      hosts: ['b_104'],
    }),
    observation({ observation_key: 'unrelated', hosts: ['other'] }),
  ];
  const timeline = [
    { alert_id: 'a2', observation_key: 'later', title: 'Second', time: '2026-11-14T10:05:00Z' },
    { alert_id: 'a1', observation_key: 'first', title: 'First', time: '2026-11-14T07:31:00Z' },
    { alert_id: 'a0', observation_key: 'first', title: 'Earlier', time: '2026-11-14T07:20:00Z' },
    { alert_id: 'z9', observation_key: 'unrelated', title: 'Other', time: '2026-11-14T06:00:00Z' },
  ];

  it('links the entity to the observation that saw it first', () => {
    const detail = buildEntityTimeline(entity, observations, timeline);
    expect(detail.firstObservation?.key).toBe('first');
    expect(detail.firstObservation?.at).toBe('2026-11-14T07:20:00.000Z');
  });

  it('orders events by time and drops unrelated observations', () => {
    const detail = buildEntityTimeline(entity, observations, timeline);
    expect(detail.events.map((event) => event.alertId)).toEqual(['a0', 'a1', 'a2']);
    expect(detail.events.map((event) => event.title)).toEqual(['Earlier', 'First', 'Second']);
  });

  it('counts each observation’s own events', () => {
    const detail = buildEntityTimeline(entity, observations, timeline);
    expect(detail.observations.map((entry) => [entry.key, entry.events])).toEqual([
      ['first', 2],
      ['later', 1],
    ]);
  });

  it('attaches a witness to the entity of its canonical winner', () => {
    const detail = buildEntityTimeline(
      entity,
      observations,
      [
        {
          alert_id: 'canonical-1',
          observation_key: 'first',
          title: 'Canonical alert',
          time: '2026-11-14T07:31:00Z',
          deduplicated: false,
          occurrence_count: 2,
        },
        {
          alert_id: 'witness-1',
          observation_key: 'dedup:witness-1',
          canonical_alert_id: 'canonical-1',
          title: 'Witness alert',
          time: '2026-11-14T07:32:00Z',
          deduplicated: true,
          occurrence_count: 3,
        },
      ]
    );

    expect(detail.events.map((event) => event.alertId)).toEqual([
      'canonical-1',
      'witness-1',
    ]);
    expect(detail.events[1]).toMatchObject({
      deduplicated: true,
      occurrenceCount: 3,
    });
  });

  it('preserves deduplicated and occurrence-count metadata on entity alerts', () => {
    const detail = buildEntityTimeline(
      entity,
      observations,
      [
        {
          alert_id: 'canonical-1',
          observation_key: 'first',
          title: 'Canonical',
          severity: 'medium',
          time: '2026-11-14T07:24:00Z',
          deduplicated: false,
          occurrence_count: 2,
        },
        {
          alert_id: 'witness-1',
          observation_key: 'dedup:witness-1',
          canonical_alert_id: 'canonical-1',
          title: 'Witness',
          severity: 'medium',
          time: '2026-11-14T07:25:00Z',
          deduplicated: true,
          occurrence_count: 3,
        },
      ]
    );

    expect(detail.events).toHaveLength(2);
    expect(detail.events[1]).toMatchObject({
      alertId: 'witness-1',
      deduplicated: true,
      occurrenceCount: 3,
    });
  });

  it('uses first_seen when an observation has no events in the timeline', () => {
    const detail = buildEntityTimeline(entity, observations, []);
    expect(detail.firstObservation?.key).toBe('first');
    expect(detail.firstObservation?.at).toBe('2026-11-14T07:30:00.000Z');
    expect(detail.events).toHaveLength(0);
  });

  it('returns an empty timeline for an entity nothing links to', () => {
    const detail = buildEntityTimeline(
      { id: 'host:ghost', kind: 'host', label: 'ghost', token: 'host:ghost' },
      observations,
      timeline
    );
    expect(detail.firstObservation).toBeNull();
    expect(detail.events).toHaveLength(0);
  });
});

describe('buildTimelineFromObservationKeys', () => {
  it('shows alerts for the given observation keys without entity matching', () => {
    const obs = [observation({ observation_key: 'tw:key1', role: 'exfiltration' })];
    const tl = [
      { alert_id: 'a1', observation_key: 'tw:key1', title: 'Data exfil', time: '2026-11-25T08:45:00Z', severity: 'high' },
      { alert_id: 'a2', observation_key: 'other:key', title: 'Unrelated', time: '2026-11-25T09:00:00Z' },
    ];
    const result = buildTimelineFromObservationKeys(['tw:key1'], obs, tl);
    expect(result.events).toHaveLength(1);
    expect(result.events[0].alertId).toBe('a1');
    expect(result.firstObservation?.key).toBe('tw:key1');
  });

  it('returns empty timeline when no keys match', () => {
    const result = buildTimelineFromObservationKeys(['missing'], [], []);
    expect(result.firstObservation).toBeNull();
    expect(result.events).toHaveLength(0);
  });
});
