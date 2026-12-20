import { describe, expect, it } from 'vitest';

import type { CandidateGraphEdge, CandidateGraphNode } from '@/hooks/useCaseCandidates';
import { graphPalette } from '@/lib/graphTheme';

import {
  DEFAULT_MERGE_IDENTICAL_ACTIONS,
  KIND_BY_NAME,
  buildDisplayObservationProjection,
  buildLiveRevealState,
  filterRevealOrderToDrawnElements,
  replayEdgeIsVisible,
  formatSearchWindowNodeLabel,
  chooseActionEdgeLabelPoint,
  scaleActionEdgeLabelFontSize,
} from './CandidateGraphView';

const noBoxes = {
  x1: -100,
  x2: -100,
  y1: -100,
  y2: -100,
};

describe('graph selection palette', () => {
  it('uses a warm high-contrast red selection ring in both themes', () => {
    expect(graphPalette('dark').selection).toBe('#fb7185');
    expect(graphPalette('dark').selectionBorder).toBe('#fecdd3');
    expect(graphPalette('light').selection).toBe('#dc2626');
    expect(graphPalette('light').selectionBorder).toBe('#7f1d1d');
  });
});

describe('display observation aggregation', () => {
  it('merges identical actions by default in node mode', () => {
    expect(DEFAULT_MERGE_IDENTICAL_ACTIONS).toBe(true);

    const nodes: CandidateGraphNode[] = [];
    const edges: CandidateGraphEdge[] = [];
    for (let index = 0; index < 300; index += 1) {
      const observationId = `obs:${index}`;
      nodes.push({
        id: observationId,
        kind: 'observation',
        label: 'general:intrusion',
        observation_key: `general|${index}`,
        alert_count: 1,
      });
      edges.push({
        id: `${observationId}->host:shared`,
        source: observationId,
        target: 'host:shared',
        kind: 'OBSERVED_ON',
      });
    }
    nodes.push({ id: 'host:shared', kind: 'host', label: 'shared-host', alert_count: 300 });

    const projection = buildDisplayObservationProjection(nodes, edges, true, {
      foldIdenticalNodes: DEFAULT_MERGE_IDENTICAL_ACTIONS,
      foldIdenticalLabels: DEFAULT_MERGE_IDENTICAL_ACTIONS,
    });

    const hubs = projection.nodes.filter((node) => node.kind === 'observation');
    expect(hubs).toHaveLength(1);
    expect(hubs[0].observation_count).toBe(300);
    expect(hubs[0].alert_count).toBe(300);
    expect(projection.edges.filter((edge) => edge.kind === 'OBSERVED_ON')).toHaveLength(1);
  });

  it('folds duplicate observation nodes with the same label and topology', () => {
    const nodes: CandidateGraphNode[] = [
      { id: 'obs:1', kind: 'observation', label: 'execution', observation_key: 'execution|a', techniques: ['T1059.001'], alert_count: 2 },
      { id: 'obs:2', kind: 'observation', label: 'execution', observation_key: 'execution|b', techniques: ['T1059.001'], alert_count: 3 },
      { id: 'host:1', kind: 'host', label: 'win-a', token: 'host:win-a', alert_count: 5 },
    ];
    const edges: CandidateGraphEdge[] = [
      { id: 'obs:1->host:1', source: 'obs:1', target: 'host:1', kind: 'OBSERVED_ON' },
      { id: 'obs:2->host:1', source: 'obs:2', target: 'host:1', kind: 'OBSERVED_ON' },
    ];

    const projection = buildDisplayObservationProjection(nodes, edges, true);
    expect(projection.nodes).toHaveLength(2);
    const grouped = projection.nodes.find((node) => node.kind === 'observation');
    expect(grouped?.observation_count).toBe(2);
    expect(grouped?.observation_keys).toEqual(['execution|a', 'execution|b']);
    expect(grouped?.alert_count).toBe(5);
  });

  it('does not fold observations with different topology', () => {
    const nodes: CandidateGraphNode[] = [
      { id: 'obs:1', kind: 'observation', label: 'execution', observation_key: 'execution|a' },
      { id: 'obs:2', kind: 'observation', label: 'execution', observation_key: 'execution|b' },
      { id: 'host:1', kind: 'host', label: 'win-a' },
      { id: 'host:2', kind: 'host', label: 'win-b' },
    ];
    const edges: CandidateGraphEdge[] = [
      { id: 'obs:1->host:1', source: 'obs:1', target: 'host:1', kind: 'OBSERVED_ON' },
      { id: 'obs:2->host:2', source: 'obs:2', target: 'host:2', kind: 'OBSERVED_ON' },
    ];

    const projection = buildDisplayObservationProjection(nodes, edges, true);
    expect(projection.nodes.filter((node) => node.kind === 'observation')).toHaveLength(2);
  });

  it('leaves edge mode unchanged', () => {
    const nodes: CandidateGraphNode[] = [
      { id: 'obs:1', kind: 'observation', label: 'execution', observation_key: 'execution|a' },
      { id: 'obs:2', kind: 'observation', label: 'execution', observation_key: 'execution|b' },
      { id: 'host:1', kind: 'host', label: 'win-a' },
    ];
    const edges: CandidateGraphEdge[] = [
      { id: 'obs:1->host:1', source: 'obs:1', target: 'host:1', kind: 'OBSERVED_ON' },
      { id: 'obs:2->host:1', source: 'obs:2', target: 'host:1', kind: 'OBSERVED_ON' },
    ];

    const projection = buildDisplayObservationProjection(nodes, edges, false);
    expect(projection.nodes).toEqual(nodes);
    expect(projection.edges).toEqual(edges);
  });

  it('folds every observation that shares a label when merge is on', () => {
    // Same role, different hosts: the topology rule keeps these apart, the
    // label rule is what the graph setting asks for.
    const nodes: CandidateGraphNode[] = [
      { id: 'obs:1', kind: 'observation', label: 'c2:cobaltstrike', observation_key: 'c2|a' },
      { id: 'obs:2', kind: 'observation', label: 'c2:cobaltstrike', observation_key: 'c2|b' },
      { id: 'obs:3', kind: 'observation', label: 'general:intrusion', observation_key: 'gen|a' },
      { id: 'host:1', kind: 'host', label: 'win-a' },
      { id: 'host:2', kind: 'host', label: 'win-b' },
    ];
    const edges: CandidateGraphEdge[] = [
      { id: 'obs:1->host:1', source: 'obs:1', target: 'host:1', kind: 'OBSERVED_ON' },
      { id: 'obs:2->host:2', source: 'obs:2', target: 'host:2', kind: 'OBSERVED_ON' },
      { id: 'obs:3->host:1', source: 'obs:3', target: 'host:1', kind: 'OBSERVED_ON' },
    ];

    const projection = buildDisplayObservationProjection(nodes, edges, true, {
      foldIdenticalLabels: true,
    });
    const hubs = projection.nodes.filter((node) => node.kind === 'observation');
    expect(hubs).toHaveLength(2);
    const cobalt = hubs.find((node) => node.label === 'c2:cobaltstrike');
    expect(cobalt?.observation_count).toBe(2);
    expect(cobalt?.observation_keys).toEqual(['c2|a', 'c2|b']);
    // One aggregated link per entity the members touched, not one per member.
    expect(projection.edges.filter((edge) => edge.source === cobalt?.id)).toHaveLength(2);
  });

  it('does not fold actions when edge mode receives identical labels', () => {
    const nodes: CandidateGraphNode[] = [];
    const edges: CandidateGraphEdge[] = [];
    for (let index = 0; index < 300; index += 1) {
      nodes.push({
        id: `obs:${index}`,
        kind: 'observation',
        label: 'general:intrusion',
        observation_key: `general|${index}`,
        alert_count: 1,
      });
    }

    const projection = buildDisplayObservationProjection(nodes, edges, false, {
      foldIdenticalNodes: true,
      foldIdenticalLabels: true,
    });

    expect(projection.nodes).toHaveLength(300);
    expect(projection.edges).toHaveLength(0);
  });

  it('can disable observation folding completely for 300+ identical actions', () => {
    const nodes: CandidateGraphNode[] = [];
    const edges: CandidateGraphEdge[] = [];
    for (let index = 0; index < 300; index += 1) {
      const observationId = `obs:${index}`;
      nodes.push({
        id: observationId,
        kind: 'observation',
        label: 'general:intrusion',
        observation_key: `general|${index}`,
        alert_count: 1,
      });
      edges.push({
        id: `${observationId}->host:shared`,
        source: observationId,
        target: 'host:shared',
        kind: 'OBSERVED_ON',
      });
    }
    nodes.push({ id: 'host:shared', kind: 'host', label: 'shared-host', alert_count: 300 });

    const projection = buildDisplayObservationProjection(nodes, edges, true, {
      foldIdenticalNodes: false,
      foldIdenticalLabels: false,
    });

    expect(projection.nodes.filter((node) => node.kind === 'observation')).toHaveLength(300);
    expect(projection.nodes.filter((node) => node.kind === 'host')).toHaveLength(1);
  });

  it('keeps same-label observations apart when merge is off', () => {
    const nodes: CandidateGraphNode[] = [
      { id: 'obs:1', kind: 'observation', label: 'c2:cobaltstrike', observation_key: 'c2|a' },
      { id: 'obs:2', kind: 'observation', label: 'c2:cobaltstrike', observation_key: 'c2|b' },
      { id: 'host:1', kind: 'host', label: 'win-a' },
      { id: 'host:2', kind: 'host', label: 'win-b' },
    ];
    const edges: CandidateGraphEdge[] = [
      { id: 'obs:1->host:1', source: 'obs:1', target: 'host:1', kind: 'OBSERVED_ON' },
      { id: 'obs:2->host:2', source: 'obs:2', target: 'host:2', kind: 'OBSERVED_ON' },
    ];

    const projection = buildDisplayObservationProjection(nodes, edges, true);
    expect(projection.nodes.filter((node) => node.kind === 'observation')).toHaveLength(2);
  });
});

describe('entity kind metadata', () => {
  it('covers the complete typed correlation vocabulary', () => {
    expect(
      [
        'host',
        'user',
        'ip',
        'domain',
        'hash',
        'process_guid',
        'process_name',
        'url',
        'file',
        'registry',
        'command',
        'user_agent',
        'signature',
        'email_address',
        'email_subject',
        'service',
        'registry_value',
        'cloud_resource',
        'certificate',
      ].filter((kind) => !KIND_BY_NAME[kind])
    ).toEqual([]);
  });
});

describe('search window node labels', () => {
  it('uses one compact time range when both endpoints share a local date', () => {
    expect(
      formatSearchWindowNodeLabel(
        '2026-12-02T13:50:00+03:30',
        '2026-12-02T14:50:00+03:30',
      )
    ).toBe('02 Dec · 13:50–14:50');
  });

  it('keeps the date and time for windows that cross midnight', () => {
    expect(
      formatSearchWindowNodeLabel(
        '2026-12-02T23:50:00+03:30',
        '2026-12-03T00:50:00+03:30',
      )
    ).toBe('02 Dec 23:50 → 03 Dec 00:50');
  });

  it('falls back to a short label instead of leaking timezone in the node', () => {
    expect(formatSearchWindowNodeLabel(null, null)).toBe('Search window');
  });
});

describe('reveal playback edge visibility', () => {
  it('shows an edge only after both endpoints are visible', () => {
    expect(replayEdgeIsVisible(false, false)).toBe(false);
    expect(replayEdgeIsVisible(true, false)).toBe(false);
    expect(replayEdgeIsVisible(true, true)).toBe(true);
  });
});

describe('reveal playback live state', () => {
  it('keeps the schedule and element list in step after stale IDs are filtered', () => {
    const state = buildLiveRevealState(
      ['obs:stale', 'obs:drawn', 'edge:stale', 'edge:drawn'],
      new Set(['obs:drawn', 'edge:drawn']),
    );

    expect(state.list).toEqual(['obs:drawn', 'edge:drawn']);
    expect(state.fractions).toHaveLength(2);
    expect(state.fractions[0]).toBe(0);
    expect(state.fractions.at(-1)).toBe(1);
  });
});

describe('reveal playback element order', () => {
  it('keeps only nodes and edges that exist in the drawn canvas', () => {
    const order = [
      'obs:1',
      'edge:missing',
      'host:1',
      'edge:drawn',
    ];

    expect(
      filterRevealOrderToDrawnElements(order, new Set(['obs:1', 'host:1', 'edge:drawn']))
    ).toEqual(['obs:1', 'host:1', 'edge:drawn']);
  });

  it('does not duplicate element ids in the replay list', () => {
    expect(
      filterRevealOrderToDrawnElements(
        ['obs:1', 'obs:1', 'edge:drawn'],
        new Set(['obs:1', 'edge:drawn']),
      )
    ).toEqual(['obs:1', 'edge:drawn']);
  });
});

describe('scaleActionEdgeLabelFontSize', () => {
  it('grows edge labels with zoom in', () => {
    expect(scaleActionEdgeLabelFontSize(7, 2, 1)).toBe(14);
  });

  it('shrinks edge labels proportionally with zoom out', () => {
    expect(scaleActionEdgeLabelFontSize(7, 0.5, 1)).toBe(3.5);
  });

  it('uses the base size when fit zoom is invalid', () => {
    expect(scaleActionEdgeLabelFontSize(8, 2, 0)).toBe(8);
  });

  it('caps extreme zoom so edge labels never balloon', () => {
    expect(scaleActionEdgeLabelFontSize(7, 202, 1)).toBe(21);
  });
});

describe('chooseActionEdgeLabelPoint', () => {
  it('places the plate at the current midpoint when both endpoints are clear', () => {
    const placed = chooseActionEdgeLabelPoint(
      { x: 10, y: 20 },
      { x: 110, y: 20 },
      { x: 60, y: 20 },
      noBoxes,
      noBoxes,
      30,
      12
    );

    expect(placed.visible).toBe(true);
    expect(placed.point).toEqual({ x: 60, y: 20 });
  });

  it('recomputes the plate after the target endpoint moves', () => {
    const placed = chooseActionEdgeLabelPoint(
      { x: 0, y: 0 },
      { x: 140, y: 0 },
      { x: 70, y: 0 },
      noBoxes,
      noBoxes,
      30,
      12
    );

    expect(placed.visible).toBe(true);
    expect(placed.point).toEqual({ x: 70, y: 0 });
  });

  it('falls back off the nodes and keeps the label visible', () => {
    const placed = chooseActionEdgeLabelPoint(
      { x: 0, y: 0 },
      { x: 100, y: 0 },
      { x: 50, y: 0 },
      { x1: -20, x2: 20, y1: -20, y2: 20 },
      { x1: 80, x2: 120, y1: -20, y2: 20 },
      20,
      12
    );

    expect(placed.visible).toBe(true);
    expect(placed.point.x).toBeGreaterThanOrEqual(34);
  });

  it('moves along the line when an intermediate node covers the midpoint', () => {
    const sourceBox = { x1: -20, x2: 20, y1: -20, y2: 20 };
    const targetBox = { x1: 180, x2: 220, y1: -20, y2: 20 };
    const intermediateBox = { x1: 90, x2: 110, y1: -10, y2: 10 };
    const placed = chooseActionEdgeLabelPoint(
      { x: 0, y: 0 },
      { x: 200, y: 0 },
      { x: 100, y: 0 },
      sourceBox,
      targetBox,
      20,
      12,
      [sourceBox, targetBox, intermediateBox]
    );

    expect(placed.visible).toBe(true);
    expect(placed.point.y).toBe(0);
    expect(placed.point.x).toBeLessThan(90);
  });

  it('hides the plate instead of covering the graph when no clear slot exists', () => {
    const sourceBox = { x1: 0, x2: 100, y1: -50, y2: 50 };
    const targetBox = { x1: 0, x2: 100, y1: -50, y2: 50 };
    const placed = chooseActionEdgeLabelPoint(
      { x: 0, y: 0 },
      { x: 100, y: 0 },
      { x: 50, y: 0 },
      sourceBox,
      targetBox,
      40,
      20,
      [sourceBox, targetBox]
    );

    expect(placed.visible).toBe(false);
  });
});
