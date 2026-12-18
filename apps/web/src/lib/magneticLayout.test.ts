import { describe, expect, it } from 'vitest';

import { applyMagnetism, type MagneticEdge, type MagneticNode } from './magneticLayout';

const distance = (
  positions: Map<string, { x: number; y: number }>,
  a: string,
  b: string
): number => {
  const pa = positions.get(a)!;
  const pb = positions.get(b)!;
  return Math.hypot(pa.x - pb.x, pa.y - pb.y);
};

const linked: MagneticEdge[] = [{ source: 'host:a', target: 'user:b', weight: 6 }];

const nodes = (): MagneticNode[] => [
  { id: 'host:a', x: 0, y: 0, width: 100, height: 44 },
  { id: 'user:b', x: 300, y: 0, width: 90, height: 50 },
  { id: 'ip:1', x: 4, y: 0, width: 90, height: 36 },
];

describe('applyMagnetism', () => {
  it('pulls a linked pair toward its rest length', () => {
    const before = distance(new Map(nodes().map((n) => [n.id, { x: n.x, y: n.y }])), 'host:a', 'user:b');
    const after = applyMagnetism(nodes(), [{ source: 'host:a', target: 'user:b', weight: 2 }], {
      iterations: 20,
    });
    expect(distance(after, 'host:a', 'user:b')).toBeLessThan(before);
  });

  it('keeps a strong link shorter than a weak one', () => {
    const strong = applyMagnetism(nodes(), [{ source: 'host:a', target: 'user:b', weight: 12 }], {
      iterations: 30,
      targetLength: 260,
    });
    const weak = applyMagnetism(nodes(), [{ source: 'host:a', target: 'user:b', weight: 0 }], {
      iterations: 30,
      targetLength: 260,
    });
    expect(distance(strong, 'host:a', 'user:b')).toBeLessThan(
      distance(weak, 'host:a', 'user:b')
    );
  });

  it('pushes two unlinked leaves out of the gap', () => {
    const after = applyMagnetism(
      [
        { id: 'ip:1', x: 0, y: 0, width: 30, height: 30 },
        { id: 'ip:2', x: 2, y: 0, width: 30, height: 30 },
      ],
      [],
      { iterations: 20, gap: 20 }
    );
    expect(distance(after, 'ip:1', 'ip:2')).toBeGreaterThan(30);
  });

  it('keeps two nodes apart by their outlines, not by a constant', () => {
    const at = (width: number) =>
      applyMagnetism(
        [
          { id: 'a', x: 0, y: 0, width, height: 40 },
          { id: 'b', x: 2, y: 0, width, height: 40 },
        ],
        [],
        { iterations: 30, gap: 10 }
      );
    const narrow = distance(at(20), 'a', 'b');
    const wide = distance(at(160), 'a', 'b');
    // Half of each node plus the gap: the wide pair must end up further apart.
    expect(wide).toBeGreaterThan(narrow + 60);
    expect(wide).toBeGreaterThanOrEqual(160 + 10 - 1);
  });

  it('does not let a linked pair be drawn inside each other', () => {
    const after = applyMagnetism(
      [
        { id: 'host:a', x: 0, y: 0, width: 120, height: 50 },
        { id: 'user:b', x: 2, y: 0, width: 120, height: 50 },
      ],
      // The spring wants a long edge; repulsion still owns the overlap.
      [{ source: 'host:a', target: 'user:b', weight: 0 }],
      { iterations: 40, gap: 10, attraction: 0.1 }
    );
    expect(distance(after, 'host:a', 'user:b')).toBeGreaterThan(60);
  });

  it('leaves a linked pair at rest length alone', () => {
    const after = applyMagnetism(
      [
        { id: 'host:a', x: 0, y: 0, width: 40, height: 40 },
        { id: 'user:b', x: 128, y: 0, width: 40, height: 40 },
      ],
      [{ source: 'host:a', target: 'user:b', weight: 0 }],
      { iterations: 5, gap: 10, targetLength: 128 }
    );
    expect(distance(after, 'host:a', 'user:b')).toBeCloseTo(128, 1);
  });

  it('never moves a node further than the per-iteration cap', () => {
    const after = applyMagnetism(nodes(), linked, { iterations: 3, maxStep: 4 });
    const origin = nodes().find((node) => node.id === 'user:b')!;
    const moved = Math.abs(after.get('user:b')!.x - origin.x);
    expect(moved).toBeLessThanOrEqual(12);
  });

  it('is deterministic', () => {
    const first = applyMagnetism(nodes(), linked, { iterations: 12 });
    const second = applyMagnetism([...nodes()].reverse(), [...linked], { iterations: 12 });
    for (const node of nodes()) {
      expect(first.get(node.id)).toEqual(second.get(node.id));
    }
  });

  it('does not pull the strongest link inside its own outlines', () => {
    // A host and the domain of the same name are the strongest pair in the
    // graph; their rest length is far shorter than the two labels are wide.
    const pair: MagneticNode[] = [
      { id: 'host:a', x: 0, y: 0, width: 180, height: 60 },
      { id: 'domain:a', x: 30, y: 0, width: 180, height: 60 },
    ];
    const after = applyMagnetism(pair, [{ source: 'host:a', target: 'domain:a', weight: 40 }], {
      iterations: 40,
    });
    expect(distance(after, 'host:a', 'domain:a')).toBeGreaterThanOrEqual(180);
  });

  it('handles empty input', () => {
    expect(applyMagnetism([], []).size).toBe(0);
  });
});
