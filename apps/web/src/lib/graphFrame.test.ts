import { describe, expect, it } from 'vitest';

import {
  fitPadding,
  frameFor,
  readableEdgeAngle,
  reframe,
  type FrameTransform,
} from './graphFrame';

/** A portrait picture: 100 wide, 300 tall, centred on the origin. */
const portrait = () =>
  new Map([
    ['a', { x: -50, y: -150 }],
    ['b', { x: 50, y: 150 }],
    ['c', { x: 20, y: -40 }],
  ]);

describe('frameFor', () => {
  it('widens the short axis of a portrait picture for a wide canvas', () => {
    const frame = frameFor(portrait(), 2, 6)!;
    expect(frame.scaleY).toBe(1);
    expect(frame.scaleX).toBeCloseTo(6, 5);
    expect(frame.centreX).toBeCloseTo(0, 5);
    expect(frame.centreY).toBeCloseTo(0, 5);
  });

  it('widens the other axis for a tall canvas', () => {
    const wide = new Map([
      ['a', { x: -200, y: -20 }],
      ['b', { x: 200, y: 20 }],
    ]);
    const frame = frameFor(wide, 0.5, 20)!;
    expect(frame.scaleX).toBe(1);
    expect(frame.scaleY).toBeCloseTo(20, 5);
  });

  it('caps the stretch so a panel cannot turn the graph into a ribbon', () => {
    expect(frameFor(portrait(), 6)!.scaleX).toBe(2);
  });

  it('never asks for a shrink', () => {
    const wide = new Map([
      ['a', { x: -300, y: -10 }],
      ['b', { x: 300, y: 10 }],
    ]);
    const frame = frameFor(wide, 0.2, 1.2)!;
    expect(frame.scaleX).toBe(1);
    expect(frame.scaleY).toBeCloseTo(1.2, 5);
  });

  it('leaves a picture that already matches the canvas alone', () => {
    const frame = frameFor(portrait(), 0.34)!;
    expect(frame).toEqual({ scaleX: 1, scaleY: 1, centreX: 0, centreY: 0 });
  });

  it('has nothing to say about a degenerate layout', () => {
    expect(frameFor(new Map(), 2)).toBeNull();
    expect(frameFor(new Map([['a', { x: 1, y: 1 }]]), 2)).toBeNull();
    expect(
      frameFor(
        new Map([
          ['a', { x: 0, y: 0 }],
          ['b', { x: 0, y: 0 }],
        ]),
        2
      )
    ).toBeNull();
  });
});

describe('reframe', () => {
  const flat: FrameTransform = { scaleX: 1, scaleY: 1, centreX: 0, centreY: 0 };
  const wide: FrameTransform = { scaleX: 2, scaleY: 1, centreX: 0, centreY: 0 };

  it('stretches away from the centre, not from the origin', () => {
    const moved = reframe({ x: 10, y: 5 }, flat, wide);
    expect(moved.x).toBeCloseTo(20, 6);
    expect(moved.y).toBeCloseTo(5, 6);
  });

  it('is reversible, so a panel closing restores the picture', () => {
    const original = { x: 37, y: -12 };
    const stretched = reframe(original, flat, wide);
    const back = reframe(stretched, wide, flat);
    expect(back.x).toBeCloseTo(original.x, 6);
    expect(back.y).toBeCloseTo(original.y, 6);
  });

  it('does not ratchet when the same frame is applied twice', () => {
    const once = reframe({ x: 10, y: 5 }, flat, wide);
    const twice = reframe(once, wide, wide);
    expect(twice.x).toBeCloseTo(once.x, 6);
  });
});

describe('readableEdgeAngle', () => {
  it('follows a horizontal edge', () => {
    expect(readableEdgeAngle(1, 0)).toBe(0);
    expect(readableEdgeAngle(-1, 0)).toBe(0);
  });

  it('keeps a vertical edge label upright', () => {
    expect(readableEdgeAngle(0, 1)).toBe(90);
    expect(readableEdgeAngle(0, -1)).toBe(-90);
  });

  it('flips a leftward, downward edge into the readable half', () => {
    expect(readableEdgeAngle(-1, -1)).toBe(45);
    expect(readableEdgeAngle(-1, 1)).toBe(-45);
  });

  it('is defined for a degenerate edge', () => {
    expect(readableEdgeAngle(0, 0)).toBe(0);
  });
});

describe('fitPadding', () => {
  it('stays a few percent of the shorter side', () => {
    expect(fitPadding(1200, 600)).toBe(27);
  });

  it('is clamped for tiny and huge canvases', () => {
    expect(fitPadding(100, 400)).toBe(16);
    expect(fitPadding(4000, 4000)).toBe(48);
  });
});
