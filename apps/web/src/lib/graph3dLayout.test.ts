import { describe, expect, it } from 'vitest';
import * as THREE from 'three';

import * as graph3d from './graph3dLayout';

const distance3D = (
  a: { x: number; y: number; z: number },
  b: { x: number; y: number; z: number }
) => Math.hypot(a.x - b.x, a.y - b.y, a.z - b.z);

const centroid = (points: { x: number; y: number; z: number }[]) => ({
  x: points.reduce((sum, point) => sum + point.x, 0) / points.length,
  y: points.reduce((sum, point) => sum + point.y, 0) / points.length,
  z: points.reduce((sum, point) => sum + point.z, 0) / points.length,
});

describe('layoutGraph3D', () => {
  const ids = ['a1', 'a2', 'a3', 'b1', 'b2', 'b3'];
  const communityOf = new Map([
    ['a1', 'c0'],
    ['a2', 'c0'],
    ['a3', 'c0'],
    ['b1', 'c1'],
    ['b2', 'c1'],
    ['b3', 'c1'],
  ]);

  it('places every node once, with finite coordinates', () => {
    const positions = graph3d.layoutGraph3D(ids, communityOf);
    expect(positions.size).toBe(ids.length);
    for (const point of positions.values()) {
      expect(Number.isFinite(point.x)).toBe(true);
      expect(Number.isFinite(point.y)).toBe(true);
      expect(Number.isFinite(point.z)).toBe(true);
    }
  });

  it('keeps the two communities apart in space', () => {
    const positions = graph3d.layoutGraph3D(ids, communityOf);
    const a = centroid(['a1', 'a2', 'a3'].map((id) => positions.get(id)!));
    const b = centroid(['b1', 'b2', 'b3'].map((id) => positions.get(id)!));
    expect(distance3D(a, b)).toBeGreaterThan(30);
  });

  it('keeps nodes of one community closer to each other than to the other community', () => {
    const positions = graph3d.layoutGraph3D(ids, communityOf);
    const near = distance3D(positions.get('a1')!, positions.get('a2')!);
    const far = distance3D(positions.get('a1')!, positions.get('b1')!);
    expect(near).toBeLessThan(far);
  });

  it('is deterministic regardless of input order', () => {
    const first = graph3d.layoutGraph3D(ids, communityOf);
    const second = graph3d.layoutGraph3D([...ids].reverse(), communityOf);
    for (const id of ids) {
      expect(second.get(id)).toEqual(first.get(id));
    }
  });

  it('handles a single community without dividing by zero', () => {
    const one = new Map([['a', 'c0'], ['b', 'c0']]);
    const positions = graph3d.layoutGraph3D(['a', 'b'], one);
    expect(positions.size).toBe(2);
    expect(distance3D(positions.get('a')!, positions.get('b')!)).toBeGreaterThan(0);
  });

  it('honours the spread multiplier', () => {
    const tight = graph3d.layoutGraph3D(ids, communityOf, { spread: 0.5 });
    const wide = graph3d.layoutGraph3D(ids, communityOf, { spread: 2 });
    const tightSpan = distance3D(tight.get('a1')!, tight.get('b1')!);
    const wideSpan = distance3D(wide.get('a1')!, wide.get('b1')!);
    expect(wideSpan).toBeGreaterThan(tightSpan);
  });

  it('reports a positive gap between neighbouring nodes', () => {
    const positions = graph3d.layoutGraph3D(ids, communityOf);
    const gap = graph3d.estimateNodeSpacing(positions, ids);
    expect(gap).toBeGreaterThan(0);
    // The quartile cannot exceed the longest leg of the layout.
    expect(gap).toBeLessThan(distance3D(positions.get('a1')!, positions.get('b1')!));
  });

  it('frames every point inside the requested fill', () => {
    const points = Array.from({ length: 60 }, (_, index) => ({
      x: Math.cos(index) * 120,
      y: Math.sin(index * 1.7) * 90,
      z: Math.cos(index * 0.6) * 150,
    }));
    const centre = { x: 0, y: 0, z: 0 };
    const direction = { x: 0.45, y: 0.35, z: 1 };
    const distance = graph3d.fitCameraDistance({
      points,
      centre,
      direction,
      fovDegrees: 55,
      aspect: 1.6,
      fill: 0.92,
    });

    // Verified through three's own projection rather than by repeating the
    // implementation's arithmetic.
    const camera = new THREE.PerspectiveCamera(55, 1.6, 1, 100000);
    const dir = new THREE.Vector3(0.45, 0.35, 1).normalize();
    camera.position.set(0, 0, 0).addScaledVector(dir, distance);
    camera.lookAt(0, 0, 0);
    camera.updateMatrixWorld();
    const probe = new THREE.Vector3();
    let widest = 0;
    for (const point of points) {
      probe.set(point.x, point.y, point.z).project(camera);
      widest = Math.max(widest, Math.abs(probe.x), Math.abs(probe.y));
    }
    expect(widest).toBeGreaterThan(0.9);
    expect(widest).toBeLessThanOrEqual(0.92 + 1e-3);
  });

  it('frames tighter on a wide canvas than on a tall one', () => {
    const points = [
      { x: -300, y: -20, z: 0 },
      { x: 300, y: 20, z: 0 },
    ];
    const centre = { x: 0, y: 0, z: 0 };
    const direction = { x: 0, y: 0, z: 1 };
    const wide = graph3d.fitCameraDistance({ points, centre, direction, fovDegrees: 55, aspect: 2 });
    const tall = graph3d.fitCameraDistance({ points, centre, direction, fovDegrees: 55, aspect: 0.5 });
    expect(tall).toBeGreaterThan(wide);
  });

  it('backs off to leave room for the marks around each point', () => {
    const points = [
      { x: -100, y: 0, z: 0 },
      { x: 100, y: 0, z: 0 },
    ];
    const centre = { x: 0, y: 0, z: 0 };
    const direction = { x: 0, y: 0, z: 1 };
    const bare = graph3d.fitCameraDistance({ points, centre, direction, fovDegrees: 55, aspect: 1 });
    const padded = graph3d.fitCameraDistance({
      points,
      centre,
      direction,
      fovDegrees: 55,
      aspect: 1,
      pad: 12,
    });
    expect(padded).toBeGreaterThan(bare);
  });

  it('gives a busy bubble more room per node than a small one', () => {
    const small = ['s1', 's2', 's3', 's4'];
    const large = Array.from({ length: 60 }, (_, index) => `l${index}`);
    const smallMap = new Map(small.map((id) => [id, 'c0']));
    const largeMap = new Map(large.map((id) => [id, 'c0']));
    const smallGap = graph3d.estimateNodeSpacing(graph3d.layoutGraph3D(small, smallMap), small);
    const largeGap = graph3d.estimateNodeSpacing(graph3d.layoutGraph3D(large, largeMap), large);
    expect(largeGap).toBeGreaterThan(0);
    // A bubble of 60 must not keep the density of a bubble of 4.
    expect(largeGap).toBeLessThan(smallGap);
  });

  it('keeps edge labels at the exact midpoint in 3D', () => {
    expect(graph3d.edge3DLabelPoint({ x: -20, y: 4, z: 8 }, { x: 20, y: 12, z: 16 })).toEqual({
      x: 0,
      y: 8,
      z: 12,
    });
  });

  it('grows only within bounded label heights for a small scene', () => {
    expect(graph3d.label3DWorldHeight(100, 14, 'leaf')).toBeGreaterThan(4);
    expect(graph3d.label3DWorldHeight(100, 14, 'leaf')).toBeLessThanOrEqual(30);
  });

  it('reduces leaf and edge label caps for dense graphs', () => {
    const small = graph3d.graph3DLabelCounts(20);
    const dense = graph3d.graph3DLabelCounts(900);
    expect(small.nodeCap).toBeGreaterThan(dense.nodeCap);
    expect(small.linkCap).toBeGreaterThan(dense.linkCap);
  });

  it('keeps cluster labels independent of the leaf label cap', () => {
    const dense = graph3d.graph3DLabelCounts(900);
    expect(dense.clusterCap).toBeGreaterThan(0);
    expect(dense.clusterCap).toBeLessThanOrEqual(24);
  });

  it('selects only the closest clusters for the front label tier', () => {
    const front = graph3d.prioritizeFront3DClusters(
      [
        { community: 'back', x: 100, y: 0, z: 0, radius: 20 },
        { community: 'front', x: 10, y: 0, z: 0, radius: 20 },
        { community: 'middle', x: 50, y: 0, z: 0, radius: 20 },
      ],
      { x: 0, y: 0, z: 0 },
      2
    );
    expect(front).toEqual(['front', 'middle']);
  });

  it('maps Pan mode, Shift, and Ctrl to 3D pointer pan', () => {
    expect(graph3d.is3DPanPointer(false, false, false, false)).toBe(false);
    expect(graph3d.is3DPanPointer(true, false, false, false)).toBe(true);
    expect(graph3d.is3DPanPointer(false, true, false, false)).toBe(true);
    expect(graph3d.is3DPanPointer(false, false, true, false)).toBe(true);
  });

  it('keeps every cluster name plate visible with or without auto-rotate', () => {
    const rotating = graph3d.labelPolicyFor3DView({
      autoRotate: true,
      zoomRatio: 1,
      nodeCount: 88,
      clusterCount: 8,
    });
    const zoomed = graph3d.labelPolicyFor3DView({
      autoRotate: false,
      zoomRatio: 1.4,
      nodeCount: 88,
      clusterCount: 8,
    });
    expect(rotating.clusterLabelCount).toBe(8);
    expect(zoomed.clusterLabelCount).toBe(8);
  });

  it('shows more node and edge labels after zooming', () => {
    const fit = graph3d.labelPolicyFor3DView({
      autoRotate: false,
      zoomRatio: 1,
      nodeCount: 88,
      clusterCount: 8,
    });
    const zoomed = graph3d.labelPolicyFor3DView({
      autoRotate: true,
      zoomRatio: 1.4,
      nodeCount: 88,
      clusterCount: 8,
    });
    expect(zoomed.leafLabelCount).toBeGreaterThan(fit.leafLabelCount);
    expect(zoomed.edgeLabelCount).toBeGreaterThan(fit.edgeLabelCount);
  });

  it('reserves cluster labels first when screen-space overlap is resolved', () => {
    const visible = graph3d.resolve3DLabelRects([
      { id: 'edge', kind: 'edge', community: 'front', x: 100, y: 100, width: 40, height: 14, distance: 80 },
      { id: 'node', kind: 'node', community: 'front', x: 100, y: 100, width: 30, height: 30, distance: 70 },
      { id: 'cluster', kind: 'cluster', community: 'front', x: 100, y: 100, width: 80, height: 30, distance: 60 },
    ]);
    expect(visible.get('cluster')).toBe(true);
    expect(visible.get('node')).toBe(false);
    expect(visible.get('edge')).toBe(false);
  });

  it('keeps a 3D node label inside a slight expansion of the marker', () => {
    const oneLine = graph3d.node3DLabelSize(20, 1);
    const threeLines = graph3d.node3DLabelSize(20, 3);
    expect(oneLine.width).toBeLessThanOrEqual(24);
    expect(oneLine.height).toBeLessThanOrEqual(16);
    expect(threeLines.width).toBeLessThanOrEqual(24);
    expect(threeLines.height).toBeLessThanOrEqual(22);
  });
});

describe('capLabelWorldSize', () => {
  const size = { width: 4, height: 2 };

  it('leaves a name that already fits the frame untouched', () => {
    // 200 units out at a 55° vertical FOV the frustum is ~208 units tall, so a
    // 15% share is ~31 units — far more than this 2-unit name.
    expect(graph3d.capLabelWorldSize(size, 200, 55, 0.15)).toEqual(size);
  });

  it('holds a name to the same share of the viewport as the camera closes in', () => {
    const near = graph3d.capLabelWorldSize(size, 8, 55, 0.15);
    const frustum = 2 * 8 * Math.tan((55 * Math.PI) / 360);
    expect(near.height).toBeCloseTo(frustum * 0.15, 6);
    // Width follows the height, so the texture is never stretched.
    expect(near.width / near.height).toBeCloseTo(size.width / size.height, 6);
  });

  it('never grows a name and is monotonic in distance', () => {
    const near = graph3d.capLabelWorldSize(size, 4, 55, 0.15);
    const mid = graph3d.capLabelWorldSize(size, 8, 55, 0.15);
    expect(near.height).toBeLessThanOrEqual(mid.height);
    expect(mid.height).toBeLessThanOrEqual(size.height);
    expect(graph3d.capLabelWorldSize(size, 5000, 55, 0.15)).toEqual(size);
  });
});
