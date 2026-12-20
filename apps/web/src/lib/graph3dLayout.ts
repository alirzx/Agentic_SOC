/**
 * Deterministic 3D placement for the correlation graph.
 *
 * The 2D canvas earns its readability from the community pass: bubbles joined
 * by their shared evidence. The 3D view keeps that same partition and gives
 * each bubble volume — a cluster becomes a small sphere of nodes, and the
 * clusters themselves sit on a larger sphere so orbiting reveals the campaign
 * from every side without a physics simulation.
 *
 * Pure and deterministic (ids sorted, golden-angle spirals), so the scene is
 * identical on every open and testable without WebGL.
 */

export interface NodePosition3D {
  x: number;
  y: number;
  z: number;
}

export interface Layout3DOptions {
  /** Multiplier on the radius that carries the cluster centres. */
  spread?: number;
}

const GOLDEN_ANGLE = Math.PI * (3 - Math.sqrt(5));

/**
 * Radius of one community's own sphere, grown by its member count.
 *
 * The cube root keeps the density of a bubble constant as it fills up, which is
 * what a plain packing would do — but a mark has a floor below which it stops
 * being clickable, so a 84-node bubble needs visibly more air per node than a
 * 12-node one, not the same. The relief term is that extra air: it grows the
 * bubbles (and, because the shell is sized from the widest bubble, the gaps
 * between them) only once a community is already busy, so a small campaign
 * looks exactly as it did before.
 */
function clusterRadius(size: number): number {
  const shell = Math.cbrt(Math.max(1, size));
  const relief = 1 + 0.12 * Math.max(0, shell - 2);
  return 18 + 14 * shell * relief;
}

export function layoutGraph3D(
  nodeIds: readonly string[],
  communityOf: ReadonlyMap<string, string>,
  options: Layout3DOptions = {}
): Map<string, NodePosition3D> {
  const spread = options.spread ?? 1;

  const groups = new Map<string, string[]>();
  for (const id of [...nodeIds].sort((a, b) => a.localeCompare(b))) {
    const community = communityOf.get(id) ?? 'h:isolated';
    const members = groups.get(community);
    if (members) members.push(id);
    else groups.set(community, [id]);
  }

  // Biggest community at the north pole-ish start, then by id: a stable order
  // is what makes the scene the same on every open.
  const keys = [...groups.keys()].sort((a, b) => {
    const sizeDiff = groups.get(b)!.length - groups.get(a)!.length;
    return sizeDiff !== 0 ? sizeDiff : a.localeCompare(b);
  });
  const count = keys.length;
  const widest = Math.max(...keys.map((key) => clusterRadius(groups.get(key)!.length)));
  const shell = spread * widest * (1.5 + 0.9 * Math.sqrt(count));
  // A flatter sphere: orbiting is easier to follow when the scene is not a
  // perfect ball, and labels at the poles stop fighting the camera.
  const verticalSquash = 0.72;

  const result = new Map<string, NodePosition3D>();
  keys.forEach((key, clusterIndex) => {
    const members = groups.get(key)!;
    const y = count === 1 ? 0 : 1 - (2 * (clusterIndex + 0.5)) / count;
    const ring = Math.sqrt(Math.max(0, 1 - y * y));
    const theta = GOLDEN_ANGLE * clusterIndex;
    const centre = {
      x: Math.cos(theta) * ring * shell,
      y: y * shell * verticalSquash,
      z: Math.sin(theta) * ring * shell,
    };
    const radius = clusterRadius(members.length);

    members.forEach((id, memberIndex) => {
      const memberY = 1 - (2 * (memberIndex + 0.5)) / members.length;
      const memberRing = Math.sqrt(Math.max(0, 1 - memberY * memberY));
      const memberTheta = GOLDEN_ANGLE * memberIndex + (clusterIndex % 11) * 0.7;
      result.set(id, {
        x: centre.x + Math.cos(memberTheta) * memberRing * radius,
        y: centre.y + memberY * radius,
        z: centre.z + Math.sin(memberTheta) * memberRing * radius,
      });
    });
  });

  return result;
}

export function is3DPanPointer(
  panMode: boolean,
  shiftKey: boolean,
  ctrlKey: boolean,
  metaKey = false
): boolean {
  return panMode || shiftKey || ctrlKey || metaKey;
}

export interface Graph3DLabelCounts {
  nodeCap: number;
  linkCap: number;
  clusterCap: number;
}

export function graph3DLabelCounts(nodeCount: number): Graph3DLabelCounts {
  const safeCount = Number.isFinite(nodeCount) ? Math.max(0, Math.floor(nodeCount)) : 0;
  if (safeCount <= 40) {
    return {
      nodeCap: 150,
      linkCap: 120,
      clusterCap: 0,
    };
  }
  const denseStep = Math.floor((safeCount - 150) / 150);
  return {
    nodeCap: safeCount <= 150 ? 150 : Math.max(60, 150 - denseStep * 30),
    linkCap: safeCount <= 150 ? 120 : Math.max(40, 120 - denseStep * 20),
    clusterCap: Math.min(24, Math.max(1, Math.ceil(safeCount / 25))),
  };
}

export function label3DWorldHeight(
  sceneRadius: number,
  nodeCount: number,
  kind: 'leaf' | 'edge' | 'cluster' = 'leaf'
): number {
  const safeRadius = Number.isFinite(sceneRadius) ? Math.max(1, sceneRadius) : 1;
  const safeCount = Number.isFinite(nodeCount) ? Math.max(1, nodeCount) : 1;
  const growth = Math.max(1, Math.min(1.8, safeRadius / 150));
  const dense = Math.min(1, Math.max(0, (safeCount - 120) / 230));
  if (kind === 'cluster') {
    return Math.max(12, Math.min(46, safeRadius * 0.055 * (1 - dense * 0.12)));
  }
  if (kind === 'edge') {
    return Math.max(8, Math.min(26, safeRadius * 0.028 * growth * (1 - dense * 0.18)));
  }
  return Math.max(10, Math.min(30, safeRadius * 0.035 * growth * (1 - dense * 0.12)));
}

export function edge3DLabelPoint(
  source: NodePosition3D,
  target: NodePosition3D
): NodePosition3D {
  return {
    x: (source.x + target.x) / 2,
    y: (source.y + target.y) / 2,
    z: (source.z + target.z) / 2,
  };
}

export interface Graph3DNodeLabelSize {
  width: number;
  height: number;
}

export function node3DLabelSize(markHeight: number, lineCount: number): Graph3DNodeLabelSize {
  const safeMarkHeight = Number.isFinite(markHeight) ? Math.max(4, markHeight) : 4;
  const safeLines = Number.isFinite(lineCount) ? Math.min(3, Math.max(1, Math.floor(lineCount))) : 1;
  return {
    width: safeMarkHeight * 1.18,
    height: safeMarkHeight * (0.78 + 0.15 * (safeLines - 1)),
  };
}

export interface Front3DCluster {
  community: string;
  x: number;
  y: number;
  z: number;
  radius: number;
}

export function prioritizeFront3DClusters(
  clusters: readonly Front3DCluster[],
  camera: NodePosition3D,
  maxCount: number
): string[] {
  const safeMax = Number.isFinite(maxCount) ? Math.max(0, Math.floor(maxCount)) : 0;
  return [...clusters]
    .sort((a, b) => {
      const aDistance = Math.hypot(a.x - camera.x, a.y - camera.y, a.z - camera.z) - a.radius * 0.25;
      const bDistance = Math.hypot(b.x - camera.x, b.y - camera.y, b.z - camera.z) - b.radius * 0.25;
      return aDistance - bDistance || a.community.localeCompare(b.community);
    })
    .slice(0, safeMax)
    .map((cluster) => cluster.community);
}

export interface Graph3DLabelRect {
  id: string;
  kind: 'cluster' | 'node' | 'edge';
  community?: string;
  x: number;
  y: number;
  width: number;
  height: number;
  distance: number;
}

export function resolve3DLabelRects(
  rects: readonly Graph3DLabelRect[],
  padding = 3
): Map<string, boolean> {
  const safePadding = Number.isFinite(padding) ? Math.max(0, padding) : 0;
  const priority: Record<Graph3DLabelRect['kind'], number> = {
    cluster: 0,
    node: 1,
    edge: 2,
  };
  const visible = new Map<string, boolean>();
  const occupied: Array<{ x1: number; x2: number; y1: number; y2: number }> = [];

  [...rects]
    .sort((a, b) =>
      priority[a.kind] - priority[b.kind] ||
      a.distance - b.distance ||
      a.id.localeCompare(b.id)
    )
    .forEach((rect) => {
      const plate = {
        x1: rect.x - rect.width / 2 - safePadding,
        x2: rect.x + rect.width / 2 + safePadding,
        y1: rect.y - rect.height / 2 - safePadding,
        y2: rect.y + rect.height / 2 + safePadding,
      };
      const overlaps = occupied.some((box) =>
        plate.x2 <= box.x1 ||
        plate.x1 >= box.x2 ||
        plate.y2 <= box.y1 ||
        plate.y1 >= box.y2
          ? false
          : true
      );
      visible.set(rect.id, !overlaps);
      if (!overlaps) occupied.push(plate);
    });

  return visible;
}

export interface Graph3DLabelPolicyOptions {
  autoRotate: boolean;
  zoomRatio: number;
  nodeCount: number;
  clusterCount: number;
}

export interface Graph3DLabelPolicy {
  clusterLabelCount: number;
  leafLabelCount: number;
  edgeLabelCount: number;
}

export function labelPolicyFor3DView(options: Graph3DLabelPolicyOptions): Graph3DLabelPolicy {
  const zoomRatio = Number.isFinite(options.zoomRatio) ? Math.max(0.25, options.zoomRatio) : 1;
  const nodeCount = Number.isFinite(options.nodeCount) ? Math.max(0, Math.floor(options.nodeCount)) : 0;
  const clusterCount = Number.isFinite(options.clusterCount) ? Math.max(0, Math.floor(options.clusterCount)) : 0;
  const zoomed = zoomRatio >= 1.18;

  if (options.autoRotate) {
    return {
      clusterLabelCount: clusterCount,
      leafLabelCount: zoomed ? (nodeCount <= 40 ? nodeCount : 150) : (nodeCount <= 40 ? nodeCount : 24),
      edgeLabelCount: zoomed ? (nodeCount <= 40 ? 120 : 80) : (nodeCount <= 40 ? 120 : 30),
    };
  }

  return {
    clusterLabelCount: clusterCount,
    leafLabelCount: zoomed
      ? nodeCount <= 40 ? nodeCount : 150
      : nodeCount <= 40 ? nodeCount : 60,
    edgeLabelCount: zoomed
      ? nodeCount <= 40 ? 120 : 80
      : nodeCount <= 40 ? 120 : 36,
  };
}

export interface FitCameraOptions {
  /** The points the frame must contain. */
  points: readonly NodePosition3D[];
  /** The orbit target: the camera always looks at this point. */
  centre: NodePosition3D;
  /** Unit vector from the centre to the camera. */
  direction: NodePosition3D;
  /** Vertical field of view, in degrees. */
  fovDegrees: number;
  /** Viewport width / height. */
  aspect: number;
  /**
   * Fraction of the viewport half-axis the points may fill. Under 1 leaves a
   * margin; 1 touches the edge exactly.
   */
  fill?: number;
  /** World-space radius added around each point — a node mark's half size. */
  pad?: number;
}

const dot = (a: NodePosition3D, b: NodePosition3D) =>
  a.x * b.x + a.y * b.y + a.z * b.z;

const cross = (a: NodePosition3D, b: NodePosition3D): NodePosition3D => ({
  x: a.y * b.z - a.z * b.y,
  y: a.z * b.x - a.x * b.z,
  z: a.x * b.y - a.y * b.x,
});

function unit(vector: NodePosition3D): NodePosition3D {
  const length = Math.hypot(vector.x, vector.y, vector.z) || 1;
  return { x: vector.x / length, y: vector.y / length, z: vector.z / length };
}

/**
 * Camera distance at which every point fits the frame at the requested fill.
 *
 * The orbit view used to frame itself from the bounding radius (a fixed
 * multiple of it), which is the wrong quantity: those bounds span the empty gaps
 * between bubbles as well as the bubbles themselves, so a campaign floated in
 * the middle third of the canvas and Fit read as a zoom-out.
 *
 * The projection is solved instead of approximated: each point is projected into
 * the camera's own axes at a trial distance, and its mark is padded by `pad`
 * (marks are camera-facing sprites of fixed world width, so the padding is a
 * share of the depth). The camera always looks at `centre` from the same
 * direction, so the view axes are constant and only the depth changes with the
 * distance — which makes the fit monotonic and a bisection exact to well under a
 * pixel.
 */
export function fitCameraDistance(options: FitCameraOptions): number {
  const fill = options.fill ?? 0.92;
  const pad = options.pad ?? 0;
  const halfVertical = Math.tan((Math.max(1, options.fovDegrees) * Math.PI) / 360);
  const aspect = Math.max(0.01, options.aspect);
  const direction = unit(options.direction);
  // Any up vector that is not the view direction; the frame is symmetric, so
  // only the magnitudes of the projected coordinates matter.
  const up =
    Math.abs(direction.y) > 0.99 ? { x: 1, y: 0, z: 0 } : { x: 0, y: 1, z: 0 };
  const right = unit(cross(up, direction));
  const upAxis = cross(direction, right);

  const offsets = options.points.map((point) => {
    const offset = {
      x: point.x - options.centre.x,
      y: point.y - options.centre.y,
      z: point.z - options.centre.z,
    };
    return {
      x: dot(offset, right),
      y: dot(offset, upAxis),
      depth: dot(offset, direction),
      radius: Math.hypot(offset.x, offset.y, offset.z),
    };
  });
  if (offsets.length === 0) return 1;

  const fits = (distance: number) =>
    offsets.every((offset) => {
      const depth = distance - offset.depth;
      if (depth <= 1e-6) return false;
      const padNdc = pad / (depth * halfVertical);
      return (
        Math.abs(offset.x) / (depth * halfVertical * aspect) + padNdc <= fill &&
        Math.abs(offset.y) / (depth * halfVertical) + padNdc <= fill
      );
    });

  // Start from "just outside the furthest point" and open up until it fits, then
  // bisect. The distance that fits is unique because every term falls as the
  // camera backs away.
  let high = Math.max(...offsets.map((offset) => offset.radius)) + 1;
  for (let guard = 0; guard < 64 && !fits(high); guard += 1) high *= 2;
  let low = 0;
  for (let step = 0; step < 48; step += 1) {
    const middle = (low + high) / 2;
    if (fits(middle)) high = middle;
    else low = middle;
  }
  return high;
}

/**
 * Typical distance between neighbouring nodes in a finished layout.
 *
 * The orbit view needs this to size a mark: the mark must stay narrower than
 * the room the layout gives it, or a campaign with dedup switched off paints a
 * ball of overlapping silhouettes that hides both its nodes and its links.
 *
 * Sampled, not exact. The full pairwise matrix is 810k distance tests on a
 * 900-node campaign, and the mark only needs the order of magnitude, so every
 * `sampleSize`-th node is measured against all of them. Distances are in the
 * layout's own world units and scale with the scene, so callers should express
 * a mark size as a fraction of this rather than as an absolute number.
 */
export function estimateNodeSpacing(
  positions: ReadonlyMap<string, NodePosition3D>,
  ids: readonly string[],
  sampleSize = 220
): number {
  const points: NodePosition3D[] = [];
  for (const id of ids) {
    const point = positions.get(id);
    if (point) points.push(point);
  }
  if (points.length < 2) return 0;

  const step = Math.max(1, Math.ceil(points.length / sampleSize));
  const nearest: number[] = [];
  for (let index = 0; index < points.length; index += step) {
    const from = points[index];
    let best = Infinity;
    for (let other = 0; other < points.length; other += 1) {
      if (other === index) continue;
      const to = points[other];
      const distance = Math.hypot(from.x - to.x, from.y - to.y, from.z - to.z);
      if (distance < best) best = distance;
    }
    if (Number.isFinite(best)) nearest.push(best);
  }
  if (nearest.length === 0) return 0;

  nearest.sort((a, b) => a - b);
  // The lower quartile rather than the median: the cap exists to protect the
  // tightest corner of the scene, not the average bubble.
  return nearest[Math.floor(nearest.length * 0.25)];
}

/**
 * How tall a name may stand in world units before it stops growing on screen.
 *
 * The 3D names are sprites with a fixed world size, so they scale with whatever
 * the camera distance is: the tour's cluster fit now enters a small bubble, and
 * a name that was sized for the overview filled a third of the canvas there and
 * ran off the edge over the toolbar. Capping the world height against the
 * vertical frustum keeps a name the same size on screen however close the
 * camera gets.
 */
export function capLabelWorldHeight(
  cameraDistance: number,
  fovDegrees: number,
  screenShare: number
): number {
  const halfVertical = (Math.max(1, fovDegrees) * Math.PI) / 360;
  const share = Math.min(1, Math.max(0, screenShare));
  return 2 * Math.max(0, cameraDistance) * Math.tan(halfVertical) * share;
}

/**
 * A label's world size with its height held under `screenShare` of the viewport.
 *
 * Width follows the height so the texture keeps its aspect ratio; a label that
 * already fits is returned untouched, so the overview frame is unchanged.
 */
export function capLabelWorldSize(
  size: { width: number; height: number },
  cameraDistance: number,
  fovDegrees: number,
  screenShare: number
): { width: number; height: number } {
  const cap = capLabelWorldHeight(cameraDistance, fovDegrees, screenShare);
  if (size.height <= cap || size.height <= 0) return size;
  return { width: (size.width * cap) / size.height, height: cap };
}
