/**
 * A short magnetic relaxation pass for the 2D correlation graph.
 *
 * `fcose` gives us a global layout: every edge is a spring, every node repels
 * every other node by the same degree-scaled constant. That cannot express the
 * thing an analyst actually wants to see — "a link holds its two ends at their
 * own distance, everything else keeps its outlines apart" — because its
 * repulsion is a single number for the whole picture.
 *
 * This pass runs after the layout has settled and works only on positions:
 *
 * * every drawn edge pulls its two endpoints toward a rest length that shrinks
 *   as the link gets stronger (a ×120 alert pair sits closer than a ×1 one);
 * * **every** pair — linked or not — is pushed apart while the two *outlines*
 *   would overlap, measured along the line between their centres. A node now
 *   carries two or three lines of text, so spacing measured between centres let
 *   a host and its leaf sit half inside each other: the distance a pair needs
 *   depends on how wide the two nodes actually are, not on a constant;
 * * movement is capped per iteration, so the pass nudges the settled picture
 *   instead of replacing it.
 *
 * Deterministic (sorted input, fixed iteration order, no randomness) and pure,
 * so the curve is testable without a browser.
 */

export interface MagneticNode {
  id: string;
  x: number;
  y: number;
  /**
   * Drawn size, in model units. Repulsion is about the outline, so a wide node
   * holds its neighbours further away than a dot does. Missing sizes fall back
   * to a small circle, which keeps the pass usable from a bare position list
   * (tests, the 3D hand-off).
   */
  width?: number;
  height?: number;
}

export interface MagneticEdge {
  source: string;
  target: string;
  /** Pair score or collapsed-alert count; larger pulls its ends closer. */
  weight?: number;
  /** Minimum centre distance reserved for a relationship label. */
  labelLengthFloor?: number;
}

export interface MagneticOptions {
  iterations?: number;
  /** Space kept between two node outlines, in model units. */
  gap?: number;
  /** Rest length of the weakest link, in model units. */
  targetLength?: number;
  /** Minimum length reserved for readable relationship captions. */
  labelLengthFloor?: number;
  /** How hard a spring pulls, as a fraction of the gap per iteration. */
  attraction?: number;
  /** How hard two overlapping outlines shove each other apart. */
  repulsion?: number;
  /** Cap on a node's movement per iteration. */
  maxStep?: number;
}

export interface MagneticPoint {
  x: number;
  y: number;
}

/** Size assumed for a node that did not declare one. */
const DEFAULT_SIZE = 40;

const pairKey = (a: string, b: string): string => (a < b ? `${a}|${b}` : `${b}|${a}`);

/**
 * Half of a node's extent along a unit direction.
 *
 * The bounding box of a rectangle projected on a direction: for the direction
 * straight across a wide node this is half its width, for the perpendicular it
 * is half its height. Approximating a silhouette with its box is deliberate —
 * the shapes are houses, tags and hexagons of similar footprint, and an exact
 * polygon projection would only make the picture jitter for a couple of pixels.
 */
function halfExtent(node: MagneticNode, ux: number, uy: number): number {
  const width = node.width ?? DEFAULT_SIZE;
  const height = node.height ?? DEFAULT_SIZE;
  return (Math.abs(ux) * width + Math.abs(uy) * height) / 2;
}

/**
 * Rest length for one link: strong links are short, weak links are long. The
 * floor stops a very strong pair from collapsing onto the same point.
 */
function restFor(weight: number, targetLength: number): number {
  const strength = Math.min(24, Math.max(0, weight));
  return targetLength * Math.max(0.45, 1 / (1 + 0.12 * strength));
}

export function applyMagnetism(
  nodes: readonly MagneticNode[],
  edges: readonly MagneticEdge[],
  options: MagneticOptions = {}
): Map<string, MagneticPoint> {
  const iterations = options.iterations ?? 60;
  const gap = options.gap ?? 16;
  const targetLength = options.targetLength ?? 140;
  const attraction = options.attraction ?? 0.35;
  const repulsion = options.repulsion ?? 0.5;
  const maxStep = options.maxStep ?? 18;

  const sorted = [...nodes].sort((a, b) => a.id.localeCompare(b.id));
  if (sorted.length === 0) return new Map();
  const index = new Map(sorted.map((node, position) => [node.id, position]));
  const points = sorted.map((node) => ({ x: node.x, y: node.y }));

  // One spring per linked pair; parallel edges keep the strongest (shortest).
  const springs: { a: number; b: number; rest: number; labelLengthFloor: number }[] = [];
  const bestRest = new Map<string, number>();
  const bestLabelFloor = new Map<string, number>();
  for (const edge of edges) {
    const a = index.get(edge.source);
    const b = index.get(edge.target);
    if (a === undefined || b === undefined || a === b) continue;
    const key = pairKey(edge.source, edge.target);
    const rest = restFor(edge.weight ?? 1, targetLength);
    const known = bestRest.get(key);
    if (known === undefined || rest < known) bestRest.set(key, rest);
    const labelLengthFloor = Math.max(0, edge.labelLengthFloor ?? 0);
    const knownFloor = bestLabelFloor.get(key) ?? 0;
    if (labelLengthFloor > knownFloor) bestLabelFloor.set(key, labelLengthFloor);
  }
  for (const [key, rest] of [...bestRest.entries()].sort(([x], [y]) => x.localeCompare(y))) {
    const [aId, bId] = key.split('|');
    const a = index.get(aId);
    const b = index.get(bId);
    if (a === undefined || b === undefined) continue;
    springs.push({ a, b, rest, labelLengthFloor: bestLabelFloor.get(key) ?? 0 });
  }

  // The bucket has to be at least as wide as the longest reach the pass tests,
  // or a pair that should repel is missed by the 3×3 neighbourhood scan.
  let widest = DEFAULT_SIZE;
  for (const node of sorted) {
    widest = Math.max(widest, node.width ?? DEFAULT_SIZE, node.height ?? DEFAULT_SIZE);
  }
  const cell = Math.max(8, widest + gap);

  for (let step = 0; step < iterations; step += 1) {
    const shiftX = new Float64Array(points.length);
    const shiftY = new Float64Array(points.length);

    // Attraction along the drawn links.
    for (const spring of springs) {
      const a = points[spring.a];
      const b = points[spring.b];
      let vx = b.x - a.x;
      let vy = b.y - a.y;
      let distance = Math.hypot(vx, vy);
      if (distance < 1e-6) {
        // Seed a deterministic direction so coincident nodes can separate.
        vx = spring.a < spring.b ? 1 : -1;
        vy = 0;
        distance = 1;
      }
      // A spring may not pull its two ends inside each other: the rest length a
      // strong link asks for is often shorter than the two labels are wide, and
      // without this floor the strongest pair in the graph — a host and the
      // domain of the same name — settles half inside its twin. Repulsion below
      // still adds the breathing room on top.
      const ux = vx / distance;
      const uy = vy / distance;
      const rest = Math.max(
        spring.rest,
        halfExtent(sorted[spring.a], ux, uy) + halfExtent(sorted[spring.b], ux, uy),
        spring.labelLengthFloor,
        options.labelLengthFloor ?? 0
      );
      const gapToRest = distance - rest;
      const move = Math.max(-maxStep, Math.min(maxStep, gapToRest * attraction)) / 2;
      const shiftUx = ux * move;
      const shiftUy = uy * move;
      shiftX[spring.a] += shiftUx;
      shiftY[spring.a] += shiftUy;
      shiftX[spring.b] -= shiftUx;
      shiftY[spring.b] -= shiftUy;
    }

    // Repulsion between every pair whose outlines would overlap, whether or not
    // a link joins them: a spring sets where two linked nodes *settle*, this
    // stops them from being drawn on top of each other while they settle.
    // Buckets keep this linear-ish on a 900-node component instead of scanning
    // every pair.
    const buckets = new Map<string, number[]>();
    for (let position = 0; position < points.length; position += 1) {
      const bucket = `${Math.floor(points[position].x / cell)}:${Math.floor(points[position].y / cell)}`;
      const list = buckets.get(bucket);
      if (list) list.push(position);
      else buckets.set(bucket, [position]);
    }
    for (let position = 0; position < points.length; position += 1) {
      const a = points[position];
      const cellX = Math.floor(a.x / cell);
      const cellY = Math.floor(a.y / cell);
      for (let dx = -1; dx <= 1; dx += 1) {
        for (let dy = -1; dy <= 1; dy += 1) {
          const list = buckets.get(`${cellX + dx}:${cellY + dy}`);
          if (!list) continue;
          for (const other of list) {
            if (other <= position) continue;
            const b = points[other];
            let vx = b.x - a.x;
            let vy = b.y - a.y;
            let distance = Math.hypot(vx, vy);
            // A coincident pair still needs a direction to separate along.
            const uxRaw = distance < 1e-6 ? 1 : vx / distance;
            const uyRaw = distance < 1e-6 ? 0 : vy / distance;
            const needed =
              halfExtent(sorted[position], uxRaw, uyRaw) +
              halfExtent(sorted[other], uxRaw, uyRaw) +
              gap;
            if (distance >= needed) continue;
            if (distance < 1e-6) {
              vx = 1;
              vy = 0;
              distance = 1;
            }
            const push = ((needed - distance) * repulsion) / 2;
            const ux = (vx / distance) * push;
            const uy = (vy / distance) * push;
            shiftX[position] -= ux;
            shiftY[position] -= uy;
            shiftX[other] += ux;
            shiftY[other] += uy;
          }
        }
      }
    }

    let moved = 0;
    for (let position = 0; position < points.length; position += 1) {
      const sx = Math.max(-maxStep, Math.min(maxStep, shiftX[position]));
      const sy = Math.max(-maxStep, Math.min(maxStep, shiftY[position]));
      if (sx === 0 && sy === 0) continue;
      points[position].x += sx;
      points[position].y += sy;
      moved += Math.abs(sx) + Math.abs(sy);
    }
    // Settled: no visible movement, stop spending frames on it.
    if (moved < 0.01) break;
  }

  return new Map(sorted.map((node, position) => [node.id, { ...points[position] }]));
}
