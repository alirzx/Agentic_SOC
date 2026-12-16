import type { Core, NodeSingular, Position } from 'cytoscape';

export const layouts = ['Force', 'Circular', 'Grouped', 'Radial'] as const;
export type Layout = typeof layouts[number];

const byId = (a: NodeSingular, b: NodeSingular) => a.id().localeCompare(b.id());
const polar = (radius: number, angle: number, x = 0, y = 0) =>
  ({ x: x + radius * Math.cos(angle), y: y + radius * Math.sin(angle) });

export function seed(index: number) {
  // Golden angle keeps the starting disc compact even for large graphs.
  return polar(48 * Math.sqrt(index), index * Math.PI * (3 - Math.sqrt(5)));
}

function grouped(nodes: NodeSingular[]) {
  const groups = new Map<string, NodeSingular[]>();
  for (const node of nodes) {
    const key = node.data('type');
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key)!.push(node);
  }
  // Pack variable-size groups in rows so a large alert cluster does not
  // reserve an equally large empty cell for every singleton type.
  const rowLimit = Math.ceil(Math.sqrt(nodes.length)) * 90;
  let x = 0, y = 0, height = 0;
  for (const key of [...groups.keys()].sort()) {
    const group = groups.get(key)!;
    const width = Math.ceil(Math.sqrt(group.length));
    const span = 56 * width + 60;
    if (x && x + span > rowLimit) {
      y += height;
      height = x = 0;
    }
    group.forEach((node, i) => node.position({
      x: x + i % width * 56, y: y + Math.floor(i / width) * 56,
    }));
    height = Math.max(height, span);
    x += span;
  }
}

function radial(nodes: NodeSingular[], selected: string | null) {
  const root = nodes.find(n => n.id() === selected) ??
    nodes.reduce((best, n) => n.degree(false) > best.degree(false) ? n : best);
  const distance = new Map([[root.id(), 0]]);
  const queue = [root];
  const rings: NodeSingular[][] = [];
  for (const node of queue) {
    const level = distance.get(node.id())!;
    (rings[level] ??= []).push(node);
    node.neighborhood().nodes().forEach(peer => {
      if (!distance.has(peer.id())) {
        distance.set(peer.id(), level + 1);
        queue.push(peer);
      }
    });
  }
  // Separate outer ring for unreachable nodes, with an extra gap.
  const outside = nodes.filter(node => !distance.has(node.id()));
  if (outside.length) rings.push([], outside);
  let radius = 0;
  rings.forEach((ring, level) => {
    if (level) radius = Math.max(radius + 94, ring.length * 9);
    ring.sort(byId).forEach((node, i) => node.position(polar(radius, 2 * Math.PI * i / ring.length)));
  });
}

export function layoutGraph(cy: Core, mode: Layout = 'Force', selected: string | null = null) {
  const nodes = cy.nodes().toArray().sort(byId);
  const count = nodes.length;
  if (!count) return;
  if (mode === 'Circular') {
    cy.layout({ name: 'circle', sort: byId, animate: false, padding: 38 }).run();
    return;
  }
  cy.batch(() => {
    if (mode === 'Grouped') grouped(nodes);
    else if (mode === 'Radial') radial(nodes, selected);
    else nodes.forEach((node, i) => node.position(seed(i)));
  });
  if (mode !== 'Force') {
    cy.fit(undefined, 38);
    return;
  }
  cy.layout({ name: 'cose', animate: false, fit: true, padding: 38, randomize: false,
    numIter: Math.max(42, Math.min(350, Math.ceil(30000 / count))),
    idealEdgeLength: () => count <= 50 ? 105 : count <= 300 ? 90 : 68,
    nodeDimensionsIncludeLabels: false }).run();
}

export function placeNew(cy: Core, existing: Set<string>) {
  const added = cy.nodes().toArray().filter(node => !existing.has(node.id())).sort(byId);
  if (!added.length) return;
  const bounds = cy.nodes().filter(n => existing.has(n.id())).boundingBox({ includeLabels: false });
  const offsets = new Map<string, number>();
  let isolated = 0;
  cy.batch(() => {
    for (const node of added) {
      const peers = node.neighborhood().nodes().filter(n => existing.has(n.id()));
      if (!peers.length) {
        const i = isolated++;
        node.position({ x: bounds.x2 + 72 + i % 32 * 56, y: bounds.y1 + Math.floor(i / 32) * 56 });
        continue;
      }
      const center: Position = { x: 0, y: 0 };
      peers.forEach(peer => {
        center.x += peer.position('x') / peers.length;
        center.y += peer.position('y') / peers.length;
      });
      const key = Math.round(center.x / 40) + ',' + Math.round(center.y / 40);
      const i = offsets.get(key) ?? 0;
      offsets.set(key, i + 1);
      node.position(polar(54 * Math.sqrt(i + 1), i * 2.4, center.x, center.y));
    }
  });
}
