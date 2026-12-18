'use client';

import { useEffect, useRef, useState } from 'react';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { LineMaterial } from 'three/examples/jsm/lines/LineMaterial.js';
import { LineSegments2 } from 'three/examples/jsm/lines/LineSegments2.js';
import { LineSegmentsGeometry } from 'three/examples/jsm/lines/LineSegmentsGeometry.js';

import {
  CLUSTER_COLORS,
  clusterGraph,
  describeCluster,
  type ClusterSummary,
} from '@/lib/graphCommunities';
import {
  capLabelWorldSize,
  edge3DLabelPoint,
  estimateNodeSpacing,
  fitCameraDistance,
  graph3DLabelCounts,
  is3DPanPointer,
  label3DWorldHeight,
  labelPolicyFor3DView,
  layoutGraph3D,
  resolve3DLabelRects,
  type Graph3DLabelRect,
  node3DLabelSize,
} from '@/lib/graph3dLayout';
import { graphPalette, useGraphTheme, type GraphPalette } from '@/lib/graphTheme';
import { formatSearchWindowNodeLabel } from '@/lib/graphVisuals';
import {
  floatingLabelInkFor,
  labelHaloFor,
  wrapNodeLabel,
} from '@/lib/graphNodeLabel';
import type { CandidateGraph, CandidateGraphNode } from '@/hooks/useCaseCandidates';

/**
 * WebGL view of the correlation graph, built for demos and very large
 * campaigns. Loaded lazily (see `CandidateGraphView`) so nobody pays the three.js
 * bundle unless they ask for 3D.
 *
 * It is not a second layout engine: the same community partition that separates
 * the 2D bubbles is reused, and each community becomes a small sphere of nodes
 * placed on a larger sphere. No physics loop — the scene is deterministic and
 * opens instantly, and orbiting is what reveals structure in depth.
 */

/** Commands the 2D toolbar can forward while the orbit view is on screen. */
export interface Graph3DHandle {
  /** Dolly toward (factor > 1) or away from (factor < 1) the orbit target. */
  zoomBy: (factor: number) => void;
  resetView: () => void;
  /** Frame the whole scene (the toolbar's "Fit"). */
  fit: () => void;
  /** Put the orbit target on one node, keeping the current viewing angle. */
  focusNode: (id: string) => void;
  /** Frame one bubble: orbit target on its centre, distance to fit its shell. */
  focusCluster: (community: string) => void;
  /** PNG data URL of the current scene, as the camera sees it. */
  snapshot: () => string | null;
}

export type Graph3DAutoRotateMode = 'calm' | 'clusterZoom';

interface Graph3DViewProps {
  graph: CandidateGraph;
  hiddenIds: ReadonlySet<string>;
  removedIds: ReadonlySet<string>;
  /** Kind → colour, from the same KIND_META the 2D canvas uses. */
  colorFor: (kind: string) => string;
  /** Observation node / role → colour, shared with the 2D node projection. */
  nodeColorFor?: (kind: string, label?: string | null) => string;
  /** Action / correlation / entity edge → colour, shared with the 2D canvas. */
  edgeColorFor?: (
    kind: string,
    role?: string | null,
    entityKind?: string | null,
    correlationColor?: string,
  ) => string;
  /**
   * Kind → the outline the 2D canvas draws for it (`points` in the same −1..1
   * box, or `round` for the ellipse kinds). Passed in rather than duplicated so
   * the two projections cannot drift apart.
   */
  shapeFor?: (kind: string) => {
    points?: number[];
    round?: boolean;
    clock?: boolean;
    height: number;
  };
  onSelectNode?: (node: CandidateGraphNode | null) => void;
  /** Open details explicitly without changing the graph's Auto Details setting. */
  onOpenDetails?: (node: CandidateGraphNode) => void;
  /**
   * Edge tapped in the scene. It carries the same id the 2D canvas emits, so the
   * panel below the canvas and the highlight describe the same object.
   */
  onSelectEdge?: (edgeId: string | null) => void;
  /** Edge the inspector is showing; drawn bright on top of the faint links. */
  selectedEdgeId?: string | null;
  onClose: () => void;
  /**
   * The exact nodes / edges the 2D canvas is drawing. The graph passed in is the
   * whole candidate so bubbles keep their 2D names, but 3D must respect the
   * SHOW filters, the per-node neighbour budget (NBRS) and the pair-link toggle
   * — otherwise those controls silently do nothing after switching views.
   */
  drawnNodeIds?: ReadonlySet<string>;
  drawnEdgeIds?: ReadonlySet<string>;
  /** Compact spacing lays the cluster shells closer together. */
  compact?: boolean;
  /** Bubble keys the analyst collapsed — shared with the 2D canvas. */
  collapsedClusters?: ReadonlySet<string>;
  /** Collapse / expand one bubble; the same handler the 2D canvas uses. */
  onToggleCluster?: (key: string) => void;
  /** Members of the bubble the analyst focused, ringed like `activeId`. */
  activeClusterIds?: ReadonlySet<string>;
  /** Reports the bubbles for the entity panel's Clusters tab. */
  onClusters?: (clusters: ClusterSummary[]) => void;
  /** Row the analyst clicked in the entity list; drawn with a teal halo. */
  activeId?: string | null;
  /** Names for nodes and links. Off by default in 3D; the toolbar turns them on. */
  showLabels?: boolean;
  onToggleLabels?: () => void;
  /** Motion selected for the 3D Auto-rotate control. */
  autoRotateMode?: Graph3DAutoRotateMode;
  /**
   * Receives the camera commands for as long as the scene is mounted. The view
   * is loaded through `next/dynamic`, which does not forward refs, so the
   * toolbar's zoom buttons reach the camera through this callback instead.
   */
  onApi?: (api: Graph3DHandle | null) => void;
  /**
   * Undo Focus, expansion, Hide and Remove in one click. Shared with the 2D
   * canvas, so the control has to exist here too — otherwise an analyst who
   * switched to 3D could not get back to the whole campaign without leaving it.
   */
  onClearView?: () => void;
}

const EMPTY_CLUSTERS: ReadonlySet<string> = new Set();

/**
 * Drawn width of one link, in pixels.
 *
 * A plain `LineSegments` is one pixel wide whatever `linewidth` says, and a
 * single pixel at the palette's link alpha vanished into the dark surface: the
 * campaign read as loose clouds of nodes with no connections between them. The
 * fat-line material honours the width, so the links are the web the analyst
 * expects. Picking widens it further for the hit test only (see `pickEdge`).
 */
const LINK_WIDTH_PX = 2.4;

/** The selected / hovered link sits on top of the web, so it is wider still. */
const LINK_HIGHLIGHT_PX = 3.6;

interface Hovered3D {
  x: number;
  y: number;
  label: string;
  kind: string;
}

/**
 * World-space width of one node's mark.
 *
 * Shared by the node clouds and the camera framing, which has to know how far a
 * mark reaches past its centre — a frame built from node centres alone clipped
 * the outermost mark on a small campaign.
 *
 * Observations are the subject of the campaign, so they stay the largest mark;
 * entities follow the 2D sizing table. A silhouette covers less of its sprite
 * box than a square did, so the mark is sized up a notch to keep the same visual
 * weight. The size is expressed against the scene's framing radius instead of in
 * fixed world units: a fixed 9-unit mark is a readable dot on a 19-node campaign
 * and a sub-pixel speck on a 900-node one, and the floor is what stops a leaf
 * from disappearing when the camera is far out.
 *
 * A mark may not outgrow the room between neighbouring nodes either — and how
 * much overlap is still readable depends on how many marks share the scene. On a
 * 31-node campaign the shapes may touch (that is the size the 2D view uses and
 * it reads fine), but at 174/224 nodes with dedup off the same ratio painted a
 * solid block of hexagons that hid its own links. So the allowance falls from
 * 1.35× the measured gap on a quiet campaign to 0.85× on a busy one: past ~120
 * nodes the marks shrink, the links lengthen relative to them, and every node
 * stays individually clickable.
 */
function markWorldSize(
  kind: string,
  shapeHeight: number | undefined,
  sceneRadius: number,
  nodeGap: number,
  nodeCount: number
): number {
  const growth = Math.max(1, Math.min(1.8, sceneRadius / 150));
  const base =
    kind === 'observation'
      ? 20 * growth
      : Math.min(24, Math.max(11, (shapeHeight ?? 26) * 0.5)) * growth;
  const busy = Math.min(1, Math.max(0, (nodeCount - 120) / 230));
  const capRatio = (1.35 - 0.5 * busy) * (kind === 'observation' ? 1.1 : 1);
  const cap = Math.max(6, nodeGap * capRatio);
  return Math.min(base, cap);
}

/**
 * One node kind's 2D silhouette, rasterised into a point sprite.
 *
 * A PointsMaterial has exactly one sprite for the whole cloud, so a kind gets a
 * cloud of its own — that is what lets the orbit view inherit the shapes the 2D
 * canvas draws (house, person, diamond, tag, octagon) instead of painting every
 * node as the same square of colour. The sprite is white so the per-vertex
 * colour still supplies the kind's colour.
 */
function makeShapeTexture(shape: {
  points?: number[];
  round?: boolean;
  clock?: boolean;
}): THREE.Texture {
  const size = 64;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.fillStyle = '#ffffff';
    ctx.beginPath();
    if (shape.points && shape.points.length >= 6) {
      // The same −1..1 outlines the canvas paints, padded so the edges do not
      // touch the sprite border and get clipped.
      const scale = size * 0.44;
      for (let index = 0; index < shape.points.length; index += 2) {
        const x = size / 2 + shape.points[index] * scale;
        const y = size / 2 + shape.points[index + 1] * scale;
        if (index === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.closePath();
    } else if (shape.clock) {
      ctx.arc(size / 2, size / 2, size * 0.42, 0, Math.PI * 2);
      ctx.fill();
      ctx.strokeStyle = '#78350f';
      ctx.lineWidth = 4;
      ctx.beginPath();
      ctx.moveTo(size / 2, size / 2);
      ctx.lineTo(size / 2, size * 0.24);
      ctx.moveTo(size / 2, size / 2);
      ctx.lineTo(size * 0.70, size * 0.62);
      ctx.stroke();
      ctx.beginPath();
      ctx.fillStyle = '#78350f';
      ctx.arc(size / 2, size / 2, size * 0.045, 0, Math.PI * 2);
      ctx.fill();
    } else if (shape.round) {
      ctx.arc(size / 2, size / 2, size * 0.42, 0, Math.PI * 2);
    } else {
      ctx.rect(size * 0.16, size * 0.16, size * 0.68, size * 0.68);
    }
    ctx.fill();
  }
  const texture = new THREE.CanvasTexture(canvas);
  texture.needsUpdate = true;
  return texture;
}

/** A thin turquoise ring, drawn once and reused for the selected node. */
function makeRingTexture(color: string): THREE.Texture {
  const size = 128;
  const canvas = document.createElement('canvas');
  canvas.width = size;
  canvas.height = size;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.strokeStyle = color;
    ctx.lineWidth = 9;
    ctx.beginPath();
    ctx.arc(size / 2, size / 2, size / 2 - 9, 0, Math.PI * 2);
    ctx.stroke();
  }
  const texture = new THREE.CanvasTexture(canvas);
  texture.needsUpdate = true;
  return texture;
}

/** Same cut the 2D cluster pill applies to its title. */
function shortLabel(value: string, max: number): string {
  return value.length <= max ? value : `${value.slice(0, max - 1)}…`;
}

/** Trim a label to the width the canvas texture can show, without a mid-glyph cut. */
function fitText(ctx: CanvasRenderingContext2D, text: string, maxWidth: number): string {
  if (ctx.measureText(text).width <= maxWidth) return text;
  let cut = text;
  while (cut.length > 1 && ctx.measureText(`${cut}…`).width > maxWidth) {
    cut = cut.slice(0, -1);
  }
  return `${cut}…`;
}

/**
 * One floating name plate per bubble. A `Sprite` always faces the camera, so the
 * label stays readable while the scene orbits — no per-frame billboard work.
 */
function makeLabelSprite(
  title: string,
  subtitle: string,
  color: string,
  worldHeight: number,
  palette: GraphPalette
): THREE.Sprite {
  const canvas = document.createElement('canvas');
  const width = 480;
  const height = 132;
  const ratio = 2;
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.scale(ratio, ratio);
    const radius = 18;
    ctx.beginPath();
    ctx.moveTo(radius, 0);
    ctx.arcTo(width, 0, width, height, radius);
    ctx.arcTo(width, height, 0, height, radius);
    ctx.arcTo(0, height, 0, 0, radius);
    ctx.arcTo(0, 0, width, 0, radius);
    ctx.closePath();
    ctx.fillStyle = palette.plateFill;
    ctx.fill();
    ctx.strokeStyle = color;
    ctx.lineWidth = 3;
    ctx.stroke();

    ctx.beginPath();
    ctx.arc(30, 44, 9, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();

    ctx.font = '600 40px ui-sans-serif, system-ui, -apple-system, sans-serif';
    ctx.fillStyle = palette.ink;
    ctx.textBaseline = 'middle';
    ctx.fillText(fitText(ctx, title, width - 64), 52, 44);

    ctx.font = '26px ui-sans-serif, system-ui, -apple-system, sans-serif';
    ctx.fillStyle = palette.inkMuted;
    ctx.fillText(fitText(ctx, subtitle, width - 44), 22, 96);
  }

  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  const sprite = new THREE.Sprite(
    new THREE.SpriteMaterial({
      map: texture,
      transparent: true,
      // Depth-tested like every other name: a plate behind the sphere a camera is
      // orbiting inside must not print through the nodes in front of it.
      depthTest: true,
      depthWrite: false,
    })
  );
  sprite.renderOrder = 5;
  sprite.scale.set((worldHeight * width) / height, worldHeight * 1.12, 1);
  sprite.userData.labelSize = { width: sprite.scale.x, height: sprite.scale.y };
  return sprite;
}

/**
 * A plain name, no plate.
 *
 * Leaf labels copied the bubble plate's rounded rectangle, so with names on the
 * canvas was a wall of boxes and a leaf read like one more cluster. A bubble is
 * the only thing that gets a plate; everything else is text with a dark halo so
 * it stays readable over nodes and links.
 */
function makeNodeLabelSprite(text: string, markHeight: number, ink: string): THREE.Sprite {
  const lines = wrapNodeLabel(text, 10, 3);
  const safeLines = lines.length > 0 ? lines : [''];
  const width = 210;
  const height = 126;
  const ratio = 2;
  const canvas = document.createElement('canvas');
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.scale(ratio, ratio);
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.font = '700 24px ui-sans-serif, system-ui, -apple-system, sans-serif';
    ctx.lineJoin = 'round';
    const lineHeight = 30;
    const startY = height / 2 - ((safeLines.length - 1) * lineHeight) / 2;
    // The halo follows the ink (see `labelHaloFor`): a theme-coloured halo is
    // the same polarity as the ink in one theme, which erased dark names on the
    // dark surface. The 3D names have no plate behind them, so this outline is
    // what keeps them readable over the canvas. The ink itself comes from the
    // theme (`floatingLabelInkFor`), not from the node's fill.
    ctx.strokeStyle = labelHaloFor(ink);
    ctx.fillStyle = ink;
    safeLines.forEach((line, index) => {
      const y = startY + index * lineHeight;
      ctx.lineWidth = 3;
      ctx.strokeText(line, width / 2, y);
      ctx.fillText(line, width / 2, y);
    });
  }

  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  const sprite = new THREE.Sprite(
    new THREE.SpriteMaterial({
      map: texture,
      transparent: true,
      // Depth-tested: a name belongs to the node it is drawn for, so a node in
      // front has to hide it instead of letting the two names overlay. The
      // node's own mark is avoided by nudging the name toward the camera (see
      // the bias in the render loop).
      depthTest: true,
      depthWrite: false,
    })
  );
  const size = node3DLabelSize(markHeight, safeLines.length);
  sprite.scale.set(size.width, size.height, 1);
  sprite.userData.labelSize = { width: size.width, height: size.height };
  return sprite;
}

function makeTextSprite(
  text: string,
  worldHeight: number,
  palette: GraphPalette,
  canvasWidth = 384,
  textColor = palette.ink
): THREE.Sprite {
  const width = canvasWidth;
  const height = 96;
  const ratio = 2;
  const canvas = document.createElement('canvas');
  canvas.width = width * ratio;
  canvas.height = height * ratio;
  const ctx = canvas.getContext('2d');
  if (ctx) {
    ctx.scale(ratio, ratio);
    ctx.font = '600 24px ui-sans-serif, system-ui, -apple-system, sans-serif';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    const fitted = fitText(ctx, text, width - 20);
    ctx.lineWidth = 5;
    ctx.lineJoin = 'round';
    ctx.strokeStyle = palette.halo;
    ctx.strokeText(fitted, width / 2, height / 2);
    ctx.fillStyle = textColor;
    ctx.fillText(fitted, width / 2, height / 2);
  }

  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  const sprite = new THREE.Sprite(
    new THREE.SpriteMaterial({
      map: texture,
      transparent: true,
      // An edge's name is part of the edge, so a node in front of that midpoint
      // has to cover it. Without the depth test, role and score names printed
      // straight through the front node's silhouette.
      depthTest: true,
      depthWrite: false,
    })
  );
  sprite.scale.set((worldHeight * width) / height, worldHeight, 1);
  sprite.userData.labelSize = { width: sprite.scale.x, height: sprite.scale.y };
  return sprite;
}

export function Graph3DView({
  graph,
  hiddenIds,
  removedIds,
  colorFor,
  nodeColorFor,
  edgeColorFor,
  shapeFor,
  onSelectNode,
  onOpenDetails,
  onSelectEdge,
  selectedEdgeId = null,
  onClose,
  onApi,
  drawnNodeIds,
  drawnEdgeIds,
  compact = false,
  collapsedClusters = EMPTY_CLUSTERS,
  activeClusterIds,
  onToggleCluster,
  onClusters,
  activeId = null,
  showLabels = false,
  onToggleLabels,
  autoRotateMode = 'clusterZoom',
  onClearView,
}: Graph3DViewProps) {
  // three.js paints outside the stylesheet: the scene, the name plates and the
  // selection rings take their colours from the palette, not from a class.
  const graphTheme = useGraphTheme();
  const palette = graphPalette(graphTheme);
  const containerRef = useRef<HTMLDivElement>(null);
  const controlsRef = useRef<OrbitControls | null>(null);
  /** Left-drag pans instead of orbiting. Also available as Shift/Ctrl+drag. */
  const [panMode, setPanMode] = useState(false);
  const panModeRef = useRef(false);
  const showLabelsRef = useRef(showLabels);
  const resetViewRef = useRef<(() => void) | null>(null);
  const zoomByRef = useRef<((factor: number) => void) | null>(null);
  const focusNodeRef = useRef<((id: string) => void) | null>(null);
  const focusClusterRef = useRef<((community: string) => void) | null>(null);
  // The selected node's halo lives outside the scene rebuild so clicking a row
  // does not reset the camera the click just moved.
  const activeIdRef = useRef<string | null>(activeId);
  const highlightRef = useRef<{
    mesh: THREE.Sprite;
    positions: Map<string, { x: number; y: number; z: number }>;
    radius: number;
  } | null>(null);
  // Everything a label needs, captured during the scene build so toggling names
  // does not rebuild the scene (and reset the camera).
  const labelDataRef = useRef<{
    group: THREE.Group;
    height: number;
    edgeHeight: number;
    positions: Map<string, { x: number; y: number; z: number }>;
    nodes: { id: string; text: string; color: string; kind: string; degree: number; height: number; community: string }[];
    links: { x: number; y: number; z: number; text: string; weight: number; community: string; color: string }[];
  } | null>(null);
  const clusterLabelGroupRef = useRef<THREE.Group | null>(null);
  const [labelEpoch, setLabelEpoch] = useState(0);
  // Rings for the members of a focused bubble. Lives outside the scene build
  // for the same reason the node halo does: changing the focus must not reset
  // the camera the focus just moved.
  const clusterRingsRef = useRef<{
    group: THREE.Group;
    texture: THREE.Texture;
    radius: number;
    positions: Map<string, { x: number; y: number; z: number }>;
  } | null>(null);
  // Kept in a ref: the scene is rebuilt only when the graph or its visibility
  // changes, and a new toggle identity should not restart the camera.
  const toggleRef = useRef(onToggleCluster);
  // Collapsing a bubble rebuilds the scene (its nodes leave the clouds), and a
  // rebuild used to drop the camera back to the fitted view. Keeping the orbit
  // across rebuilds of the same graph is what makes collapse feel like a
  // toggle instead of a page change.
  const cameraStateRef = useRef<{
    graph: CandidateGraph;
    position: THREE.Vector3;
    target: THREE.Vector3;
  } | null>(null);
  const selectRef = useRef(onSelectNode);
  const openDetailsRef = useRef(onOpenDetails);
  const edgeSelectRef = useRef(onSelectEdge);
  const selectedEdgeRef = useRef<string | null>(selectedEdgeId ?? null);
  const [autoRotate, setAutoRotate] = useState(true);
  // The scene is rebuilt on filter/collapse changes and used to hard-wire
  // rotation back on; the ref carries the current answer into that build.
  const autoRotateRef = useRef(true);
  const autoRotateModeRef = useRef<Graph3DAutoRotateMode>(autoRotateMode);
  const cameraSequenceResetRef = useRef<(() => void) | null>(null);
  const [hovered, setHovered] = useState<Hovered3D | null>(null);
  // Kept in a ref: the scene rebuild should not re-register a new callback as
  // a reason to run again.
  const clustersRef = useRef(onClusters);

  useEffect(() => {
    selectRef.current = onSelectNode;
  }, [onSelectNode]);

  useEffect(() => {
    openDetailsRef.current = onOpenDetails;
  }, [onOpenDetails]);

  useEffect(() => {
    edgeSelectRef.current = onSelectEdge;
  }, [onSelectEdge]);

  useEffect(() => {
    selectedEdgeRef.current = selectedEdgeId ?? null;
  }, [selectedEdgeId]);

  useEffect(() => {
    toggleRef.current = onToggleCluster;
  }, [onToggleCluster]);

  useEffect(() => {
    clustersRef.current = onClusters;
  }, [onClusters]);

  // Build / clear the name layer. Rebuilt only when the toggle flips or the
  // scene is rebuilt (`labelEpoch`), never as part of the camera-owning effect.
  useEffect(() => {
    const data = labelDataRef.current;
    if (!data) return;
    const group = data.group;
    const clear = () => {
      for (const child of [...group.children]) {
        group.remove(child);
        const material = (child as THREE.Sprite).material as THREE.SpriteMaterial;
        material.map?.dispose();
        material.dispose();
      }
    };
    clear();

    // Automatic mode prioritises the busiest names. Manual Labels mode builds
    // every node and edge name and lets the animate loop show the complete set.
    const counts = graph3DLabelCounts(data.nodes.length);
    const nodeCandidates = showLabels
      ? [...data.nodes]
      : [...data.nodes]
          .sort((a, b) => b.degree - a.degree || a.id.localeCompare(b.id))
          .slice(0, counts.nodeCap);
    for (const node of nodeCandidates) {
      const point = data.positions.get(node.id);
      if (!point) continue;
      const sprite = makeNodeLabelSprite(
        node.text,
        node.height,
        floatingLabelInkFor(graphTheme, node.color)
      );
      sprite.position.set(point.x, point.y, point.z);
      sprite.userData.labelKind = 'node';
      sprite.userData.labelId = `node:${node.id}`;
      sprite.userData.community = node.community;
      sprite.renderOrder = 4;
      group.add(sprite);
    }

    const edgeCandidates = showLabels
      ? [...data.links]
      : [...data.links].sort((a, b) => b.weight - a.weight).slice(0, counts.linkCap);
    for (const link of edgeCandidates) {
      const point = { x: link.x, y: link.y, z: link.z };
      if (!showLabels) {
        const collidesWithNode = data.nodes.some((node) => {
          const nodePoint = data.positions.get(node.id);
          if (!nodePoint) return false;
          const distance = Math.hypot(
            point.x - nodePoint.x,
            point.y - nodePoint.y,
            point.z - nodePoint.z
          );
          return distance < node.height * 0.65;
        });
        if (collidesWithNode) continue;
      }
      const sprite = makeTextSprite(link.text, data.edgeHeight, palette, 260, link.color);
      sprite.position.set(point.x, point.y, point.z);
      sprite.userData.labelKind = 'edge';
      sprite.userData.labelId = `edge:${link.x}:${link.y}:${link.z}:${link.text}`;
      sprite.userData.community = link.community;
      sprite.renderOrder = 3;
      group.add(sprite);
    }
  }, [showLabels, labelEpoch, graph, palette, graphTheme]);

  useEffect(() => {
    showLabelsRef.current = showLabels;
  }, [showLabels]);

  useEffect(() => {
    if (clusterLabelGroupRef.current) {
      clusterLabelGroupRef.current.visible = true;
      for (const child of [...clusterLabelGroupRef.current.children]) {
        if (child instanceof THREE.Sprite) child.visible = true;
      }
    }
  }, [showLabels, labelEpoch]);

  // Follow the entity list selection without rebuilding the scene, so the
  // camera the row click just moved stays where it is.
  useEffect(() => {
    activeIdRef.current = activeId;
    const entry = highlightRef.current;
    if (!entry) return;
    const point = activeId ? entry.positions.get(activeId) : undefined;
    if (!point) {
      entry.mesh.visible = false;
      return;
    }
    entry.mesh.position.set(point.x, point.y, point.z);
    entry.mesh.scale.setScalar(entry.radius);
    entry.mesh.visible = true;
  }, [activeId]);

  // The 3D half of focusing a bubble: one ring per member, so the cluster the
  // analyst picked reads the same here as the bordered nodes read in 2D.
  // `labelEpoch` marks a finished scene build — the rings need its positions.
  useEffect(() => {
    const data = clusterRingsRef.current;
    if (!data) return;
    for (const child of [...data.group.children]) {
      data.group.remove(child);
      const material = (child as THREE.Sprite).material as THREE.SpriteMaterial;
      material.dispose();
    }
    if (!activeClusterIds || activeClusterIds.size === 0) return;
    for (const id of activeClusterIds) {
      const point = data.positions.get(id);
      if (!point) continue;
      const ring = new THREE.Sprite(
        new THREE.SpriteMaterial({
          map: data.texture,
          color: palette.selectionBorder,
          transparent: true,
          opacity: 0.8,
          depthTest: false,
          depthWrite: false,
        })
      );
      ring.position.set(point.x, point.y, point.z);
      ring.scale.setScalar(data.radius);
      data.group.add(ring);
    }
  }, [activeClusterIds, labelEpoch, palette]);

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;

    const nodes = graph.nodes.filter(
      (node) =>
        !hiddenIds.has(node.id) &&
        !removedIds.has(node.id) &&
        (!drawnNodeIds || drawnNodeIds.has(node.id))
    );
    if (nodes.length === 0) return;
    const visible = new Set(nodes.map((node) => node.id));
    const links = graph.edges.filter(
      (edge) =>
        visible.has(edge.source) &&
        visible.has(edge.target) &&
        (!drawnEdgeIds || drawnEdgeIds.has(edge.id))
    );

    // Partition over *every* node, not just the visible ones: a collapsed
    // bubble must keep its name, colour and place instead of disappearing. The
    // 2D canvas builds its partition the same way (all nodes, all structural
    // edges), which is what makes the two views name a bubble identically.
    const allIds = graph.nodes.map((node) => node.id);
    const structure = graph.edges
      .filter((edge) => edge.kind !== 'CORRELATION')
      .map((edge) => ({ source: edge.source, target: edge.target }));
    const membership = clusterGraph(allIds, structure);
    const positions = layoutGraph3D(allIds, membership, { spread: compact ? 0.72 : 1 });
    // How much room the layout actually gives a node. Marks are capped against
    // it below, so a 31-node campaign and a 224-node one both stay readable
    // instead of the busy one collapsing into a wall of overlapping shapes.
    const nodeGap = estimateNodeSpacing(
      positions,
      nodes.map((node) => node.id)
    );

    // Under the same 40-node cut the 2D canvas uses, there are no bubbles — so
    // 3D shows no names either rather than inventing clusters of its own.
    const showClusters = allIds.length >= 40;
    const communities = showClusters
      ? [...new Set(membership.values())].sort((a, b) => a.localeCompare(b))
      : [];
    const clusterColor = new Map(
      communities.map((community, index) => [
        community,
        CLUSTER_COLORS[index % CLUSTER_COLORS.length],
      ])
    );

    // `preserveDrawingBuffer` keeps the frame readable after the draw call, so
    // the toolbar's PNG export can copy exactly what the camera is showing.
    const renderer = new THREE.WebGLRenderer({ antialias: true, preserveDrawingBuffer: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
    renderer.setSize(container.clientWidth || 800, container.clientHeight || 600);
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(palette.surface);
    const camera = new THREE.PerspectiveCamera(
      55,
      (container.clientWidth || 800) / (container.clientHeight || 600),
      1,
      20000
    );

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.08;
    controls.autoRotate = false;
    // Looking at another part of the scene was a right-drag away, which is
    // either impossible (trackpad) or undiscoverable, and left-drag is always
    // orbit. Shift or Ctrl turns the same drag into a pan, and the toolbar's
    // `Pan` button does it without a keyboard.
    controls.mouseButtons = {
      LEFT: THREE.MOUSE.ROTATE,
      MIDDLE: THREE.MOUSE.DOLLY,
      RIGHT: THREE.MOUSE.PAN,
    };
    // Zoom towards what the pointer is over instead of the orbit centre, so a
    // far cluster can be entered without panning to it first.
    controls.zoomToCursor = true;
    controls.zoomSpeed = 1.1;
    controlsRef.current = controls;
    const onPointerDownCapture = (event: PointerEvent) => {
      controls.mouseButtons.LEFT =
        is3DPanPointer(panModeRef.current, event.shiftKey, event.ctrlKey, event.metaKey)
          ? THREE.MOUSE.PAN
          : THREE.MOUSE.ROTATE;
    };
    renderer.domElement.addEventListener('pointerdown', onPointerDownCapture, true);

    // One frame around every node sets the orbit target; the distance comes
    // from what the nodes actually project to, further down.
    const bounds = new THREE.Box3();
    for (const node of nodes) {
      const position = positions.get(node.id)!;
      bounds.expandByPoint(new THREE.Vector3(position.x, position.y, position.z));
    }
    const sphere = bounds.getBoundingSphere(new THREE.Sphere());

    /** The viewing angle the initial frame and Fit restore. */
    const EYE_DIRECTION = new THREE.Vector3(0.45, 0.35, 1).normalize();
    /**
     * How much of each viewport axis the drawn nodes (marks included) may fill.
     * Just under 1 keeps the outline of the outermost bubble from being clipped.
     */
    const FRAME_FILL = 0.92;
    /**
     * Most of the viewport height one name may take.
     *
     * A name's world size is fixed when it is built, so entering a small bubble
     * at the tour's fit distance multiplied it on screen until the text ran off
     * the canvas and over the toolbar. Every name is capped against this share
     * of the frustum instead, per frame.
     */
    const LABEL_SCREEN_SHARE = 0.15;
    /** Scratch vector for that per-frame cap — no allocation inside the loop. */
    const labelCapPoint = new THREE.Vector3();
    // Half the largest mark: a node's *centre* may not sit at the frame edge, or
    // its silhouette is cut in half (the 31-node campaign showed exactly that
    // before this was added).
    const markRadius = Math.max(
      0,
      ...[...new Set(nodes.map((node) => node.kind))].map(
        (kind) =>
          markWorldSize(kind, shapeFor?.(kind)?.height, sphere.radius, nodeGap, nodes.length) /
          2
      )
    );

    // A fixed multiple of the bounding radius was the wrong frame. Those bounds
    // span the empty gaps between bubbles as well as the bubbles themselves, so
    // a campaign floated in the middle third of the canvas and Fit read as a
    // zoom-out (and switching views reset the camera to that same loose frame).
    // `fitCameraDistance` solves for the distance at which every node — mark
    // included — lands at FRAME_FILL of the viewport; see its comment for why the
    // projection is solved rather than approximated.
    const frameDistance = () =>
      fitCameraDistance({
        points: nodes.map((node) => positions.get(node.id)!),
        centre: sphere.center,
        direction: EYE_DIRECTION,
        fovDegrees: camera.fov,
        aspect: camera.aspect,
        fill: FRAME_FILL,
        pad: markRadius,
      });
    /**
     * Distance at which a bubble of `radius` fills the frame.
     *
     * Auto-rotate used to dolly in by a fixed factor (half the framing
     * distance), so every stage of the tour landed at the same depth: a bubble
     * of a hundred nodes and one of three were both shown at ~2× the overview,
     * and the quiet ones stayed a speck in the middle of an empty canvas. This
     * solves the same projection `frameDistance` solves, for the bubble's own
     * extent, so the cluster the camera enters takes the room it has.
     */
    const clusterFitDistance = (radius: number) => {
      // The mark is drawn around the node's centre, so the frame has to hold
      // half a mark past the outermost one.
      // Floor the extent at a couple of marks so a one-node bubble is not blown
      // up to fill the screen on its own, then add one mark of padding for the
      // silhouette past the outermost node's centre and the bubble's plate,
      // which sits a plate-height above the shell (framing the nodes alone cut
      // the bubble's name off the top of the canvas).
      const padded =
        Math.max(radius, markRadius * 2.5) +
        markRadius +
        label3DWorldHeight(sphere.radius, nodes.length, 'cluster');
      const halfVertical = (camera.fov * Math.PI) / 360;
      const halfHorizontal = Math.atan(Math.tan(halfVertical) * Math.max(0.2, camera.aspect));
      const half = Math.max(0.08, Math.min(halfVertical, halfHorizontal));
      // `tan`, not `sin`: the frame's half-height at the target plane is
      // `distance * tan(half)`, so a lateral offset `padded` covers
      // `padded / (distance * tan(half))` of it. Solving that for `FRAME_FILL` is
      // what makes the bubble actually land in the frame instead of in the
      // middle third of it.
      return padded / (Math.tan(half) * FRAME_FILL);
    };

    const applyFrame = (distance: number) => {
      camera.position.copy(sphere.center).addScaledVector(EYE_DIRECTION, distance);
      controls.target.copy(sphere.center);
      controls.minDistance = Math.max(0.4, sphere.radius * 0.004);
      controls.maxDistance = distance * 3;
      controls.update();
    };
    // The modal is still animating when the scene mounts, so the container — and
    // with it the camera's aspect — changes after the first frame. While the
    // analyst has not touched the camera, a resize re-frames the scene; after
    // that it only corrects the aspect, so a deliberate zoom is never undone.
    let cameraMoved = false;
    let manualCameraOverride = false;
    let introductionComplete = false;
    let manualOrbitPauseUntil = 0;
    let autoOrbitElapsed = 0;
    let lastAutoOrbitTime = performance.now();
    let autoOrbitStageIndex = -1;
    let autoZoomStageIndex = -1;
    let autoOrbitFromDirection: THREE.Vector3 | null = null;
    // One full overview turn is deliberately slow; the cluster-zoom stage keeps
    // its own timing and does not inherit this slower introductory pace.
    const introductionDurationSeconds = 60;
    const initialPolarAngle = new THREE.Spherical().setFromVector3(EYE_DIRECTION).phi;
    const onControlsStart = () => {
      cameraMoved = true;
      manualCameraOverride = true;
      introductionComplete = true;
      manualOrbitPauseUntil = performance.now() + 1400;
      autoOrbitStageIndex = -1;
      autoZoomStageIndex = -1;
      autoOrbitFromDirection = null;
    };
    controls.addEventListener('start', onControlsStart);
    const resetView = (fromToolbar = false) => {
      applyFrame(frameDistance());
      cameraMoved = false;
      if (fromToolbar) {
        manualCameraOverride = true;
        introductionComplete = true;
      }
    };
    resetViewRef.current = () => resetView(true);

    const resetCameraSequence = () => {
      manualCameraOverride = false;
      introductionComplete = false;
      autoOrbitElapsed = 0;
      autoOrbitStageIndex = -1;
      autoZoomStageIndex = -1;
      autoOrbitFromDirection = null;
      resetView(false);
    };
    cameraSequenceResetRef.current = resetCameraSequence;

    const remembered = cameraStateRef.current;
    if (remembered && remembered.graph === graph) {
      camera.position.copy(remembered.position);
      controls.target.copy(remembered.target);
      manualCameraOverride = true;
      introductionComplete = true;
      controls.minDistance = Math.max(0.4, sphere.radius * 0.004);
      controls.maxDistance = Math.max(
        sphere.radius * 4,
        camera.position.distanceTo(controls.target) * 3
      );
      controls.update();
    } else {
      resetView();
    }

    // Dolly along the camera→target axis. Scroll wheel zoom only works while the
    // pointer is over the canvas, so the toolbar's − / + buttons need the same
    // move as a command; keeping the target fixed is what makes it feel like the
    // canvas zoom rather than a pan.
    // Close enough to read one small bubble: 12% of the whole scene's radius
    // stopped the camera in open space, so a 9-node cluster could never fill the
    // frame. The limits themselves are set by `applyFrame`.
    const zoomBy = (factor: number) => {
      cameraMoved = true;
      manualCameraOverride = true;
      introductionComplete = true;
      const offset = camera.position.clone().sub(controls.target);
      const distance = offset.length();
      if (distance === 0) return;
      const next = Math.min(
        controls.maxDistance,
        Math.max(controls.minDistance, distance / factor)
      );
      camera.position.copy(controls.target).add(offset.setLength(next));
      controls.update();
    };
    zoomByRef.current = zoomBy;

    // Clicking a row in the entity list used to centre a hidden canvas. Here it
    // moves the orbit target to the node, keeping the angle the analyst chose.
    const focusNode = (id: string) => {
      const position = positions.get(id);
      if (!position) return;
      cameraMoved = true;
      const point = new THREE.Vector3(position.x, position.y, position.z);
      const direction = camera.position.clone().sub(controls.target);
      if (direction.lengthSq() === 0) direction.set(0.45, 0.35, 1);
      direction.normalize();
      const distance = Math.min(
        controls.maxDistance,
        Math.max(controls.minDistance, sphere.radius * 0.55)
      );
      controls.target.copy(point);
      camera.position.copy(point).add(direction.multiplyScalar(distance));
      controls.update();
    };
    focusNodeRef.current = focusNode;
    onApi?.({
      zoomBy,
      resetView,
      fit: resetView,
      focusNode,
      // Declared now, wired once the bubbles exist further down the build.
      focusCluster: (community: string) => focusClusterRef.current?.(community),
      snapshot: () => {
        renderer.render(scene, camera);
        try {
          return renderer.domElement.toDataURL('image/png');
        } catch {
          return null;
        }
      },
    });

    // ── nodes: entities and observations are separate point clouds so the two
    // sizes can differ without a custom shader ────────────────────────────────
    /** One point cloud per node kind: a cloud is the only way a sprite per kind
     * can exist, because PointsMaterial carries a single map. */
    const buildCloud = (kind: string, members: CandidateGraphNode[]) => {
      const coords = new Float32Array(members.length * 3);
      const colors = new Float32Array(members.length * 3);
      members.forEach((node, index) => {
        const position = positions.get(node.id)!;
        coords[index * 3] = position.x;
        coords[index * 3 + 1] = position.y;
        coords[index * 3 + 2] = position.z;
        const color = new THREE.Color(
          nodeColorFor?.(node.kind, node.label) || colorFor(node.kind) || '#64748b'
        );
        colors[index * 3] = color.r;
        colors[index * 3 + 1] = color.g;
        colors[index * 3 + 2] = color.b;
      });
      const geometry = new THREE.BufferGeometry();
      geometry.setAttribute('position', new THREE.BufferAttribute(coords, 3));
      geometry.setAttribute('color', new THREE.BufferAttribute(colors, 3));
      const meta = shapeFor?.(kind);
      const size = markWorldSize(kind, meta?.height, sphere.radius, nodeGap, nodes.length);
      const material = new THREE.PointsMaterial({
        map: makeShapeTexture({
          points: meta?.points,
          round: meta?.round,
          clock: meta?.clock,
        }),
        size,
        // Cut the transparent border out of the depth buffer as well, or every
        // square sprite hides the marks behind it.
        alphaTest: 0.35,
        vertexColors: true,
        sizeAttenuation: true,
        transparent: true,
        opacity: 0.98,
      });
      const cloud = new THREE.Points(geometry, material);
      cloud.userData.ids = members.map((node) => node.id);
      scene.add(cloud);
      return cloud;
    };

    const clouds: THREE.Points[] = [];
    for (const kind of new Set(nodes.map((node) => node.kind))) {
      const members = nodes.filter((node) => node.kind === kind);
      if (members.length > 0) clouds.push(buildCloud(kind, members));
    }

    const kindOf = new Map(nodes.map((node) => [node.id, node.kind]));

    // ── links: coloured by the community the source belongs to, faint enough
    // that the node clouds stay the subject ────────────────────────────────────
    // Picking a link needs the object handle and its id order (two vertices per
    // edge), and the selected edge is drawn again in a bright colour because a
    // 1px line among hundreds cannot be "highlighted" by width.
    let linkLines: LineSegments2 | null = null;
    const linkFor = new Map<string, [THREE.Vector3, THREE.Vector3]>();
    // Fat lines are sized in pixels, so every material needs the canvas size.
    // The renderer is resized by the observer below; this list is what lets the
    // same observer keep the drawn widths honest after Maximise or full screen.
    const lineMaterials: LineMaterial[] = [];
    const setResolution = (width: number, height: number) => {
      for (const material of lineMaterials) material.resolution.set(width, height);
    };
    if (links.length > 0) {
      const coords = new Float32Array(links.length * 6);
      const colors = new Float32Array(links.length * 6);
      links.forEach((edge, index) => {
        const from = positions.get(edge.source)!;
        const to = positions.get(edge.target)!;
        coords.set([from.x, from.y, from.z, to.x, to.y, to.z], index * 6);
        linkFor.set(edge.id, [
          new THREE.Vector3(from.x, from.y, from.z),
          new THREE.Vector3(to.x, to.y, to.z),
        ]);
        // Colour follows the 2D language: a bubble's community when the scene is
        // big enough to draw bubbles, otherwise the kind of the entity the link
        // ends on (`USES_IP` blue, `INVOLVES_USER` pink, …) with the score teal
        // for an observation↔observation pair. The flat grey fallback was what
        // every link on a campaign below the 40-node bubble cut got, so the whole
        // scene read black-and-white.
        const sourceKind = kindOf.get(edge.source);
        const targetKind = kindOf.get(edge.target);
        const entityKind = sourceKind === 'observation' ? targetKind : sourceKind;
        const color = new THREE.Color(
          edge.kind === 'CORRELATION' || edge.kind === 'OBSERVATION'
            ? edgeColorFor?.(
                edge.kind,
                edge.role,
                String(entityKind ?? ''),
                palette.scoreLine,
              ) ??
              (edge.kind === 'CORRELATION'
                ? palette.scoreLine
                : '#64748b')
            : (clusterColor.get(membership.get(edge.source) ?? '') ??
              (edgeColorFor?.(
                edge.kind,
                edge.role,
                String(entityKind ?? ''),
                palette.scoreLine,
              ) ??
              (colorFor(String(entityKind ?? '')) || '#64748b')))
        );
        colors.set([color.r, color.g, color.b, color.r, color.g, color.b], index * 6);
      });
      const geometry = new LineSegmentsGeometry();
      geometry.setPositions(coords);
      geometry.setColors(colors);
      const material = new LineMaterial({
        linewidth: LINK_WIDTH_PX,
        vertexColors: true,
        transparent: true,
        opacity: palette.linkOpacity,
        // The web must not write depth: a link crossing a node would otherwise
        // punch a one-pixel hole in the sprite stacked on top of it.
        depthWrite: false,
      });
      material.resolution.set(
        container.clientWidth || 800,
        container.clientHeight || 600
      );
      lineMaterials.push(material);
      linkLines = new LineSegments2(geometry, material);
      linkLines.userData.ids = links.map((edge) => edge.id);
      scene.add(linkLines);
    }
    // One object serves both link states: the selection is teal, the link under
    // the pointer is a light neutral, so "what I picked" and "what I am touching"
    // never look the same.
    const highlightMaterial = new LineMaterial({
      color: palette.selectionBorder,
      linewidth: LINK_HIGHLIGHT_PX,
      transparent: true,
      opacity: 1,
      depthWrite: false,
    });
    highlightMaterial.resolution.set(
      container.clientWidth || 800,
      container.clientHeight || 600
    );
    lineMaterials.push(highlightMaterial);
    const edgeHighlight = new LineSegments2(
      new LineSegmentsGeometry().setPositions([0, 0, 0, 0, 0, 0]),
      highlightMaterial
    );
    edgeHighlight.visible = false;
    edgeHighlight.renderOrder = 2;
    scene.add(edgeHighlight);
    let hoveredEdgeId: string | null = null;
    // The link the highlight geometry currently holds. Endpoints never move, so
    // the per-frame loop rewrites the geometry only when the marked link changes.
    let paintedEdgeId: string | null = null;

    // ── bubble geometry, names and the legend ────────────────────────────────
    // Each community's centre and extent are needed three times (shell, label,
    // legend), so compute them once from the same positions the spheres use.
    // Degree over the whole graph, exactly as the 2D label pass counts it, so
    // "dominant entity" comes out the same in both views even after a hide.
    const structuralDegree = new Map<string, number>();
    for (const edge of structure) {
      structuralDegree.set(edge.source, (structuralDegree.get(edge.source) ?? 0) + 1);
      structuralDegree.set(edge.target, (structuralDegree.get(edge.target) ?? 0) + 1);
    }

    const bubbles = communities.map((community) => {
      const members = graph.nodes.filter((node) => membership.get(node.id) === community);
      const visibleMembers = members.filter((member) => visible.has(member.id));
      const isCollapsed = collapsedClusters.has(community);
      const centre = new THREE.Vector3();
      for (const member of members) {
        const position = positions.get(member.id)!;
        centre.add(new THREE.Vector3(position.x, position.y, position.z));
      }
      if (members.length > 0) centre.divideScalar(members.length);
      let radius = 0;
      for (const member of members) {
        const position = positions.get(member.id)!;
        radius = Math.max(
          radius,
          centre.distanceTo(new THREE.Vector3(position.x, position.y, position.z))
        );
      }
      const { title, subtitle } = describeCluster(members, structuralDegree);
      return {
        community,
        members,
        visibleMembers,
        isCollapsed,
        centre,
        radius,
        title,
        subtitle,
        color: clusterColor.get(community) ?? '#334155',
      };
    })
      // A bubble the analyst hid node by node is gone; a bubble they collapsed
      // stays on screen as a marker, because it is a deliberate object.
      .filter((bubble) => bubble.isCollapsed || bubble.visibleMembers.length > 0);

    // Frame one bubble the way focusNode frames one node: keep the viewing
    // angle and dolly in until the whole shell fits. Collapsed bubbles are in
    // this list too, so the Clusters tab can still frame one.
    focusClusterRef.current = (community: string) => {
      const bubble = bubbles.find((entry) => entry.community === community);
      if (!bubble) return;
      cameraMoved = true;
      const direction = camera.position.clone().sub(controls.target);
      if (direction.lengthSq() === 0) direction.set(0.45, 0.35, 1);
      direction.normalize();
      // The same fit the auto tour uses: a fixed multiple of the radius left a
      // small bubble a speck while a wide one could end up further away than the
      // overview, so Focus now lands the bubble in the frame it is given.
      const distance = Math.min(
        controls.maxDistance,
        Math.max(controls.minDistance, clusterFitDistance(bubble.radius))
      );
      controls.target.copy(bubble.centre);
      camera.position.copy(bubble.centre).add(direction.multiplyScalar(distance));
      controls.update();
    };

    // Labels scale with the whole scene so a 40-node graph and an 800-node one
    // read at the same on-screen size after the camera fit.
    const labelHeight = Math.max(12, Math.min(46, sphere.radius * 0.055));
    const labelTargets: THREE.Sprite[] = [];
    // Bubble name plates get their own layer. They are not part of the Labels
    // switch: leaf names are plain text and a bubble is a plate, so the two
    // read as different things and the plate stays put.
    const clusterLabelGroup = new THREE.Group();
    clusterLabelGroup.visible = true;
    clusterLabelGroupRef.current = clusterLabelGroup;
    scene.add(clusterLabelGroup);
    const clusterLabelCommunities = new Set(
      bubbles.map((entry) => entry.community)
    );
    const clusterLabelHeight = label3DWorldHeight(sphere.radius, nodes.length, 'cluster');
    clusterLabelGroup.userData.clusterCandidates = [...bubbles]
      .filter((bubble) => clusterLabelCommunities.has(bubble.community))
      .map((bubble) => ({
        community: bubble.community,
        x: bubble.centre.x,
        y: bubble.centre.y,
        z: bubble.centre.z,
        radius: bubble.radius,
      }));
    clusterLabelGroup.userData.nodeCount = nodes.length;
    for (const bubble of bubbles) {
      // A faint halo marks the community shell without adding geometry per node.
      if (!bubble.isCollapsed && bubble.members.length >= 4) {
        // A wireframe shell was legible from outside the cluster and unreadable
        // once the camera was inside it: the sphere's own lines crossed every
        // node-to-node edge and could not be told apart from them. A faint
        // back-side shell keeps the bubble's extent (rim + tint) and draws no
        // lines at all, and `depthWrite: false` stops it hiding the links.
        const shell = new THREE.Mesh(
          new THREE.SphereGeometry(bubble.radius * 1.05, 32, 18),
          new THREE.MeshBasicMaterial({
            color: new THREE.Color(bubble.color),
            transparent: true,
            opacity: 0.06,
            depthWrite: false,
            side: THREE.BackSide,
          })
        );
        shell.position.copy(bubble.centre);
        scene.add(shell);
      }

      // A collapsed bubble keeps a small solid core so the campaign's shape is
      // still readable while its nodes are off screen.
      if (bubble.isCollapsed) {
        const core = new THREE.Mesh(
          new THREE.SphereGeometry(Math.max(3, bubble.radius * 0.22), 16, 12),
          new THREE.MeshBasicMaterial({
            color: new THREE.Color(bubble.color),
            transparent: true,
            opacity: 0.32,
          })
        );
        core.position.copy(bubble.centre);
        scene.add(core);
      }

      // The 2D pill truncates its title to 22 characters; using the same cut
      // here keeps the two views naming a bubble the same way.
      if (!clusterLabelCommunities.has(bubble.community)) continue;
      const label = makeLabelSprite(
        shortLabel(bubble.title, 22),
        bubble.isCollapsed
          ? `${bubble.members.length} nodes · collapsed`
          : bubble.subtitle,
        bubble.color,
        clusterLabelHeight,
        palette
      );
      label.userData.community = bubble.community;
      label.userData.labelKind = 'cluster';
      label.renderOrder = 5;
      label.userData.labelId = `cluster:${bubble.community}`;
      labelTargets.push(label);
      // Above the bubble, and nudged outward so the name sits on the side the
      // camera sees first rather than inside the sphere of nodes.
      label.position
        .copy(bubble.centre)
        .add(new THREE.Vector3(0, bubble.radius + clusterLabelHeight * 1.0, 0));
      clusterLabelGroup.add(label);
    }

    // ── selected node halo ────────────────────────────────────────────────────
    // Moving the camera onto a leaf was not enough to tell which leaf it was in
    // a dense orbit; this is the 3D half of the 2D `entity-active` border. It is
    // a camera-facing ring at the node marker's own scale — a world-space sphere
    // read as a bubble several nodes wide.
    const highlightRadius = 15;
    const highlight = new THREE.Sprite(
      new THREE.SpriteMaterial({
        map: makeRingTexture(palette.selectionBorder),
        color: palette.selectionBorder,
        transparent: true,
        opacity: 0.95,
        depthTest: false,
        depthWrite: false,
      })
    );
    highlight.visible = false;
    scene.add(highlight);
    highlightRef.current = { mesh: highlight, positions, radius: highlightRadius };

    // Shared texture: one small ring per member of a focused bubble, drawn on
    // demand by the effect above.
    const clusterRingGroup = new THREE.Group();
    scene.add(clusterRingGroup);
    clusterRingsRef.current = {
      group: clusterRingGroup,
      texture: makeRingTexture(palette.selectionBorder),
      radius: highlightRadius * 0.85,
      positions,
    };
    const paintHighlight = (id: string | null) => {
      const point = id ? positions.get(id) : undefined;
      if (!point) {
        highlight.visible = false;
        return;
      }
      highlight.position.set(point.x, point.y, point.z);
      highlight.scale.setScalar(highlightRadius);
      highlight.visible = true;
    };
    paintHighlight(activeIdRef.current);

    // ── label layer ──────────────────────────────────────────────────────────
    // Names are off by default in 3D (they cost one texture each), so the data
    // they need is captured here and the sprites are built only when asked for.
    const labelGroup = new THREE.Group();
    scene.add(labelGroup);
    const nodeDegree = new Map<string, number>();
    for (const edge of links) {
      nodeDegree.set(edge.source, (nodeDegree.get(edge.source) ?? 0) + 1);
      nodeDegree.set(edge.target, (nodeDegree.get(edge.target) ?? 0) + 1);
    }
    labelDataRef.current = {
      group: labelGroup,
      height: label3DWorldHeight(sphere.radius, nodes.length, 'leaf'),
      edgeHeight: label3DWorldHeight(sphere.radius, nodes.length, 'edge'),
      positions,
      nodes: nodes.map((node) => {
        const markSize = markWorldSize(
          node.kind,
          shapeFor?.(node.kind)?.height,
          sphere.radius,
          nodeGap,
          nodes.length
        );
        return {
          id: node.id,
          text:
            node.kind === 'time_window'
              ? formatSearchWindowNodeLabel(node.earliest, node.latest)
              : shortLabel(node.label, 26),
          color: nodeColorFor?.(node.kind, node.label) || colorFor(node.kind) || '#94a3b8',
          kind: node.kind,
          degree: nodeDegree.get(node.id) ?? 0,
          height: Math.max(4, Math.min(markSize * 0.82, label3DWorldHeight(sphere.radius, nodes.length, 'leaf'))),
          community: membership.get(node.id) ?? 'h:isolated',
        };
      }),
      links: links.map((edge) => {
        const from = positions.get(edge.source)!;
        const to = positions.get(edge.target)!;
        const midpoint = edge3DLabelPoint(from, to);
        return {
          x: midpoint.x,
          y: midpoint.y,
          z: midpoint.z,
          text: shortLabel(edge.role ?? String(edge.weight ?? ''), 18),
          weight: Number(edge.weight ?? 1),
          community: membership.get(edge.source) ?? 'h:isolated',
          color: (() => {
            const sourceKind = kindOf.get(edge.source);
            const targetKind = kindOf.get(edge.target);
            const entityKind = sourceKind === 'observation' ? targetKind : sourceKind;
            if (edge.kind === 'CORRELATION' || edge.kind === 'OBSERVATION') {
              return edgeColorFor?.(
                edge.kind,
                edge.role,
                String(entityKind ?? ''),
                palette.scoreLine,
              ) ??
                (edge.kind === 'CORRELATION' ? palette.scoreLine : '#64748b');
            }
            return (clusterColor.get(membership.get(edge.source) ?? '') ??
              (edgeColorFor?.(
                edge.kind,
                edge.role,
                String(entityKind ?? ''),
                palette.scoreLine,
              ) ??
              (colorFor(String(entityKind ?? '')) || '#64748b')));
          })(),
        };
      }),
    };
    queueMicrotask(() => setLabelEpoch((value) => value + 1));

    clustersRef.current?.(
      bubbles
        .map((bubble) => ({
          community: bubble.community,
          title: bubble.title,
          subtitle: bubble.subtitle,
          color: bubble.color,
          size: bubble.members.length,
          collapsed: bubble.isCollapsed,
        }))
        .sort((a, b) => b.size - a.size || a.title.localeCompare(b.title))
    );

    // ── picking ───────────────────────────────────────────────────────────────
    const raycaster = new THREE.Raycaster();
    raycaster.params.Points!.threshold = 7;
    const pointer = new THREE.Vector2();
    const nodeById = new Map(nodes.map((node) => [node.id, node]));

    const pickEdge = (event: PointerEvent): string | null => {
      if (!linkLines) return null;
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      // The fat-line raycast measures against the material's own width, which is
      // the drawn hairline — a click would have to land on one pixel row. Widen
      // it for the test only, then put it back before the next frame draws.
      const material = linkLines.material as LineMaterial;
      const drawnWidth = material.linewidth;
      material.linewidth = LINK_HIGHLIGHT_PX * 3;
      const hit = raycaster.intersectObject(linkLines, false)[0];
      material.linewidth = drawnWidth;
      const segment = hit?.faceIndex;
      if (segment === undefined || segment === null) return null;
      const ids = linkLines.userData.ids as string[];
      return ids[segment] ?? null;
    };

    const pick = (event: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      for (const hit of raycaster.intersectObjects(clouds, false)) {
        const index = hit.index;
        const list = hit.object.userData.ids as string[] | undefined;
        const id = index !== undefined && list ? list[index] : undefined;
        const node = id ? nodeById.get(id) : undefined;
        if (node) return node;
      }
      return null;
    };

    /** Which bubble's name plate is under the pointer, if any. */
    const pickLabel = (event: PointerEvent): string | null => {
      if (labelTargets.length === 0) return null;
      const rect = renderer.domElement.getBoundingClientRect();
      pointer.x = ((event.clientX - rect.left) / rect.width) * 2 - 1;
      pointer.y = -((event.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hit = raycaster.intersectObjects(labelTargets, false)[0];
      return (hit?.object.userData.community as string | undefined) ?? null;
    };

    const onPointerMove = (event: PointerEvent) => {
      // A name plate is a control: it collapses / expands its bubble, just like
      // the 2D pill. Say so with the cursor.
      renderer.domElement.style.cursor = pickLabel(event) ? 'pointer' : 'default';
      const node = pick(event);
      if (!node) {
        // A link is a target too: light it up, say so with the cursor, and let
        // the panel opening on click be expected rather than a surprise.
        hoveredEdgeId = pickEdge(event);
        if (hoveredEdgeId) {
          renderer.domElement.style.cursor = 'pointer';
          setHovered(null);
          return;
        }
        setHovered(null);
        return;
      }
      hoveredEdgeId = null;
      const rect = renderer.domElement.getBoundingClientRect();
      setHovered({
        x: event.clientX - rect.left,
        y: event.clientY - rect.top,
        label: node.label,
        kind: node.kind,
      });
    };
    const onPointerLeave = () => {
      hoveredEdgeId = null;
      setHovered(null);
      renderer.domElement.style.cursor = 'default';
    };
    const onClick = (event: MouseEvent) => {
      const community = pickLabel(event as unknown as PointerEvent);
      if (community && toggleRef.current) {
        toggleRef.current(community);
        return;
      }
      const node = pick(event as unknown as PointerEvent);
      if (node) {
        selectRef.current?.(node);
        return;
      }
      // Nothing under the pointer but a link: the panel below the canvas is the
      // same one the 2D projection opens, so the answer is identical.
      const edgeId = pickEdge(event as unknown as PointerEvent);
      if (edgeId) {
        selectRef.current?.(null);
        edgeSelectRef.current?.(edgeId);
        return;
      }
      edgeSelectRef.current?.(null);
      selectRef.current?.(null);
    };
    const openNodeDetails = (event: MouseEvent) => {
      const node = pick(event as unknown as PointerEvent);
      if (!node) return false;
      edgeSelectRef.current?.(null);
      selectRef.current?.(node);
      openDetailsRef.current?.(node);
      return true;
    };
    const onDoubleClick = (event: MouseEvent) => {
      if (openNodeDetails(event)) event.preventDefault();
    };
    let rightPointerStart: { x: number; y: number } | null = null;
    const onRightPointerDown = (event: PointerEvent) => {
      rightPointerStart = event.button === 2
        ? { x: event.clientX, y: event.clientY }
        : null;
    };
    const onContextMenu = (event: MouseEvent) => {
      const moved = rightPointerStart
        ? Math.hypot(event.clientX - rightPointerStart.x, event.clientY - rightPointerStart.y)
        : 0;
      rightPointerStart = null;
      if (moved > 6) return;
      if (openNodeDetails(event)) event.preventDefault();
    };
    renderer.domElement.addEventListener('pointermove', onPointerMove);
    renderer.domElement.addEventListener('pointerleave', onPointerLeave);
    renderer.domElement.addEventListener('pointerdown', onRightPointerDown);
    renderer.domElement.addEventListener('click', onClick);
    renderer.domElement.addEventListener('dblclick', onDoubleClick);
    renderer.domElement.addEventListener('contextmenu', onContextMenu);

    const resize = () => {
      const width = container.clientWidth || 800;
      const height = container.clientHeight || 600;
      renderer.setSize(width, height);
      // Fat lines are rasterised against the drawing buffer, so a resized canvas
      // needs the new resolution or every link changes width on Maximise.
      setResolution(width, height);
      camera.aspect = width / height;
      camera.updateProjectionMatrix();
      // A fit solved against the wrong aspect is the reason the campaign used to
      // sit in the middle third of the canvas: the frame was laid out for a
      // portrait canvas and then shown in a landscape one.
      if (!cameraMoved) applyFrame(frameDistance());
    };
    const observer =
      typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(resize);
    observer?.observe(container);

    let frame = 0;
    const animate = () => {
      frame = requestAnimationFrame(animate);
      controls.update();

      if (autoRotateRef.current && performance.now() >= manualOrbitPauseUntil) {
        const now = performance.now();
        const delta = Math.min(0.05, (now - lastAutoOrbitTime) / 1000);
        lastAutoOrbitTime = now;
        autoOrbitElapsed += delta;

        const offset = camera.position.clone().sub(controls.target);
        const radius = offset.length();
        if (radius > 0) {
          const clusterCandidates = (clusterLabelGroupRef.current?.userData.clusterCandidates as
            | Array<{ community: string; x: number; y: number; z: number; radius: number }>
            | undefined) ?? [];
          const orderedClusters = [...clusterCandidates].sort((a, b) =>
            a.community.localeCompare(b.community)
          );

          if (orderedClusters.length > 0) {
            if (autoRotateModeRef.current === 'clusterZoom') {
              if (!manualCameraOverride && !introductionComplete) {
                if (autoOrbitElapsed >= introductionDurationSeconds) {
                  introductionComplete = true;
                } else {
                  controls.target.copy(sphere.center);
                  const spherical = new THREE.Spherical().setFromVector3(offset);
                  spherical.theta += delta * ((Math.PI * 2) / introductionDurationSeconds);
                  spherical.phi = THREE.MathUtils.clamp(
                    initialPolarAngle + Math.sin(autoOrbitElapsed * 0.18) * 0.08,
                    0.35,
                    Math.PI - 0.35
                  );
                  camera.position.copy(sphere.center).add(
                    offset.setFromSpherical(spherical).setLength(frameDistance())
                  );
                }
              }

              if (!manualCameraOverride && introductionComplete) {
                const clusterZoomElapsed = Math.max(0, autoOrbitElapsed - introductionDurationSeconds);
                const stageDurationZoom = 30;
                const zoomIndex = Math.floor(clusterZoomElapsed / stageDurationZoom) % orderedClusters.length;
                if (zoomIndex !== autoZoomStageIndex) {
                  autoOrbitFromDirection = offset.clone().normalize();
                  autoZoomStageIndex = zoomIndex;
                }
                const zoomCluster = orderedClusters[zoomIndex];
                const nextCluster = orderedClusters[(zoomIndex + 1) % orderedClusters.length];
                const stagePhase = (clusterZoomElapsed % stageDurationZoom) / stageDurationZoom;

                let zoomAmount = 0;
                if (stagePhase < 0.18) {
                  zoomAmount = THREE.MathUtils.smoothstep(stagePhase, 0, 0.18);
                } else if (stagePhase < 0.68) {
                  zoomAmount = 1;
                } else {
                  zoomAmount = 1 - THREE.MathUtils.smoothstep(stagePhase, 0.68, 1);
                }

                const clusterVector = new THREE.Vector3(zoomCluster.x, zoomCluster.y, zoomCluster.z)
                  .sub(sphere.center);
                const nextVector = new THREE.Vector3(nextCluster.x, nextCluster.y, nextCluster.z)
                  .sub(sphere.center);
                if (clusterVector.lengthSq() > 0.0001) {
                  const clusterDirection = clusterVector.normalize().multiplyScalar(-1);
                  const nextDirection = nextVector.lengthSq() > 0.0001
                    ? nextVector.normalize().multiplyScalar(-1)
                    : clusterDirection;
                  const fromDirection = autoOrbitFromDirection ?? offset.clone().normalize();

                  const enter = THREE.MathUtils.smoothstep(stagePhase, 0, 0.18);
                  let trackedDirection = fromDirection.clone().lerp(clusterDirection, enter).normalize();
                  if (stagePhase >= 0.68) {
                    const leave = THREE.MathUtils.smoothstep(stagePhase, 0.68, 1);
                    trackedDirection = clusterDirection.clone().lerp(nextDirection, leave).normalize();
                  }

                  const target = sphere.center.clone().lerp(
                    new THREE.Vector3(zoomCluster.x, zoomCluster.y, zoomCluster.z),
                    zoomAmount
                  );
                  const fullDistance = frameDistance();
                  // Fit the bubble the stage is entering rather than dollying by
                  // a constant. A floor keeps a one-node bubble from filling the
                  // screen with a single mark. `maxDistance` still caps the far
                  // end, so a wide bubble can never end up further than the
                  // overview the stage came from.
                  const zoomDistance = THREE.MathUtils.clamp(
                    clusterFitDistance(zoomCluster.radius),
                    Math.max(controls.minDistance, fullDistance * 0.06),
                    fullDistance
                  );
                  const cameraDistance = THREE.MathUtils.lerp(fullDistance, zoomDistance, zoomAmount);

                  const spherical = new THREE.Spherical().setFromVector3(trackedDirection);
                  spherical.theta += delta * 0.012;
                  spherical.phi = THREE.MathUtils.clamp(
                    spherical.phi + Math.sin(clusterZoomElapsed * 0.08) * delta * 0.008,
                    0.35,
                    Math.PI - 0.35
                  );
                  const driftDirection = new THREE.Vector3().setFromSpherical(spherical).normalize();
                  controls.target.copy(target);
                  camera.position.copy(target).add(driftDirection.multiplyScalar(cameraDistance));
                }
              }

              if (manualCameraOverride) {
                const spherical = new THREE.Spherical().setFromVector3(offset);
                spherical.theta += delta * 0.012;
                spherical.phi = THREE.MathUtils.clamp(
                  spherical.phi + Math.sin(autoOrbitElapsed * 0.08) * delta * 0.008,
                  0.35,
                  Math.PI - 0.35
                );
                camera.position.copy(controls.target).add(offset.setFromSpherical(spherical));
              }
            } else {
              const stageDuration = 24;
              const stageIndex = Math.floor(autoOrbitElapsed / stageDuration) % orderedClusters.length;
              if (stageIndex !== autoOrbitStageIndex) {
                autoOrbitFromDirection = offset.clone().normalize();
                autoOrbitStageIndex = stageIndex;
              }
              const cluster = orderedClusters[stageIndex];
              const clusterVector = new THREE.Vector3(cluster.x, cluster.y, cluster.z)
                .sub(controls.target);
              if (clusterVector.lengthSq() > 0.0001) {
                const targetDirection = clusterVector.normalize().multiplyScalar(-1);
                const fromDirection = autoOrbitFromDirection ?? offset.clone().normalize();
                const stagePhase = (autoOrbitElapsed % stageDuration) / stageDuration;
                const transition = THREE.MathUtils.smoothstep(stagePhase, 0.04, 0.42);
                const trackedDirection = fromDirection.clone().lerp(targetDirection, transition).normalize();

                // Never hold the camera on a fixed direction: once a cluster is
                // brought forward, retain a tiny azimuth and polar drift around it.
                const spherical = new THREE.Spherical().setFromVector3(trackedDirection);
                spherical.theta += delta * 0.018;
                spherical.phi = THREE.MathUtils.clamp(
                  spherical.phi + Math.sin(autoOrbitElapsed * 0.10) * delta * 0.014,
                  0.35,
                  Math.PI - 0.35
                );
                camera.position.copy(controls.target).add(offset.setFromSpherical(spherical));
              }
            }
          } else {
            const spherical = new THREE.Spherical().setFromVector3(offset);
            spherical.theta += delta * 0.035;
            spherical.phi = THREE.MathUtils.clamp(
              initialPolarAngle + Math.sin(autoOrbitElapsed * 0.10) * 0.20,
              0.35,
              Math.PI - 0.35
            );
            camera.position.copy(controls.target).add(offset.setFromSpherical(spherical));
          }
        }
        controls.update();
      } else {
        lastAutoOrbitTime = performance.now();
      }

      // Cluster plates are a campaign-wide name layer: every cluster remains
      // labelled while Labels is enabled. Node and edge names are a nearer,
      // zoom-aware leaf layer and are sorted by actual camera distance.
      const clusterGroup = clusterLabelGroupRef.current;
      const leafGroup = labelDataRef.current?.group ?? null;
      // Every name is depth-tested, so a node's own centre is also its own
      // mark's exact depth — the mark would punch a hole in the middle of the
      // name. Each leaf name is nudged toward the camera instead; the bias is a
      // fraction of the view distance, far too small to lift a name over a node
      // that is genuinely nearer.
      if (leafGroup && labelDataRef.current) {
        const nameData = labelDataRef.current;
        const bias = Math.max(0.05, camera.position.distanceTo(controls.target) * 0.002);
        for (const child of leafGroup.children) {
          if (!(child instanceof THREE.Sprite)) continue;
          if (child.userData.labelKind !== 'node') continue;
          const point = nameData.positions.get(
            String(child.userData.labelId ?? '').slice('node:'.length)
          );
          if (!point) continue;
          const dx = camera.position.x - point.x;
          const dy = camera.position.y - point.y;
          const dz = camera.position.z - point.z;
          const length = Math.hypot(dx, dy, dz) || 1;
          child.position.set(
            point.x + (dx / length) * bias,
            point.y + (dy / length) * bias,
            point.z + (dz / length) * bias
          );
        }
      }
      const clusterCount = clusterGroup
        ? [...clusterGroup.children].filter((child) => child instanceof THREE.Sprite).length
        : 0;
      const nodeCount = Number(clusterGroup?.userData.nodeCount ?? 0);
      const cameraDistance = camera.position.distanceTo(controls.target);
      // Names stop growing once they are this share of the viewport tall, so a
      // close frame shows a readable name instead of one that overflows the
      // canvas. Applied before the collision pass below, which measures the
      // rectangles these sprites actually cover.
      const capLabelLayer = (group: THREE.Group | null) => {
        if (!group) return;
        for (const child of group.children) {
          if (!(child instanceof THREE.Sprite)) continue;
          const base = child.userData.labelSize as { width: number; height: number } | undefined;
          if (!base) continue;
          const capped = capLabelWorldSize(
            base,
            camera.position.distanceTo(child.getWorldPosition(labelCapPoint)),
            camera.fov,
            LABEL_SCREEN_SHARE
          );
          child.scale.set(capped.width, capped.height, 1);
        }
      };
      capLabelLayer(leafGroup);
      capLabelLayer(clusterGroup);
      const zoomRatio = frameDistance() / Math.max(0.01, cameraDistance);
      const policy = labelPolicyFor3DView({
        autoRotate: autoRotateRef.current,
        zoomRatio,
        nodeCount,
        clusterCount,
      });

      if (clusterGroup) {
        clusterGroup.visible = true;
        for (const child of [...clusterGroup.children]) {
          if (!(child instanceof THREE.Sprite)) continue;
          child.visible = true;
        }
      }
      if (leafGroup) {
        leafGroup.visible = showLabelsRef.current || leafGroup.children.length > 0;
        if (showLabelsRef.current) {
          for (const child of [...leafGroup.children]) {
            if (child instanceof THREE.Sprite) child.visible = true;
          }
        } else {
          const nodeCandidates = [...leafGroup.children]
            .filter((child): child is THREE.Sprite =>
              child instanceof THREE.Sprite && child.userData.labelKind === 'node'
            )
            .sort((a, b) =>
              camera.position.distanceTo(a.getWorldPosition(new THREE.Vector3())) -
              camera.position.distanceTo(b.getWorldPosition(new THREE.Vector3()))
            );
          const edgeCandidates = [...leafGroup.children]
            .filter((child): child is THREE.Sprite =>
              child instanceof THREE.Sprite && child.userData.labelKind === 'edge'
            )
            .sort((a, b) =>
              camera.position.distanceTo(a.getWorldPosition(new THREE.Vector3())) -
              camera.position.distanceTo(b.getWorldPosition(new THREE.Vector3()))
            );

          for (const [index, child] of nodeCandidates.entries()) {
            child.visible = index < policy.leafLabelCount;
          }
          for (const [index, child] of edgeCandidates.entries()) {
            child.visible = index < policy.edgeLabelCount;
          }

          if (nodeCount >= 40) {
            const rects: Graph3DLabelRect[] = [];
            const rectForSprite = (sprite: THREE.Sprite): Graph3DLabelRect | null => {
              if (!sprite.visible) return null;
              const world = sprite.getWorldPosition(new THREE.Vector3());
              const projected = world.clone().project(camera);
              if (projected.z < -1 || projected.z > 1) return null;
              const width = container.clientWidth || renderer.domElement.clientWidth || 800;
              const height = container.clientHeight || renderer.domElement.clientHeight || 600;
              const x = (projected.x * 0.5 + 0.5) * width;
              const y = (-projected.y * 0.5 + 0.5) * height;
              const distance = camera.position.distanceTo(world);
              const halfVertical = Math.tan((camera.fov * Math.PI) / 360);
              const rectWidth = (sprite.scale.x / (distance * 2 * halfVertical * camera.aspect)) * width;
              const rectHeight = (sprite.scale.y / (distance * 2 * halfVertical)) * height;
              const kind = sprite.userData.labelKind as Graph3DLabelRect['kind'] | undefined;
              const id = String(sprite.userData.labelId ?? '');
              if (!kind || !id) return null;
              return {
                id,
                kind,
                community: String(sprite.userData.community ?? ''),
                x,
                y,
                width: rectWidth,
                height: rectHeight,
                distance,
              };
            };

            const allSprites = [
              ...(clusterGroup?.children ?? []),
              ...(leafGroup?.children ?? []),
            ].filter((child): child is THREE.Sprite => child instanceof THREE.Sprite);
            for (const sprite of allSprites) {
              const rect = rectForSprite(sprite);
              if (rect) rects.push(rect);
            }
            if (rects.length > 0) {
              const visibleRects = resolve3DLabelRects(rects, 3);
              for (const sprite of allSprites) {
                const kind = String(sprite.userData.labelKind ?? '');
                const id = String(sprite.userData.labelId ?? '');
                if (kind !== 'cluster' && id) {
                  sprite.visible = visibleRects.get(id) === true;
                }
              }
            }
          }
        }
      }


      // The selected link is re-drawn brighter. It follows the camera for free
      // because the endpoints are model positions, not screen pixels.
      const selected = selectedEdgeRef.current;
      const marked = selected ?? hoveredEdgeId;
      const pair = marked ? linkFor.get(marked) : undefined;
      if (pair) {
        if (marked !== paintedEdgeId) {
          edgeHighlight.geometry.setPositions([
            pair[0].x,
            pair[0].y,
            pair[0].z,
            pair[1].x,
            pair[1].y,
            pair[1].z,
          ]);
          paintedEdgeId = marked;
        }
        highlightMaterial.color.set(selected ? palette.selectionBorder : palette.hover);
        edgeHighlight.visible = true;
      } else {
        paintedEdgeId = null;
        edgeHighlight.visible = false;
      }
      renderer.render(scene, camera);
    };
    animate();

    return () => {
      cancelAnimationFrame(frame);
      observer?.disconnect();
      renderer.domElement.removeEventListener('pointerdown', onPointerDownCapture, true);
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerleave', onPointerLeave);
      renderer.domElement.removeEventListener('pointerdown', onRightPointerDown);
      renderer.domElement.removeEventListener('click', onClick);
      renderer.domElement.removeEventListener('dblclick', onDoubleClick);
      renderer.domElement.removeEventListener('contextmenu', onContextMenu);
      cameraStateRef.current = {
        graph,
        position: camera.position.clone(),
        target: controls.target.clone(),
      };
      controls.removeEventListener('start', onControlsStart);
      controls.dispose();
      controlsRef.current = null;
      resetViewRef.current = null;
      zoomByRef.current = null;
      cameraSequenceResetRef.current = null;
      focusNodeRef.current = null;
      focusClusterRef.current = null;
      clusterLabelGroupRef.current = null;
      if (labelDataRef.current) {
        for (const child of labelDataRef.current.group.children) {
          const material = (child as THREE.Sprite).material as THREE.SpriteMaterial;
          material.map?.dispose();
          material.dispose();
        }
        labelDataRef.current = null;
      }
      if (highlightRef.current) {
        const material = highlightRef.current.mesh.material as THREE.SpriteMaterial;
        material.map?.dispose();
        material.dispose();
        highlightRef.current = null;
      }
      if (clusterRingsRef.current) {
        for (const child of [...clusterRingsRef.current.group.children]) {
          const material = (child as THREE.Sprite).material as THREE.SpriteMaterial;
          material.dispose();
        }
        clusterRingsRef.current.texture.dispose();
        clusterRingsRef.current = null;
      }
      onApi?.(null);
      setHovered(null);
      scene.traverse((object) => {
        if (object instanceof THREE.Sprite) {
          object.material.map?.dispose();
          object.material.dispose();
          return;
        }
        if (object instanceof THREE.Points || object instanceof THREE.LineSegments || object instanceof THREE.Mesh) {
          object.geometry.dispose();
          const material = object.material;
          if (Array.isArray(material)) material.forEach((item) => item.dispose());
          else material.dispose();
        }
      });
      renderer.dispose();
      container.removeChild(renderer.domElement);
    };
    // `colorFor` is a pure kind→colour lookup; rebuilding the scene on identity
    // changes would restart the camera for no reason.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph, hiddenIds, removedIds, drawnNodeIds, drawnEdgeIds, compact, palette]);

  useEffect(() => {
    autoRotateRef.current = autoRotate;
    if (controlsRef.current) controlsRef.current.autoRotate = false;
    if (autoRotate) cameraSequenceResetRef.current?.();
  }, [autoRotate]);

  useEffect(() => {
    panModeRef.current = panMode;
  }, [panMode]);

  useEffect(() => {
    autoRotateModeRef.current = autoRotateMode;
    cameraSequenceResetRef.current?.();
  }, [autoRotateMode]);

  return (
    <div className="relative min-h-0 flex-1 bg-dark-80">
      <div ref={containerRef} className="h-full w-full" />

      {drawnNodeIds && drawnNodeIds.size === 0 && (
        <div className="pointer-events-none absolute inset-0 flex items-center justify-center bg-dark-80/80 px-6 text-center text-sm text-gray-400">
          Nothing matches the current filters — widen the kind switches or the
          neighbour budget in the toolbar.
        </div>
      )}

      <div className="pointer-events-none absolute left-3 top-2 text-[11px] text-gray-400">
        <span className="rounded bg-dark-40/70 px-1.5 py-0.5">
          {(graph.nodes ?? []).length} nodes · 3D
        </span>
      </div>

      {/* The controls own the top-right corner, so the hint line sits with the
          counts at the bottom — the same place the 2D canvas puts them. Sharing
          the top row made a narrow canvas run the buttons through the words. */}
      <p className="pointer-events-none absolute bottom-2 left-3 text-[11px] text-gray-600">
        drag to orbit · shift/Ctrl+drag or Pan to move · scroll to zoom · click a node or a link
        to inspect
      </p>

      <div className="absolute right-3 top-2 flex items-center gap-1 text-[11px]">
        <button
          type="button"
          onClick={onToggleLabels}
          aria-pressed={showLabels}
          title={showLabels
            ? 'Force every cluster, node, and edge name to show; camera distance and overlap filtering are ignored.'
            : 'Automatic mode: nearby nodes and links appear during orbit and zoom.'}
          className={
            showLabels
              ? 'rounded border border-teal-500/40 bg-teal-500/10 px-2 py-1 text-teal-200'
              : 'rounded border border-[#374151] bg-dark-70/85 px-2 py-1 text-gray-300 backdrop-blur-sm hover:border-gray-500'
          }
        >
          Labels
        </button>
        <button
          type="button"
          onClick={() => setPanMode((value) => !value)}
          aria-pressed={panMode}
          title="Left-drag moves the scene instead of orbiting it. Shift/Ctrl+drag does the same without the toggle."
          className={
            panMode
              ? 'rounded border border-teal-500/40 bg-teal-500/10 px-2 py-1 text-teal-200'
              : 'rounded border border-[#374151] bg-dark-70/85 px-2 py-1 text-gray-300 backdrop-blur-sm hover:border-gray-500'
          }
        >
          Pan
        </button>
        <button
          type="button"
          onClick={() => setAutoRotate((value) => !value)}
          aria-pressed={autoRotate}
          className={
            autoRotate
              ? 'rounded border border-teal-500/40 bg-teal-500/10 px-2 py-1 text-teal-200'
              : 'rounded border border-[#374151] bg-dark-70/85 px-2 py-1 text-gray-300 backdrop-blur-sm hover:border-gray-500'
          }
        >
          Auto-rotate
        </button>
        <div
          role="group"
          aria-label="3D zoom"
          className="flex overflow-hidden rounded border border-[#374151] bg-dark-70/85 backdrop-blur-sm"
        >
          <button
            type="button"
            onClick={() => zoomByRef.current?.(1 / 1.25)}
            aria-label="Zoom out"
            title="Zoom out"
            className="px-2 py-1 text-gray-300 transition-colors hover:bg-white/5"
          >
            −
          </button>
          <button
            type="button"
            onClick={() => zoomByRef.current?.(1.25)}
            aria-label="Zoom in"
            title="Zoom in"
            className="border-l border-[#374151] px-2 py-1 text-gray-300 transition-colors hover:bg-white/5"
          >
            +
          </button>
        </div>
        <button
          type="button"
          onClick={() => resetViewRef.current?.()}
          title="Frame the whole scene."
          className="rounded border border-[#374151] px-2 py-1 text-gray-300 hover:border-gray-500"
        >
          Fit
        </button>
        {onClearView && (
          <button
            type="button"
            onClick={onClearView}
            title="Undo Focus, expansion, Hide and Remove — back to the whole campaign."
            className="rounded border border-[#374151] bg-dark-70/85 px-2 py-1 text-gray-300 backdrop-blur-sm hover:border-teal-500/60 hover:text-teal-200"
          >
            Clear view
          </button>
        )}
        <button
          type="button"
          onClick={onClose}
          className="rounded border border-[#374151] px-2 py-1 text-gray-300 hover:border-gray-500"
        >
          Back to 2D
        </button>
      </div>

      {hovered && (
        <div
          className="pointer-events-none absolute z-10 max-w-[280px] rounded-md border border-[#374151] bg-dark-70/95 px-2 py-1 text-[11px] shadow-xl"
          style={{ left: hovered.x + 12, top: hovered.y + 12 }}
          role="tooltip"
        >
          <span className="block text-[9px] uppercase tracking-wide text-gray-500">
            {hovered.kind}
          </span>
          <span className="block break-all font-mono text-gray-100">{hovered.label}</span>
        </div>
      )}
    </div>
  );
}
