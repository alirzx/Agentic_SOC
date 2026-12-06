'use client';

import cytoscape, { type Core, type ElementDefinition, type StylesheetJson } from 'cytoscape';
import { useEffect, useRef, useState } from 'react';

import { useTheme } from '@/components/theme/ThemeProvider';
import { displayGraphName, graphEdgeKind, type KnowledgeEdge, type KnowledgeGraph } from '@/lib/tkgGraph';
import { GRAPH_ACTION } from './toolbarStyles';

interface CanvasProps {
  graph: KnowledgeGraph;
  selected: string | null;
  selectedEdge: string | null;
  onNode: (id: string) => void;
  onEdge: (edge: KnowledgeEdge) => void;
}

export function graphStyles(theme: 'light' | 'dark'): StylesheetJson {
  const light = theme === 'light';
  const label = light ? '#26394b' : '#f1f5f9';
  const outline = light ? '#f5f8fa' : '#142034';
  const line = light ? '#526c82' : '#8ea9c2';
  const focus = light ? '#0f766e' : '#5eead4';
  const warning = light ? '#a54c19' : '#fdb574';
  const blocked = light ? '#9a3040' : '#fca5b1';
  return [
    { selector: 'node', style: {
      'background-color': 'data(color)', shape: 'ellipse', width: 26, height: 26,
      label: 'data(label)', 'font-family': 'Gilroy, sans-serif', 'font-size': 12, 'text-valign': 'bottom',
      'text-margin-y': 5, 'text-max-width': '144px', 'text-wrap': 'ellipsis',
      color: label, 'text-outline-color': outline, 'text-outline-width': 1.5,
      'border-color': line, 'border-width': 1,
    } },
    { selector: 'node[shape = "square"]', style: { shape: 'round-rectangle' } },
    { selector: 'node.focused', style: { 'border-width': 4, 'border-color': focus } },
    { selector: 'edge', style: {
      width: 1.5, 'curve-style': 'bezier', 'target-arrow-shape': 'triangle',
      'line-color': line, 'target-arrow-color': line,
    } },
    { selector: 'edge[derived = "yes"]', style: { 'line-style': 'dashed' } },
    { selector: 'edge[kind = "Open predicate"]', style: { 'line-style': 'dotted' } },
    { selector: 'edge[kind = "Contested"]', style: {
      'line-color': warning, 'target-arrow-color': warning, 'line-style': 'dashed', 'line-dash-pattern': [10, 4, 2, 4],
    } },
    { selector: 'edge[kind = "Blocked"]', style: {
      'line-color': blocked, 'target-arrow-color': blocked, 'line-style': 'dotted', 'target-arrow-shape': 'tee',
    } },
    { selector: 'edge.focused', style: {
      label: 'data(label)', 'font-family': 'Gilroy, sans-serif', 'font-size': 12, color: label,
      'text-outline-color': outline, 'text-outline-width': 2, width: 3,
    } },
  ];
}

export function graphElements(graph: KnowledgeGraph): ElementDefinition[] {
  const ids = new Set(graph.nodes.map(node => node.id));
  return [
    ...graph.nodes.map(node => ({ group: 'nodes' as const, data: {
      id: node.id, label: displayGraphName(node.name),
      color: /^#(?:[\da-f]{3}|[\da-f]{6})$/i.test(node.color) ? node.color : '#8ea5bd',
      shape: node.shape === 'square' ? 'square' : 'circle',
    } })),
    ...graph.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target)).map(edge => ({
      group: 'edges' as const, data: {
        id: `edge:${edge.id}`, edgeId: edge.id, source: edge.source, target: edge.target,
        label: edge.label ?? edge.predicate ?? '', derived: edge.derived ? 'yes' : 'no', kind: graphEdgeKind(edge),
      },
    })),
  ];
}

export function layoutGraph(cy: Core) {
  cy.layout({ name: 'cose', animate: false, fit: true, padding: 38, randomize: true,
    numIter: 400, nodeDimensionsIncludeLabels: true }).run();
}

export function updateGraph(cy: Core, graph: KnowledgeGraph) {
  const existing = new Set(cy.nodes().map(node => node.id()));
  cy.json({ elements: graphElements(graph) });
  if (!existing.size && graph.nodes.length) {
    layoutGraph(cy);
    return;
  }
  const center = cy.extent();
  graph.nodes.filter(node => !existing.has(node.id)).forEach((node, index) => {
    const angle = index * 2.4;
    const radius = 40 + Math.sqrt(index) * 35;
    cy.getElementById(node.id).position({
      x: (center.x1 + center.x2) / 2 + radius * Math.cos(angle),
      y: (center.y1 + center.y2) / 2 + radius * Math.sin(angle),
    });
  });
}

export function highlightGraph(cy: Core, selected: string | null, edge: string | null) {
  cy.elements('.focused').removeClass('focused');
  if (selected) cy.getElementById(selected).addClass('focused');
  if (edge) cy.getElementById(`edge:${edge}`).addClass('focused');
}

export function KnowledgeCanvas({ graph, selected, selectedEdge, onNode, onEdge }: CanvasProps) {
  const { resolved } = useTheme();
  const host = useRef<HTMLDivElement>(null);
  const core = useRef<Core | null>(null);
  const [expanded, setExpanded] = useState(false);
  const actions = useRef({ onNode, onEdge });
  const currentGraph = useRef(graph);
  useEffect(() => { actions.current = { onNode, onEdge }; }, [onNode, onEdge]);
  useEffect(() => { currentGraph.current = graph; }, [graph]);

  useEffect(() => {
    const target = host.current;
    if (!target) return;
    const cy = cytoscape({ container: target, minZoom: 0.25, maxZoom: 4, autounselectify: true });
    core.current = cy;
    cy.on('tap', 'node', event => actions.current.onNode(event.target.id()));
    cy.on('tap', 'edge', event => {
      const match = currentGraph.current.edges.find(item => item.id === event.target.data('edgeId'));
      if (match) actions.current.onEdge(match);
    });
    const observer = new ResizeObserver(() => cy.resize());
    observer.observe(target);
    return () => { observer.disconnect(); core.current = null; cy.destroy(); };
  }, []);

  useEffect(() => { core.current?.style(graphStyles(resolved)); }, [resolved]);
  useEffect(() => { if (core.current) updateGraph(core.current, graph); }, [graph]);
  useEffect(() => { if (core.current) highlightGraph(core.current, selected, selectedEdge); }, [graph, selected, selectedEdge]);

  const button = GRAPH_ACTION;
  return (
    <div className="relative flex-1 overflow-hidden rounded-2xl border border-surface-border bg-surface-card"
      style={{ minHeight: expanded ? 'max(30rem, 70vh)' : '30rem' }}>
      <div className="absolute inset-0">
        <div ref={host} className="h-full w-full" aria-label="Interactive directed graph" />
      </div>
      <div role="group" aria-label="Graph canvas controls" className="absolute bottom-3 right-3 left-3 flex flex-wrap justify-end gap-2 rounded-2xl border border-surface-border bg-surface-card p-2 text-fg-primary shadow-sm sm:left-auto sm:max-w-[calc(100%-1.5rem)]">
        <button type="button" className={button} aria-label="Zoom out" onClick={() => {
          const cy = core.current; if (cy) cy.zoom({ level: cy.zoom() / 1.2, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
        }}>−</button>
        <button type="button" className={button} aria-label="Fit graph" onClick={() => core.current?.fit(undefined, 38)}>Fit</button>
        <button type="button" className={button} aria-label="Zoom in" onClick={() => {
          const cy = core.current; if (cy) cy.zoom({ level: cy.zoom() * 1.2, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
        }}>+</button>
        <button type="button" className={button} onClick={() => { if (core.current) layoutGraph(core.current); }}>Reset layout</button>
        <button type="button" className={button} aria-pressed={expanded}
          onClick={() => setExpanded(!expanded)}>{expanded ? 'Reduce canvas' : 'Expand canvas'}</button>
      </div>
    </div>
  );
}
