'use client';

import cytoscape, { type Core, type ElementDefinition } from 'cytoscape';
import { useEffect, useRef, useState } from 'react';

import { displayGraphName, graphEdgeKind, type KnowledgeEdge, type KnowledgeGraph } from '@/lib/tkgGraph';

interface CanvasProps {
  graph: KnowledgeGraph;
  selected: string | null;
  onNode: (id: string) => void;
  onEdge: (edge: KnowledgeEdge) => void;
}

export function KnowledgeCanvas({ graph, selected, onNode, onEdge }: CanvasProps) {
  const host = useRef<HTMLDivElement>(null);
  const core = useRef<Core | null>(null);
  const [expanded, setExpanded] = useState(false);
  const actions = useRef({ onNode, onEdge });
  const currentGraph = useRef(graph);
  useEffect(() => { actions.current = { onNode, onEdge }; }, [onNode, onEdge]);
  useEffect(() => { currentGraph.current = graph; }, [graph]);

  useEffect(() => {
    if (!host.current) return;
    const cy = cytoscape({
      container: host.current,
      minZoom: 0.25,
      maxZoom: 4,
      style: [
        { selector: 'node', style: {
          'background-color': 'data(color)', shape: 'ellipse', width: 23, height: 23,
          label: 'data(label)', 'font-size': 10, 'text-valign': 'bottom',
          'text-margin-y': 5, 'text-max-width': '130px', 'text-wrap': 'ellipsis',
          color: '#334658', 'text-outline-color': '#f5f8fa', 'text-outline-width': 1.5,
        } },
        { selector: 'node[shape = "square"]', style: { shape: 'round-rectangle' } },
        { selector: 'node.focused', style: { 'border-width': 3, 'border-color': '#127b75' } },
        { selector: 'edge', style: {
          width: 1.3, 'curve-style': 'bezier', 'target-arrow-shape': 'triangle',
          'line-color': '#8296a7', 'target-arrow-color': '#8296a7',
        } },
        { selector: 'edge[derived = "yes"]', style: { 'line-style': 'dashed' } },
        { selector: 'edge[kind = "Open predicate"]', style: { 'line-style': 'dotted' } },
        { selector: 'edge[kind = "Contested"]', style: { 'line-color': '#a54c19', 'line-style': 'dashed' } },
        { selector: 'edge[kind = "Blocked"]', style: { 'line-color': '#a03542', 'line-style': 'dotted', 'target-arrow-shape': 'tee' } },
        { selector: 'edge:selected', style: {
          label: 'data(label)', 'font-size': 10, color: '#334658',
          'text-outline-color': '#f5f8fa', 'text-outline-width': 2,
          'line-color': '#127b75', 'target-arrow-color': '#127b75', width: 2,
        } },
      ],
    });
    core.current = cy;
    cy.on('tap', 'node', event => actions.current.onNode(event.target.id()));
    cy.on('tap', 'edge', event => {
      const match = currentGraph.current.edges.find(item => item.id === event.target.data('edgeId'));
      if (match) actions.current.onEdge(match);
    });
    return () => { core.current = null; cy.destroy(); };
  }, []);

  useEffect(() => {
    const cy = core.current;
    if (!cy) return;
    const ids = new Set(graph.nodes.map(node => node.id));
    const elements: ElementDefinition[] = [
      ...graph.nodes.map(node => ({ group: 'nodes' as const, data: {
        id: node.id, label: displayGraphName(node.name), color: node.color, shape: node.shape,
      } })),
      ...graph.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target)).map(edge => ({
        group: 'edges' as const,
        data: { id: `edge:${edge.id}`, edgeId: edge.id, source: edge.source, target: edge.target,
          label: edge.label ?? edge.predicate ?? '', derived: edge.derived ? 'yes' : 'no', kind: graphEdgeKind(edge) },
      })),
    ];
    const existing = new Set(cy.nodes().map(node => node.id()));
    cy.json({ elements });
    if (existing.size === 0 && graph.nodes.length > 0) {
      cy.layout({ name: 'cose', animate: false, fit: true, padding: 38, randomize: true, numIter: 400 }).run();
    } else {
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
  }, [graph]);

  useEffect(() => {
    core.current?.nodes().removeClass('focused');
    if (selected) core.current?.getElementById(selected).addClass('focused');
  }, [graph, selected]);

  useEffect(() => { core.current?.resize(); }, [expanded]);

  return (
    <div className={`relative flex-1 overflow-hidden rounded-xl border border-border-subtle bg-surface-raised ${expanded ? 'min-h-[70vh]' : 'min-h-[30rem]'}`}>
      <div ref={host} className="absolute inset-0" aria-label="Interactive directed graph" />
      <div className="absolute bottom-3 right-3 flex flex-wrap gap-1 rounded-lg border border-border-subtle bg-surface p-1 text-fg-primary shadow-sm">
        <button type="button" className="rounded px-3 py-1 text-slate-700" aria-label="Zoom out"
          onClick={() => { const cy = core.current; if (cy) cy.zoom(cy.zoom() / 1.2); }}>−</button>
        <button type="button" className="rounded px-3 py-1 text-slate-700" aria-label="Fit graph"
          onClick={() => core.current?.fit(undefined, 38)}>Fit</button>
        <button type="button" className="rounded px-3 py-1 text-slate-700" aria-label="Zoom in"
          onClick={() => { const cy = core.current; if (cy) cy.zoom(cy.zoom() * 1.2); }}>+</button>
        <button type="button" className="rounded px-3 py-1" aria-pressed={expanded}
          onClick={() => setExpanded(!expanded)}>{expanded ? 'Reduce canvas' : 'Expand canvas'}</button>
      </div>
    </div>
  );
}
