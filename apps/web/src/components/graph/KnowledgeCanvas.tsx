'use client';

import cytoscape, { type Core, type ElementDefinition, type StylesheetJson } from 'cytoscape';
import { useEffect, useRef, useState } from 'react';

import { useTheme } from '@/components/theme/ThemeProvider';
import { Minus, Plus, Scan, Maximize2, Minimize2, RotateCcw, Crosshair, Focus } from 'lucide-react';
import { compactName, compactRelation, isActivity, nodeVisual, nodeLabel, family, relations, tone } from './graphVisuals';
import { displayGraphName, graphEdgeKind, type KnowledgeEdge, type KnowledgeGraph } from '@/lib/tkgGraph';
import { layoutGraph, layouts, placeNew, type Layout } from './graphLayouts';
import { GRAPH_ACTION } from './toolbarStyles';

interface CanvasProps {
  graph: KnowledgeGraph;
  layout?: Layout;
  onLayout?: (mode: Layout) => void;
  selected: string | null;
  selectedEdge: string | null;
  onNode: (id: string) => void;
  onEdge: (edge: KnowledgeEdge) => void;
}

export function graphStyles(theme: 'light' | 'dark', labels = 'Smart'): StylesheetJson {
  const light = theme === 'light';
  const label = light ? '#26394b' : '#f1f5f9';
  const outline = light ? '#f5f8fa' : '#142034';
  const line = light ? '#526c82' : '#8ea9c2';
  const focus = light ? '#0f766e' : '#5eead4';
  const warning = light ? '#a54c19' : '#fdb574';
  const blocked = light ? '#9a3040' : '#fca5b1';
  return [
    { selector: 'node', style: {
      'background-color': 'data(color)', shape: 'ellipse', width: 'data(size)', height: 'data(size)', 'min-zoomed-font-size': 0,
      label: 'data(label)', 'font-family': 'Gilroy, sans-serif', 'font-size': 12, 'text-valign': 'bottom',
      'text-margin-y': 5, 'text-max-width': '160px', 'text-wrap': 'wrap', 'text-overflow-wrap': 'anywhere',
      color: label, 'text-outline-color': outline, 'text-outline-width': 0.8,
      'border-color': line, 'border-opacity': 0.65, 'border-width': 1,
    } },
    { selector: 'node[shape = "square"]', style: { shape: 'round-rectangle' } },
    { selector: 'node.hovered', style: { 'border-width': 3, 'border-color': focus } },
    { selector: 'node.focused', style: { 'border-width': 4, 'border-opacity': 1, 'outline-width': 2, 'outline-offset': 2, 'outline-color': focus, 'border-color': focus, 'z-index': 10 } },
    { selector: 'edge', style: {
      label: 'data(label)', 'font-family': 'Gilroy, sans-serif', 'font-size': 10, color: label,
      'text-margin-y': -6, 'min-zoomed-font-size': 0,
      'text-outline-color': outline, 'text-outline-width': 0.8,
      'text-wrap': 'wrap', 'text-overflow-wrap': 'anywhere', 'text-max-width': '128px',
      width: 1.2, 'curve-style': 'bezier', 'target-arrow-shape': 'triangle',
      'line-color': 'data(stroke)', 'target-arrow-color': 'data(stroke)',
    } },
    { selector: 'edge[derived = "yes"]', style: { 'line-style': 'dashed' } },
    { selector: 'edge[kind = "Open predicate"]', style: { 'line-style': 'dotted' } },
    { selector: 'edge[kind = "Contested"]', style: {
      'line-color': warning, 'target-arrow-color': warning, 'line-style': 'dashed', 'line-dash-pattern': [10, 4, 2, 4],
    } },
    { selector: 'edge[kind = "Blocked"]', style: {
      'line-color': blocked, 'target-arrow-color': blocked, 'line-style': 'dotted', 'target-arrow-shape': 'tee',
    } },
    { selector: '.muted', style: { 'background-opacity': 0.55, 'border-opacity': 0.55, 'line-opacity': 0.55 } },
    { selector: 'edge.connected', style: { width: 1.8 } },
    { selector: 'node.connected', style: { 'border-width': 2.5, 'border-color': focus } },
    { selector: '.compact, .overview', style: { label: 'data(short)', 'text-max-width': '144px' } },
    { selector: 'node.compact, node.overview', style: { 'font-size': 14 } },
    { selector: 'node.overview[priority = "yes"]', style: { 'font-size': 22, 'text-max-width': '240px' } },
    { selector: 'node.near[priority = "yes"]', style: { 'font-size': 13, 'text-max-width': '160px' } },
    { selector: 'node.far[priority = "yes"]', style: { 'font-size': 24, 'text-max-width': '260px' } },
    { selector: 'node.distant[priority = "yes"]', style: { 'font-size': 26, 'text-max-width': '280px' } },
    { selector: 'edge.compact, edge.overview', style: { label: labels === 'All' ? 'data(short)' : '' } },
    { selector: 'node.overview[priority = "no"]', style: { label: labels === 'All' ? 'data(short)' : '' } },
    { selector: '.detail', style: { 'font-size': 6, 'text-max-width': '78px', 'text-outline-width': 0.45 } },
    { selector: 'edge.detail', style: { label: 'data(short)', 'text-margin-y': -3, 'font-size': 5 } },
    { selector: 'node, edge', style: labels === 'Minimal' ? { label: '' } : {} },
    { selector: '.connected', style: { label: 'data(short)', 'font-weight': 'bold' } },
    { selector: '.focused, .hovered', style: {
      'text-background-color': outline, 'text-background-opacity': 0.94,
      'text-background-shape': 'roundrectangle', 'text-background-padding': '3px',
      label: 'data(label)', 'font-size': 18, 'font-weight': 'bold', color: light ? '#101828' : '#ffffff',
      'text-outline-width': 1, 'text-wrap': 'wrap', 'text-max-width': '216px',
    } },
    { selector: 'edge.focused, edge.hovered', style: { width: 3, 'font-size': 14 } },
    { selector: 'node.focused.detail, node.hovered.detail', style: { 'font-size': 8, 'text-max-width': '110px' } },
    { selector: 'edge.focused.detail, edge.hovered.detail', style: { 'font-size': 7 } },
  ];
}

export function graphElements(graph: KnowledgeGraph, theme: 'light' | 'dark' = 'dark'): ElementDefinition[] {
  const fullNames = new Map<string, number>();
  const names = new Map<string, number>();
  for (const n of graph.nodes) {
    const full = displayGraphName(n.name);
    fullNames.set(full, (fullNames.get(full) ?? 0) + 1);
    const name = compactName(n);
    names.set(name, (names.get(name) ?? 0) + 1);
  }
  const important = new Set(graph.nodes.filter(n => !isActivity(n.type_key) || n.degree >= 6)
    .sort((a, b) => b.degree - a.degree).slice(0, graph.nodes.length >= 500 ? 4 : 9).map(n => n.id));
  const ids = new Set(graph.nodes.map(node => node.id));
  return [
    ...graph.nodes.map(node => ({ group: 'nodes' as const, data: {
      id: node.id, type: node.type_key ?? '', label: nodeLabel(node, (fullNames.get(displayGraphName(node.name)) ?? 0) > 1),
      short: compactName(node) + ((names.get(compactName(node)) ?? 0) > 1 ? ' · ' + node.id.slice(-5) : ''),
      detail: [node.type_label || node.type_key || 'Entity', displayGraphName(node.name), node.disambiguator, node.id].filter(Boolean).join('\n'),
      priority: important.has(node.id) ? 'yes' : 'no',
      size: isActivity(node.type_key) ? 16 + Math.min(10, Math.sqrt(Math.max(0, node.degree)) * 2)
        : 24 + Math.min(14, Math.sqrt(Math.max(0, node.degree)) * 3),
      ...nodeVisual(node.type_key, node.color, node.shape, theme),
    } })),
    ...graph.edges.filter(edge => ids.has(edge.source) && ids.has(edge.target)).map(edge => ({
      group: 'edges' as const, data: {
        id: `edge:${edge.id}`, edgeId: edge.id, source: edge.source, target: edge.target,
        short: compactRelation(edge.predicate || edge.label || 'Relationship'),
        detail: [edge.label, edge.predicate, edge.id].filter(Boolean).join(' · '),
        stroke: tone(family(relations, edge.predicate), theme), label: edge.label?.trim() || edge.predicate || 'Relationship', derived: edge.derived ? 'yes' : 'no', kind: graphEdgeKind(edge),
      },
    })),
  ];
}

export function updateGraph(cy: Core, graph: KnowledgeGraph, theme: 'light' | 'dark' = 'dark',
  mode: Layout = 'Force', selected: string | null = null, reset = false) {
  const existing = new Set(cy.nodes().map(node => node.id()));
  const retained = graph.nodes.filter(node => existing.has(node.id)).length;
  cy.json({ elements: graphElements(graph, theme) });
  if (reset || !retained || retained < Math.min(existing.size, graph.nodes.length) / 4) {
    layoutGraph(cy, mode, selected);
  } else placeNew(cy, existing);
}

function labelMode(cy: Core) {
  if (cy.zoom() >= 1.8) return 'detail';
  if (cy.zoom() < 0.22) return 'distant';
  if (cy.zoom() < 0.36) return 'far';
  if (cy.zoom() < 0.45 || (cy.zoom() < 0.8 && (cy.width() < 440 || cy.nodes().length > 50))) return 'overview';
  if (cy.nodes().length >= 40) {
    if (cy.zoom() < 1.25) return 'near';
    if (cy.zoom() < 1.8) return 'compact';
  }
  return cy.zoom() < 1.15 ? 'compact' : 'normal';
}

function scaleLabels(cy: Core, mode = labelMode(cy)) {
  cy.scratch('_labelMode', mode);
  cy.elements().toggleClass('detail', mode === 'detail').toggleClass('compact', mode === 'compact')
    .toggleClass('overview', mode !== 'compact' && mode !== 'normal' && mode !== 'detail');
  cy.nodes().toggleClass('far', mode === 'far').toggleClass('near', mode === 'near')
    .toggleClass('distant', mode === 'distant');
}

export function highlightGraph(cy: Core, selected: string | null, edge: string | null) {
  cy.batch(() => {
    cy.elements().removeClass('focused muted connected');
    scaleLabels(cy);
    const active = edge ? cy.getElementById(`edge:${edge}`) : selected ? cy.getElementById(selected) : null;
    if (!active?.length) return;
    const neighbors = edge ? active.connectedNodes() : active.neighborhood();
    cy.elements().difference(active).difference(neighbors).addClass('muted');
    neighbors.addClass('connected');
    active.addClass('focused');
  });
}

export function KnowledgeCanvas({ graph, layout = 'Force', onLayout, selected, selectedEdge, onNode, onEdge }: CanvasProps) {
  const { resolved } = useTheme();
  const [labels, setLabels] = useState('Smart');
  const [hover, setHover] = useState('');
  const host = useRef<HTMLDivElement>(null);
  const core = useRef<Core | null>(null);
  const [expanded, setExpanded] = useState(false);
  const focusKey = selectedEdge ?? selected;
  const [cleared, setCleared] = useState<string | null>(null);
  const actions = useRef({ onNode, onEdge });
  const currentGraph = useRef(graph);
  useEffect(() => { actions.current = { onNode, onEdge }; }, [onNode, onEdge]);
  useEffect(() => { currentGraph.current = graph; }, [graph]);

  useEffect(() => {
    const target = host.current;
    if (!target) return;
    const cy = cytoscape({ container: target, minZoom: 0.04, maxZoom: 4, autounselectify: true });
    core.current = cy;
    // Change label scale only when crossing a zoom threshold.
    cy.on('zoom', () => {
      const next = labelMode(cy);
      if (next !== cy.scratch('_labelMode')) scaleLabels(cy, next);
    });
    cy.on('mouseover', 'node, edge', event => { event.target.addClass('hovered'); setHover(event.target.data('detail')); });
    cy.on('mouseout', 'node, edge', event => { event.target.removeClass('hovered'); setHover(''); });
    cy.on('tap', 'node', event => { setCleared(null); actions.current.onNode(event.target.id()); });
    cy.on('tap', 'edge', event => {
      setCleared(null);
      const match = currentGraph.current.edges.find(item => item.id === event.target.data('edgeId'));
      if (match) actions.current.onEdge(match);
    });
    const observer = new ResizeObserver(() => { cy.resize(); scaleLabels(cy); });
    observer.observe(target);
    return () => { observer.disconnect(); core.current = null; cy.destroy(); };
  }, []);

  useEffect(() => { core.current?.style(graphStyles(resolved, labels)); }, [resolved, labels]);
  const previousLayout = useRef(layout);
  useEffect(() => {
    const cy = core.current;
    if (!cy) return;
    updateGraph(cy, graph, resolved, layout, selected, previousLayout.current !== layout);
    previousLayout.current = layout;
  }, [graph, resolved, layout, selected]);
  useEffect(() => {
    const hide = cleared && cleared === focusKey;
    if (core.current) highlightGraph(core.current, hide ? null : selected, hide ? null : selectedEdge);
  }, [graph, selected, selectedEdge, cleared, focusKey, resolved]);

  const button = GRAPH_ACTION + ' p-2!';
  return (
    <div className="relative flex-1 overflow-hidden rounded-2xl border border-surface-border bg-surface-card"
      style={{ minHeight: expanded ? 'max(30rem, 70vh)' : 'clamp(25rem, 61vh, 52rem)' }}>
      <div className="absolute inset-0">
        <div ref={host} className="h-full w-full" aria-label="Interactive directed graph" />
      </div>
      <div className="absolute left-2 top-2 flex gap-3 rounded-lg border border-surface-border bg-surface-card px-2 py-1 text-xs text-fg-secondary">
        <label>Layout <select aria-label="Layout" className="bg-surface-card text-fg-primary" value={layout}
          onChange={event => onLayout?.(event.target.value as Layout)}>
          {layouts.map(mode => <option key={mode}>{mode}</option>)}
        </select></label>
        <label>Labels <select aria-label="Labels" className="bg-surface-card text-fg-primary" value={labels} onChange={event => setLabels(event.target.value)}>
          {['Smart', 'All', 'Minimal'].map(mode => <option key={mode}>{mode}</option>)}
        </select></label>
      </div>
      {hover && <div role="tooltip" className="pointer-events-none absolute right-2 top-12 max-w-[85%] whitespace-pre-line [overflow-wrap:anywhere] rounded-lg border border-surface-border bg-surface-card p-2 text-xs text-fg-primary">{hover}</div>}
      <div role="group" aria-label="Graph canvas controls" className="absolute bottom-3 right-3 left-3 flex flex-wrap justify-end gap-1 rounded-xl border border-surface-border bg-surface-card p-2 text-fg-primary shadow-sm sm:left-auto sm:max-w-[calc(100%-1.5rem)]">
        <button type="button" className={button} aria-label="Zoom out" title="Zoom out" onClick={() => {
          const cy = core.current; if (cy) cy.zoom({ level: cy.zoom() / 1.2, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
        }}><Minus size={16} /></button>
        <button type="button" className={button} aria-label="Fit graph" title="Fit graph" onClick={() => core.current?.fit(undefined, 38)}><Scan size={16} /></button>
        <button type="button" className={button} aria-label="Zoom in" title="Zoom in" onClick={() => {
          const cy = core.current; if (cy) cy.zoom({ level: cy.zoom() * 1.2, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } });
        }}><Plus size={16} /></button>
        <button type="button" className={button} aria-label="Reset layout" title="Reset layout" onClick={() => { if (core.current) layoutGraph(core.current, layout, selected); }}><RotateCcw size={16} /></button>
        <button type="button" className={button} aria-pressed={expanded}
          aria-label={expanded ? 'Reduce canvas' : 'Expand canvas'} onClick={() => setExpanded(!expanded)}>{expanded ? <Minimize2 size={16}/> : <Maximize2 size={16}/>}</button>
        <button type="button" className={button} aria-label="Focus selected" title="Focus selected" disabled={!focusKey}
          onClick={() => {
            const cy = core.current;
            const target = cy?.getElementById(selectedEdge ? 'edge:' + selectedEdge : selected ?? '');
            if (cy && target?.length) cy.center(target);
            setCleared(null);
          }}><Crosshair size={16} /></button>
        <button type="button" className={button} aria-label="Clear visual focus" title="Clear visual focus" disabled={!focusKey || cleared === focusKey} onClick={() => setCleared(focusKey)}><Focus size={16}/></button>
      </div>
    </div>
  );
}
