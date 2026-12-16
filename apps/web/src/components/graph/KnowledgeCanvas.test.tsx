import { layoutGraph, layouts, seed } from './graphLayouts';
import { compactName, compactRelation, categories, relations, nodeVisual } from './graphVisuals';
import cytoscape from 'cytoscape';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import { ThemeProvider } from '@/components/theme/ThemeProvider';
import type { KnowledgeEdge, KnowledgeGraph } from '@/lib/tkgGraph';
import { graphElements, graphStyles, highlightGraph, updateGraph, KnowledgeCanvas } from './KnowledgeCanvas';

vi.mock('cytoscape', async importOriginal => {
  const { default: create } = await importOriginal<{ default: typeof cytoscape }>();
  return { default: (options: cytoscape.CytoscapeOptions) => create(options.container
    ? { ...options, container: undefined, headless: true, styleEnabled: true }
    : options) };
});

function sample(count: number, fanout = 2): KnowledgeGraph {
  return {
    nodes: Array.from({ length: count }, (_, index) => ({
      id: `n${index}`,
      name: index === 0 ? 'a'.repeat(64) : `Very long hostname for graph entity ${index}.synthetic.example`,
      degree: 2, type_key: null, type_label: null,
      shape: index % 2 ? 'square' : 'unsupported',
      color: index % 2 ? '#f00' : 'unsupported-color',
    })),
    edges: Array.from({ length: count * fanout }, (_, index): KnowledgeEdge => {
      const source = Math.floor(index / fanout);
      return { id: `relation-${index}`, source: `n${source}`, target: `n${(source + 1) % count}`,
        predicate: 'observed_on', label: null, derived: index % 4 === 0,
        inferred: index % 4 === 1, contested: index % 4 === 2, blocked: index % 4 === 3 };
    }),
  };
}

describe('KnowledgeCanvas Cytoscape model', () => {
  it('keeps canvas positioning outside the renderer host and supports the viewport controls', () => {
    vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
    const view = render(<ThemeProvider><KnowledgeCanvas graph={sample(8)} selected={null} selectedEdge={null}
      onNode={vi.fn()} onEdge={vi.fn()} /></ThemeProvider>);
    try {
      const host = screen.getByLabelText('Interactive directed graph');
      expect(host).toHaveClass('h-full', 'w-full');
      expect(host.parentElement).toHaveClass('absolute', 'inset-0');
      for (const name of ['Zoom in', 'Zoom out', 'Fit graph', 'Reset layout', 'Expand canvas']) {
        fireEvent.click(screen.getByRole('button', { name }));
      }
      expect(screen.getByRole('button', { name: 'Reduce canvas' })).toHaveAttribute('aria-pressed', 'true');
      fireEvent.click(screen.getByRole('button', { name: 'Reduce canvas' }));
      expect(screen.getByRole('button', { name: 'Expand canvas' })).toHaveAttribute('aria-pressed', 'false');
    } finally {
      view.unmount();
      vi.unstubAllGlobals();
    }
  });

  it('keeps compact names separate from full details', () => {
    const node = sample(2).nodes[0];
    const name = 'Suspicious PowerShell Activity Detected on Endpoint';
    expect(compactName({ ...node, type_key: 'security_alert', name })).toBe('Suspicious PowerShell…');
    expect(compactName({ ...node, type_key: 'host', name: 'workstation-01.corp.internal' })).toBe('workstation-01');
    expect(compactName({ ...node, type_key: 'mitre_technique', name: 'T1059.001 PowerShell' })).toBe('T1059.001');
    expect(compactRelation('mapped_to_technique')).toBe('Mapped to');
    expect(compactRelation('originated_from')).toBe('Originated from');
  });

  it('keeps canonical element IDs, parallel edges, full labels and safe fallbacks', () => {
    const fixture = sample(10);
    fixture.edges.push({ ...fixture.edges[0], id: 'outside', target: 'missing' });
    const elements = graphElements(fixture);
    expect(elements).toHaveLength(30);
    expect(elements[0].data).toMatchObject({ id: 'n0', color: '#8ea5bd', shape: 'circle', label: 'a'.repeat(64) });
    expect(elements[1].data).toMatchObject({ id: 'n1', color: '#f00', shape: 'square' });
    expect(elements[10].data).toMatchObject({ id: 'edge:relation-0', source: 'n0', target: 'n1', kind: 'Derived' });
    expect(elements[11].data).toMatchObject({ id: 'edge:relation-1', source: 'n0', target: 'n1', kind: 'Open predicate' });
  });

  it.each(['light', 'dark'] as const)('keeps warning semantics and positions during a real %s Cytoscape update', theme => {
    const cy = cytoscape({ headless: true, styleEnabled: true, style: graphStyles(theme) });
    try {
      const fixture = sample(12);
      updateGraph(cy, fixture);
      for (const zoom of [0.2, 0.65, 1.5]) {
        cy.zoom(zoom);
        highlightGraph(cy, null, null);
        cy.elements().forEach(item => {
          if (zoom > 1) expect(item.style('label')).toBe(item.data('label'));
          else if (item.isEdge()) expect(item.style('label')).toBe('');
          expect(item.numericStyle('min-zoomed-font-size')).toBe(0);
        });
      }
      highlightGraph(cy, 'n1', 'relation-3');
      expect(cy.getElementById('edge:relation-3').style('label')).toBe('observed_on');
      expect(cy.getElementById('n6').style('label')).toBe(fixture.nodes[6].name);
      const blocked = cy.getElementById('edge:relation-3');
      expect(blocked.hasClass('focused')).toBe(true);
      expect(blocked.style('target-arrow-shape')).toBe('tee');
      expect(blocked.style('line-style')).toBe('dotted');
      expect(cy.getElementById('edge:relation-0').style('line-style')).toBe('dashed');
      expect(cy.getElementById('edge:relation-1').style('line-style')).toBe('dotted');
      expect(cy.getElementById('edge:relation-2').style('line-style')).toBe('dashed');
      const position = cy.getElementById('n1').position();
      cy.zoom(1.7);
      cy.pan({ x: 30, y: 25 });
      updateGraph(cy, { ...fixture, edges: fixture.edges.filter(edge => edge.id !== 'relation-3') });
      highlightGraph(cy, null, null);
      expect(cy.elements('.focused')).toHaveLength(0);
      expect(cy.getElementById('edge:relation-3')).toHaveLength(0);
      expect(cy.getElementById('n1').position()).toEqual(position);
      expect(cy.zoom()).toBe(1.7);
      expect(cy.pan()).toEqual({ x: 30, y: 25 });
    } finally {
      cy.destroy();
    }
  });

  it.each([[50, 1], [150, 2], [300, 3]])('layouts and updates a bounded %i-node model with fanout %i', (count, fanout) => {
    const cy = cytoscape({ headless: true });
    try {
      const fixture = sample(count, fanout);
      const start = performance.now();
      updateGraph(cy, fixture);
      const layoutMs = performance.now() - start;
      const amend = performance.now();
      updateGraph(cy, { ...fixture, edges: fixture.edges.slice(1) });
      const updateMs = performance.now() - amend;
      expect(cy.nodes()).toHaveLength(count);
      expect(cy.edges()).toHaveLength(count * fanout - 1);
      expect(cy.nodes().toArray().every(node => Number.isFinite(node.position('x')))).toBe(true);
      console.info(`Synthetic headless Cytoscape ${count} nodes/${count * fanout} edges, layout ${layoutMs.toFixed(1)} ms, update ${updateMs.toFixed(1)} ms`);
    } finally {
      cy.destroy();
    }
  });

  it.each(['light', 'dark'] as const)('uses the legend palette for base and custom types in %s', theme => {
    const keys = categories.flatMap(group => group[3].split(' '));
    const predicates = relations.flatMap(group => group[3].split(' '));
    expect(new Set(keys).size).toBe(17);
    expect(new Set(predicates).size).toBeGreaterThanOrEqual(15);
    const fixture = sample(keys.length, 1);
    fixture.nodes.forEach((node, i) => Object.assign(node, { type_key: keys[i], color: theme === 'light' ? '#334658' : '#fbbf24', degree: i * 10 }));
    predicates.forEach((predicate, i) => { fixture.edges[i].predicate = predicate; });
    const elements = graphElements(fixture, theme);
    keys.forEach((key, i) => {
      expect(elements[i].data.color).toBe(nodeVisual(key, null, null, theme).color);
      expect(elements[i].data.size).toBeLessThanOrEqual(38);
    });
    predicates.forEach((key, i) => expect(elements[keys.length + i].data.stroke)
      .toBe(relations.find(group => group[3].split(' ').includes(key))![theme === 'light' ? 1 : 2]));
    const color = theme === 'light' ? '#123' : '#fff';
    expect(nodeVisual('custom', color, 'square', theme)).toEqual({ color, shape: 'square' });
    expect(nodeVisual('custom', 'invalid', null, theme)).toEqual(nodeVisual(null, null, null, theme));
  });

  it('highlights only actual neighbors and keeps duplicate names independent', () => {
    const cy = cytoscape({ headless: true });
    try {
      const fixture = sample(6);
      fixture.nodes[0].name = fixture.nodes[3].name = '192.0.2.1';
      updateGraph(cy, fixture);
      highlightGraph(cy, 'n0', null);
      expect(cy.nodes('.connected').map(n => n.id()).sort()).toEqual(['n1', 'n5']);
      expect(cy.getElementById('n3').hasClass('muted')).toBe(true);
      expect(cy.getElementById('n3').data('label')).not.toBe(cy.getElementById('n0').data('label'));
      expect(cy.edges('.connected')).toHaveLength(4);
      highlightGraph(cy, null, null);
      expect(cy.elements('.muted,.connected,.focused')).toHaveLength(0);
    } finally { cy.destroy(); }
  });

  it('uses stable unique seeds and preserves parallel edges in all layouts', () => {
    const points = Array.from({ length: 1000 }, (_, i) => seed(i));
    expect(new Set(points.map(p => JSON.stringify(p))).size).toBe(1000);
    expect(seed(45)).toEqual(points[45]);
    const cy = cytoscape({ headless: true });
    try {
      updateGraph(cy, sample(10));
      for (const mode of layouts) {
        layoutGraph(cy, mode, 'n3');
        expect(cy.nodes()).toHaveLength(10);
        expect(cy.edges()).toHaveLength(20);
        expect(cy.nodes().toArray().every(n => Number.isFinite(n.position('x') + n.position('y')))).toBe(true);
      }
      expect(cy.getElementById('n3').position()).toEqual({ x: 0, y: 0 });
      const radius = (id: string) => Math.hypot(cy.$id(id).position('x'), cy.$id(id).position('y'));
      expect(radius('n2')).toBeCloseTo(radius('n4'));
      expect(radius('n1')).toBeGreaterThan(radius('n2'));
    } finally { cy.destroy(); }
  });

  it('places additions near existing peers and keeps isolated additions separate', () => {
    const cy = cytoscape({ headless: true });
    try {
      updateGraph(cy, sample(3));
      cy.$id('n0').position({ x: 900, y: 200 });
      cy.$id('n1').position({ x: 1100, y: 200 });
      const next = sample(5);
      next.edges = ['n0', 'n1'].map((source, i) => ({ ...next.edges[i], source, target: 'n3' }));
      updateGraph(cy, next);
      expect(cy.$id('n0').position()).toEqual({ x: 900, y: 200 });
      expect(cy.$id('n3').position()).toEqual({ x: 1054, y: 200 });
      expect(cy.$id('n4').position('x')).toBeGreaterThan(1100);
      layoutGraph(cy, 'Radial');
      expect(cy.$id('n3').position()).toEqual({ x: 0, y: 0 });
      expect(Math.hypot(cy.$id('n4').position('x'), cy.$id('n4').position('y'))).toBeCloseTo(282);
    } finally { cy.destroy(); }
  });
});
