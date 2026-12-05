import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { GraphExplorer } from './GraphExplorer';

const { graphRead, tenant } = vi.hoisted(() => ({
  graphRead: vi.fn(),
  tenant: { current: { id: 'cao' }, loading: false },
}));

vi.mock('@/components/layout/TenantProvider', () => ({ useTenant: () => tenant }));
vi.mock('next/dynamic', () => ({ default: () => () => <div data-testid="graph-canvas" /> }));
vi.mock('@/lib/tkgGraph', async importOriginal => ({
  ...(await importOriginal<typeof import('@/lib/tkgGraph')>()),
  graphRead,
}));

const common = { id: 'node-1', type_label: 'Host', type_key: 'host', degree: 2, color: '#334658', shape: 'circle' };

function serveReads() {
  graphRead.mockImplementation(async (workspace, route, params) => {
    const name = workspace === 'cao' ? 'Synthetic CAO' : 'Synthetic Demo';
    if (route === '/binding') return {
      enabled: true, state: 'available', workspace_id: workspace, knowledge_base: { id: workspace, name },
      refresh_seconds: 20,
    };
    if (route === '/graph/overview' || route === '/graph/neighborhood') {
      return { nodes: [{ ...common, name: `${name} host` }], edges: [], total_nodes: 1, total_edges: 0 };
    }
    if (route === '/entities') return {
      entities: [{ ...common, name: params.offset ? 'Page two host' : `${name} result` }], total: 26,
    };
    if (route.startsWith('/entities/')) return {
      entity: { ...common, name: `${name} host` }, names: [], facts: [], derived: [], blocked: [],
    };
    return { entity_types: [], relation_types: [] };
  });
}

describe('Graph Explorer', () => {
  afterEach(() => {
    graphRead.mockReset();
    tenant.current = { id: 'cao' };
  });

  it('searches globally, pages results and opens a neighborhood', async () => {
    serveReads();
    render(<GraphExplorer />);
    const search = await screen.findByRole('searchbox', { name: 'Search all entities' });
    fireEvent.change(search, { target: { value: 'server' } });
    await screen.findByRole('button', { name: 'Synthetic CAO result · Host' });
    fireEvent.click(screen.getByRole('button', { name: 'Next results' }));
    fireEvent.click(await screen.findByRole('button', { name: /Page two host/ }));
    await waitFor(() => expect(graphRead.mock.calls.some(([, route, query]) =>
      route === '/graph/neighborhood' && query.entity === common.id)).toBe(true));
    expect(graphRead.mock.calls.some(([workspace, route, params]) =>
      workspace === 'cao' && route === '/entities' && params.q === 'server' && params.offset === 20)).toBe(true);
    expect(await screen.findByRole('heading', { name: 'Synthetic CAO host' })).toBeVisible();
  });

  it('discards the prior workspace and sends distinct time parameters', async () => {
    serveReads();
    const view = render(<GraphExplorer />);
    const oldSearch = await screen.findByRole('searchbox', { name: 'Search all entities' });
    fireEvent.change(oldSearch, { target: { value: 'old request' } });
    await screen.findByRole('button', { name: 'Synthetic CAO result · Host' });
    tenant.current = { id: 'demo' };
    view.rerender(<GraphExplorer />);
    const newSearch = await screen.findByRole('searchbox', { name: 'Search all entities' });
    expect(newSearch).toHaveValue('');
    expect(screen.queryByText('Synthetic CAO result')).not.toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Valid time'), { target: { value: '2026-11-30T10:00' } });
    fireEvent.change(screen.getByLabelText('Knowledge time'), { target: { value: '2026-12-01T10:00' } });
    fireEvent.click(screen.getByRole('button', { name: 'Apply time' }));
    expect(await screen.findByText('Synthetic Demo · Historical snapshot')).toBeVisible();
    await waitFor(() => expect(graphRead.mock.calls.some(([workspace, route, query]) =>
      workspace === 'demo' && route === '/graph/overview' &&
      query.at?.startsWith('2026-11-30') && query.as_of?.startsWith('2026-12-01'))).toBe(true));
    const previous = graphRead.mock.calls.find(([workspace]) => workspace === 'cao');
    expect(previous?.[3].aborted).toBe(true);
  });
});
