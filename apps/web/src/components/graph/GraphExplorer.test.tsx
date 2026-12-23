import { act, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { StrictMode } from 'react';
import { ApiError, AUTH_SESSION_EVENT } from '@/lib/api';

import { GraphExplorer } from './GraphExplorer';

const { graphRead, tenant } = vi.hoisted(() => ({
  graphRead: vi.fn(),
  tenant: { current: { id: 'cao' }, loading: false },
}));

vi.mock('@/components/theme/ThemeProvider', () => ({ useTheme: () => ({ resolved: 'light' }) }));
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
      entities: [{ ...common, name: params.offset ? 'Page two host' : `${name} result` }], total: 122,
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

  it('recovers from pending provisioning without a workspace switch', async () => {
    serveReads();
    graphRead.mockResolvedValueOnce({ enabled: false, state: 'provisioning_pending', workspace_id: 'cao' });
    render(<GraphExplorer />);
    await screen.findByText('Knowledge base provisioning is pending.');
    expect(screen.queryByTestId('graph-canvas')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    await screen.findByTestId('graph-canvas');
  });

  it('keeps initial graph requests alive through Strict Mode effect replay', async () => {
    serveReads();
    const reads = graphRead.getMockImplementation()!;
    const aborted = vi.fn();
    graphRead.mockImplementation(async (workspace, route, params, signal) => {
      signal.addEventListener('abort', aborted, { once: true });
      await new Promise(resolve => setTimeout(resolve, 25));
      signal.throwIfAborted();
      return reads(workspace, route, params);
    });

    render(<StrictMode><GraphExplorer /></StrictMode>);

    await screen.findByTestId('graph-canvas');
    expect(aborted).not.toHaveBeenCalled();
    for (const route of ['/binding', '/graph/overview', '/ontology']) {
      expect(graphRead.mock.calls.filter(([, path]) => path === route)).toHaveLength(1);
    }
  });

  it.each(['/binding', '/graph/overview'])('aborts pending %s on a real workspace change and ignores its late result', async route => {
    serveReads();
    const reads = graphRead.getMockImplementation()!;
    let release!: () => void;
    const pending = new Promise<void>(resolve => { release = resolve; });
    graphRead.mockImplementation(async (workspace, path, params) => {
      // Deliberately ignore abort in the transport to exercise the late-result guard.
      if (workspace === 'cao' && path === route) await pending;
      return reads(workspace, path, params);
    });
    const view = render(<StrictMode><GraphExplorer /></StrictMode>);
    await waitFor(() => expect(graphRead.mock.calls.some(([, path]) => path === route)).toBe(true));
    const previous = graphRead.mock.calls.find(([, path]) => path === route)!;
    expect(previous[3].aborted).toBe(false);

    tenant.current = { id: 'demo' };
    view.rerender(<StrictMode><GraphExplorer /></StrictMode>);
    await waitFor(() => expect(previous[3].aborted).toBe(true));
    await act(async () => { release(); await pending; });

    expect(await screen.findByText('Synthetic Demo · Current graph')).toBeVisible();
    expect(screen.queryByText('Synthetic CAO · Current graph')).not.toBeInTheDocument();
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it.each(['session change', 'unmount'])('aborts outstanding graph reads after %s', async action => {
    serveReads();
    const reads = graphRead.getMockImplementation()!;
    let release!: () => void;
    const pending = new Promise<void>(resolve => { release = resolve; });
    let hold = true;
    graphRead.mockImplementation(async (workspace, route, params) => {
      if (hold && (route === '/graph/overview' || route === '/ontology')) await pending;
      return reads(workspace, route, params);
    });
    const view = render(<StrictMode><GraphExplorer /></StrictMode>);
    await waitFor(() => expect(graphRead.mock.calls.some(([, path]) => path === '/ontology')).toBe(true));
    const signals = graphRead.mock.calls.map(([, , , signal]) => signal as AbortSignal);
    expect(signals.every(signal => !signal.aborted)).toBe(true);

    hold = false;
    if (action === 'session change') fireEvent(window, new Event(AUTH_SESSION_EVENT));
    else view.unmount();
    await waitFor(() => expect(signals.every(signal => signal.aborted)).toBe(true));
    await act(async () => { release(); await pending; });

    if (action === 'session change') expect(await screen.findByTestId('graph-canvas')).toBeVisible();
    else expect(screen.queryByTestId('graph-canvas')).not.toBeInTheDocument();
  });

  it('searches globally, pages results and opens a neighborhood', async () => {
    serveReads();
    render(<GraphExplorer />);
    const search = await screen.findByRole('searchbox', { name: 'Search all entities' });
    fireEvent.change(search, { target: { value: 'server' } });
    await screen.findByRole('button', { name: 'Synthetic CAO result · Host' });
    expect(screen.getByText('122 matching entities')).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Next results' }));
    fireEvent.click(await screen.findByRole('button', { name: /Page two host/ }));
    await waitFor(() => expect(graphRead.mock.calls.some(([, route, query]) =>
      route === '/graph/neighborhood' && query.entity === common.id)).toBe(true));
    expect(graphRead.mock.calls.some(([workspace, route, params]) =>
      workspace === 'cao' && route === '/entities' && params.q === 'server' && params.offset === 20)).toBe(true);
    expect(await screen.findByRole('heading', { name: 'Synthetic CAO host' })).toBeVisible();
  });

  it('shows blocked relationships and opens only the authorized violation proof', async () => {
    serveReads();
    const reads = graphRead.getMockImplementation()!;
    graphRead.mockImplementation(async (workspace, route, params) => {
      if (route === '/graph/overview') return {
        nodes: [{ ...common, name: 'Source host' }, { ...common, id: 'node-2', name: 'Target host' }],
        edges: [{ id: 'violation-1', source: common.id, target: 'node-2', predicate: 'observed_on',
          label: 'Observed on', blocked: true, contested: true, derived: true }],
        total_nodes: 2, total_edges: 1,
      };
      if (route === '/violations/violation-1/proof') return { steps: null };
      return reads(workspace, route, params);
    });
    render(<GraphExplorer />);
    fireEvent.click(await screen.findByText('Visible relationships'));
    fireEvent.click(screen.getByRole('button', { name: 'Observed on · Blocked' }));
    expect(screen.getByRole('region', { name: 'Selected relationship' })).toHaveTextContent('Source host → Target host');
    expect(await screen.findByText('No proof is available.')).toBeVisible();
    expect(graphRead.mock.calls.filter(([, route]) => route.endsWith('/proof')).map(([, route]) => route))
      .toEqual(['/violations/violation-1/proof']);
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

    expect(screen.getByLabelText('Valid time')).not.toBeVisible();
    fireEvent.click(screen.getByText('Graph timeline'));
    expect(screen.getByLabelText('Valid time')).toBeVisible();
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

  it('discards prior graph requests and selected data when the same KB changes binding', async () => {
    serveReads();
    const reads = graphRead.getMockImplementation()!;
    let active = 'initial';
    graphRead.mockImplementation(async (workspace, route, params, _signal, generation) => {
      if (route === '/binding') return { ...await reads(workspace, route, params), binding_generation: active };
      if (active !== generation) throw new ApiError('changed', 409, '{"detail":{"code":"binding_changed"}}');
      return reads(workspace, route, params);
    });
    render(<GraphExplorer />);
    fireEvent.change(await screen.findByRole('searchbox'), { target: { value: 'server' } });
    await screen.findByRole('button', { name: /Synthetic CAO result/ });
    const previous = graphRead.mock.calls.find(([, route]) => route === '/graph/overview');
    active = 'updated';
    fireEvent.click(screen.getByRole('button', { name: 'Refresh graph' }));
    await waitFor(() => expect(graphRead.mock.calls.some(([, route, , , generation]) =>
      route === '/graph/overview' && generation === 'updated')).toBe(true));
    expect(await screen.findByRole('searchbox')).toHaveValue('');
    expect(screen.queryByText(/Synthetic CAO result/)).not.toBeInTheDocument();
    expect(previous?.[3].aborted).toBe(true);
  });

  it.each([401, 403, 404])('handles an inspector HTTP %i according to its scope', async status => {
    serveReads();
    const reads = graphRead.getMockImplementation()!;
    graphRead.mockImplementation(async (workspace, route, params) => {
      if (route.startsWith('/entities/')) throw new ApiError('resource', status, '{}');
      return reads(workspace, route, params);
    });
    render(<GraphExplorer />);
    fireEvent.change(await screen.findByRole('searchbox'), { target: { value: 'server' } });
    fireEvent.click(await screen.findByRole('button', { name: /Synthetic CAO result/ }));
    await screen.findByRole('alert');
    if (status === 404) expect(screen.getByTestId('graph-canvas')).toBeVisible();
    else expect(screen.queryByTestId('graph-canvas')).not.toBeInTheDocument();
  });

  it('clears loaded graph results on a new SOC session even in the same workspace', async () => {
    serveReads();
    render(<GraphExplorer />);
    fireEvent.change(await screen.findByRole('searchbox'), { target: { value: 'before' } });
    await screen.findByRole('button', { name: /Synthetic CAO result/ });
    fireEvent(window, new Event(AUTH_SESSION_EVENT));
    expect(await screen.findByRole('searchbox')).toHaveValue('');
    expect(screen.queryByText(/Synthetic CAO result/)).not.toBeInTheDocument();
  });

  it.each(['current', 'Valid time', 'Knowledge time', 'host'])('handles independent same-name entities in %s', async mode => {
    serveReads();
    const reads = graphRead.getMockImplementation()!;
    const node = { ...common, name: '192.0.2.1', type_key: mode === 'host' ? 'host' : 'ip_address' };
    graphRead.mockImplementation(async (workspace, route, params) => {
      if (route.startsWith('/entities/')) return {
        entity: { ...node, id: route.split('/').pop() }, names: [], facts: [], derived: [], blocked: [],
        same_name: mode === 'host' ? [{ ...node, id: 'peer-2' }] : [node, { ...node, id: 'peer-2' }, { ...node, id: 'peer-2' }],
      };
      if (route === '/graph/neighborhood') return {
        nodes: [{ ...node, id: params.entity }], edges: [], total_nodes: 1, total_edges: 0,
      };
      return reads(workspace, route, params);
    });
    render(<GraphExplorer />);
    const date = '2026-12-01T10:00';
    if (mode.endsWith('time')) {
      fireEvent.click(await screen.findByText('Graph timeline'));
      fireEvent.change(screen.getByLabelText(mode), { target: { value: date } });
      fireEvent.click(screen.getByRole('button', { name: 'Apply time' }));
      await screen.findByText('Synthetic CAO · Historical snapshot');
    }
    fireEvent.click(await screen.findByText('Visible entities'));
    fireEvent.click(await screen.findByRole('button', { name: /Synthetic CAO host/ }));
    await screen.findByRole('heading', { name: node.name });
    if (mode === 'Valid time' || mode === 'host') {
      expect(screen.queryByText('Related IP Observations')).toBeNull();
      if (mode === 'host') expect(screen.getByText('Other entities with this name')).toBeInTheDocument();
      return;
    }
    expect(screen.getByText('Matching IP values do not necessarily represent the same network identity.')).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: /Explore observation A/ }));
    await waitFor(() => expect(graphRead.mock.calls.some(([, route, params]) =>
      route === '/graph/neighborhood' && params.entity === 'peer-2' &&
      params.as_of === (mode === 'Knowledge time' ? new Date(date).toISOString() : undefined))).toBe(true));
  });

  it('filters locally from the keyboard-accessible legend and resets an empty view', async () => {
    serveReads();
    const reads = graphRead.getMockImplementation()!;
    graphRead.mockImplementation(async (workspace, route, params) => route === '/ontology'
      ? { entity_types: [{ id: 'custom', key: 'custom', label: 'Custom' }], relation_types: [] }
      : reads(workspace, route, params));
    render(<GraphExplorer />);
    fireEvent.click(await screen.findByText('Graph legend'));
    const custom = await screen.findByRole('button', { name: 'Custom · 0 visible' });
    expect(custom.tabIndex).toBe(0);
    fireEvent.click(custom);
    expect(await screen.findByText('No nodes match this view.')).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Reset filters' }));
    expect(screen.getByTestId('graph-canvas')).toBeInTheDocument();
    expect(graphRead.mock.calls.filter(([, path]) => path === '/graph/overview')).toHaveLength(1);
  });

  it('keeps graph access when proof is disabled', async () => {
    serveReads();
    const reads = graphRead.getMockImplementation()!;
    graphRead.mockImplementation(async (workspace, route, params) => {
      if (route === '/graph/overview') return {
        nodes: [{ ...common, name: 'Host' }], edges: [{ id: 'derived', source: common.id, target: common.id,
          label: 'Derived loop', derived: true }], total_nodes: 1, total_edges: 1,
      };
      if (route.endsWith('/proof')) throw new ApiError('resource', 403, '{"detail":{"code":"graph_proofs_disabled"}}');
      return reads(workspace, route, params);
    });
    render(<GraphExplorer />);
    fireEvent.click(await screen.findByText('Visible relationships'));
    fireEvent.click(await screen.findByRole('button', { name: /Derived loop/ }));
    expect(await screen.findByText('Evidence and proof are disabled for this deployment.')).toBeVisible();
    expect(screen.getByTestId('graph-canvas')).toBeInTheDocument();
  });

  it('cancels a pending search when cleared and recovers from a search error', async () => {
    serveReads();
    const reads = graphRead.getMockImplementation()!;
    graphRead.mockImplementation(async (workspace, route, params) => {
      if (route !== '/entities') return reads(workspace, route, params);
      if (params.q === 'slow') return new Promise(() => {});
      throw new Error('synthetic failure');
    });
    render(<GraphExplorer />);
    const search = await screen.findByRole('searchbox');
    fireEvent.change(search, { target: { value: 'slow' } });
    await screen.findByText('Searching…');
    const signal = graphRead.mock.calls.find(([, route]) => route === '/entities')![3];
    fireEvent.change(search, { target: { value: '' } });
    await waitFor(() => expect(signal.aborted).toBe(true));
    fireEvent.change(search, { target: { value: 'fail' } });
    expect(await screen.findByRole('alert')).toHaveTextContent('Try again');
    fireEvent.change(search, { target: { value: '' } });
    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
    expect(screen.getByTestId('graph-canvas')).toBeVisible();
  });
});
