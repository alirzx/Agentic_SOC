import { beforeEach, describe, expect, it, vi } from 'vitest';
import { render } from '@testing-library/react';

const mockState = vi.hoisted(() => ({
  swrOptions: {} as Record<string, Record<string, unknown>>,
  listMutate: vi.fn(),
  healthMutate: vi.fn(),
}));

vi.mock('swr', () => ({
  default: vi.fn((key: string, _fetcher: unknown, options?: Record<string, unknown>) => {
    mockState.swrOptions[key] = options ?? {};

    if (key === 'connectors') {
      return {
        data: {
          connectors: [
            {
              id: '00000000-0000-4000-8000-000000000001',
              name: 'Splunk SIEM',
              type: 'splunk',
              status: 'active',
              alertCount: 1781,
              lastSync: '2026-12-02T16:20:00Z',
            },
          ],
          total: 1,
        },
        error: null,
        isLoading: false,
        mutate: mockState.listMutate,
      };
    }

    if (key === 'connectors:health') {
      return {
        data: {
          total: 1,
          healthy: 1,
          unhealthy: 0,
          unknown: 0,
          drifted: 0,
          driftedRecently: 0,
          totalEventsIngested: 1781,
          totalEventsDropped: 0,
          totalErrorCount: 0,
          totalFusionPersistFailed: 0,
        },
        error: null,
        isLoading: false,
        mutate: mockState.healthMutate,
      };
    }

    throw new Error(`Unexpected SWR key: ${String(key)}`);
  }),
}));

vi.mock('@/lib/api', () => ({
  connectorsApi: {
    list: vi.fn(),
    health: vi.fn(),
    test: vi.fn(),
    pollNow: vi.fn(),
    resetFailureCounters: vi.fn(),
    delete: vi.fn(),
  },
}));

vi.mock('./AddConnectorModal', () => ({
  AddConnectorModal: () => null,
}));

vi.mock('./ConnectorInstanceList', () => ({
  ConnectorInstanceList: () => <div data-testid="connector-list" />,
}));

vi.mock('./InboxTokensPanel', () => ({
  InboxTokensPanel: () => null,
}));

vi.mock('./SplunkRuleBrowserModal', () => ({
  SplunkRuleBrowserModal: () => null,
}));

import { ConnectorsView } from './ConnectorsView';

describe('ConnectorsView stable polling', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockState.swrOptions = {};
  });

  it('matches the existing 60-second health polling cadence for list and health', () => {
    render(<ConnectorsView />);

    expect(mockState.swrOptions.connectors).toEqual(
      expect.objectContaining({
        revalidateOnFocus: false,
        refreshInterval: 60_000,
      }),
    );
    expect(mockState.swrOptions['connectors:health']).toEqual(
      expect.objectContaining({
        revalidateOnFocus: false,
        refreshInterval: 60_000,
      }),
    );
  });
});
