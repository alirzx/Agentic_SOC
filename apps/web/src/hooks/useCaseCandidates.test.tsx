import { renderHook } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const swrMock = vi.fn((_key: unknown, _fetcher?: unknown, _options?: unknown) => ({
  data: undefined,
  error: undefined,
  isLoading: false,
  mutate: vi.fn(),
}));

vi.mock('swr', () => ({
  default: (key: unknown, fetcher?: unknown, options?: unknown) =>
    swrMock(key, fetcher, options),
}));

import { useCaseCorrelation } from './useCaseCandidates';

describe('useCaseCorrelation', () => {
  beforeEach(() => {
    swrMock.mockClear();
  });

  it('uses one Case payload key without a graph-projection query parameter', () => {
    renderHook(() =>
      useCaseCorrelation(
        '64bb8195-bf15-4508-8e76-d71f75b82e31',
        { excluded_alert_ids: ['alert-1'], filters: [] }
      )
    );

    expect(swrMock).toHaveBeenCalled();
    const key = swrMock.mock.calls[0]?.[0];
    expect(key).toBe(
      '/api/v1/cases/64bb8195-bf15-4508-8e76-d71f75b82e31/correlation?exclude=alert-1'
    );
    expect(String(key)).not.toContain('observations=');
  });
});
