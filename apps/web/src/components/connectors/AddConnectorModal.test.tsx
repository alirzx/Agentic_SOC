import { describe, expect, it } from 'vitest';

import { shouldFetchSplunkQueryDefault } from './AddConnectorModal';

describe('Splunk query-mode form hydration', () => {
  it('does not refetch saved custom_search during initial edit-mode hydration', () => {
    expect(shouldFetchSplunkQueryDefault(true, false, 'simple')).toBe(false);
  });

  it('refetches canonical SPL after the operator changes mode', () => {
    expect(shouldFetchSplunkQueryDefault(true, true, 'simple')).toBe(true);
    expect(shouldFetchSplunkQueryDefault(true, true, 'full')).toBe(false);
  });

  it('does not apply mode fetching to non-Splunk connectors', () => {
    expect(shouldFetchSplunkQueryDefault(false, true, 'simple')).toBe(false);
  });
});
