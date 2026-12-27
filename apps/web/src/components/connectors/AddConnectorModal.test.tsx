import { describe, expect, it } from 'vitest';

import { buildEditValues, shouldFetchSplunkQueryDefault } from './AddConnectorModal';
import type { Connector, ConnectorSchemaField } from '@/lib/api';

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

const splunkFields: ConnectorSchemaField[] = [
  { name: 'base_url', type: 'string', label: 'Splunk URL', auth: true },
  { name: 'token', type: 'secret', label: 'Token' },
  { name: 'username', type: 'string', label: 'Username', auth: true },
  { name: 'password', type: 'secret', label: 'Password' },
  { name: 'custom_search', type: 'textarea', label: 'Custom SPL', default: 'search index=notable' },
];

describe('Configure form prefill', () => {
  it('shows saved Splunk URL, username, and Custom SPL, and leaves secrets blank', () => {
    const connector = {
      id: 'c1',
      name: 'Splunk SIEM CAO',
      type: 'splunk',
      status: 'active',
      config: { custom_search: 'search index=agentic*' },
      authPublic: {
        base_url: 'https://192.168.0.10:8089',
        username: 'admin',
      },
    } as Connector;

    expect(buildEditValues(splunkFields, connector)).toEqual({
      base_url: 'https://192.168.0.10:8089',
      token: '',
      username: 'admin',
      password: '',
      custom_search: 'search index=agentic*',
    });
  });
});
