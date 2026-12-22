import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import type { Connector } from '@/lib/api';
import { ConnectorInstanceList } from './ConnectorInstanceList';

function connector(overrides: Partial<Connector>): Connector {
  return {
    id: '00000000-0000-4000-8000-000000000001',
    name: 'Security connector',
    type: 'crowdstrike',
    status: 'active',
    ...overrides,
  };
}

describe('ConnectorInstanceList Splunk rule action', () => {
  it('shows the rule browser action only for Splunk connectors', () => {
    const onViewRules = vi.fn();

    render(
      <ConnectorInstanceList
        connectors={[
          connector({ name: 'Splunk production', type: 'splunk' }),
          connector({
            id: '00000000-0000-4000-8000-000000000002',
            name: 'EDR production',
            type: 'crowdstrike',
          }),
        ]}
        onTest={vi.fn()}
        onAdd={vi.fn()}
        onViewRules={onViewRules}
      />,
    );

    const action = screen.getByRole('button', {
      name: 'View persisted Splunk rules for Splunk production',
    });
    expect(
      screen.queryByRole('button', {
        name: 'View persisted Splunk rules for EDR production',
      }),
    ).not.toBeInTheDocument();

    fireEvent.click(action);
    expect(onViewRules).toHaveBeenCalledWith(
      expect.objectContaining({ name: 'Splunk production', type: 'splunk' }),
    );
  });
});
