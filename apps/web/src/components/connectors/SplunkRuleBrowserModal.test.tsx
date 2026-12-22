import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import type { Connector, SplunkRuleContext } from '@/lib/api';

const state = vi.hoisted(() => ({
  fetcher: null as null | (() => Promise<SplunkRuleContext[]>),
  rules: [] as SplunkRuleContext[],
  splunkRules: vi.fn<() => Promise<SplunkRuleContext[]>>(),
}));

vi.mock('swr', () => ({
  default: vi.fn((_key: string | null, fetcher: () => Promise<SplunkRuleContext[]>) => {
    state.fetcher = fetcher;
    return {
      data: state.rules,
      error: null,
      isLoading: false,
      mutate: vi.fn(),
    };
  }),
}));

vi.mock('@/lib/api', () => ({
  connectorsApi: { splunkRules: state.splunkRules },
}));

import { SplunkRuleBrowserModal } from './SplunkRuleBrowserModal';

const connector: Connector = {
  id: '00000000-0000-4000-8000-000000000001',
  name: 'Splunk production',
  type: 'splunk',
  status: 'active',
};

function rule(overrides: Partial<SplunkRuleContext>): SplunkRuleContext {
  return {
    rule_key: 'rule',
    rule_name: 'Rule',
    spl: 'search index=notable',
    title_template: null,
    description_template: null,
    description: null,
    is_enabled: true,
    cron_schedule: '*/5 * * * *',
    dispatch_earliest: '-5m',
    dispatch_latest: 'now',
    macro_definitions: [],
    refreshed_at: '2026-12-11T10:00:00Z',
    updated_at: '2026-12-11T10:00:00Z',
    ...overrides,
  };
}

describe('SplunkRuleBrowserModal', () => {
  beforeEach(() => {
    state.fetcher = null;
    state.rules = [
      rule({ rule_key: 'enabled-rule', rule_name: 'Enabled Rule' }),
      rule({
        rule_key: 'disabled-rule',
        rule_name: 'Disabled Rule',
        is_enabled: false,
        cron_schedule: '0 * * * *',
      }),
    ];
    state.splunkRules.mockReset();
  });

  it('loads persisted rows and filters by name and enabled status', async () => {
    render(
      <SplunkRuleBrowserModal
        connector={connector}
        open
        onClose={vi.fn()}
      />,
    );

    expect(screen.getByText('2 persisted rules')).toBeInTheDocument();
    expect(screen.getByText('1 enabled')).toBeInTheDocument();
    expect(screen.getByText('1 disabled')).toBeInTheDocument();

    await state.fetcher?.();
    expect(state.splunkRules).toHaveBeenCalledWith(connector.id);
    expect(screen.getByTestId('splunk-rule-list')).toHaveClass('divide-[#374151]/45');

    const searchInput = screen.getByPlaceholderText(
      'Search rule name, SPL, or schedule',
    );
    fireEvent.change(searchInput, { target: { value: 'Disabled Rule' } });
    expect(screen.getByText('Disabled Rule')).toBeInTheDocument();
    expect(screen.queryByText('Enabled Rule')).not.toBeInTheDocument();

    fireEvent.change(searchInput, { target: { value: '' } });
    fireEvent.click(screen.getByRole('button', { name: 'Enabled' }));
    expect(screen.getByText('Enabled Rule')).toBeInTheDocument();
    expect(screen.queryByText('Disabled Rule')).not.toBeInTheDocument();
  });
});
