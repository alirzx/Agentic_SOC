'use client';

import userEvent from '@testing-library/user-event';
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { AlertFilterFacets } from '@/lib/api';
import { AlertsFilterBar } from './AlertsFilterBar';

const facets: AlertFilterFacets = {
  total: 0,
  stage: [{ value: 'legacy_stage', label: 'Legacy stage', count: 2 }],
  status: [],
  severity: [],
  disposition: [],
  confidence: [],
  resolved_by: [],
  rules: [],
  tactics: [],
  techniques: [],
  hosts: [],
  users: [],
  cases: [],
  case: {},
  duplicates: {},
};

describe('AlertsFilterBar stage options', () => {
  it('shows every canonical stage and retains additional facet values', async () => {
    const user = userEvent.setup();
    render(
      <AlertsFilterBar
        filters={{}}
        facets={facets}
        onChange={vi.fn()}
      />,
    );

    await user.click(screen.getByRole('button', { name: /^Stage$/ }));

    for (const stage of [
      'Ingested',
      'Triaged',
      'Suppressed',
      'Alert occurrence',
      'Investigating',
      'Cased',
      'Ready for Jira',
      'Jira pushed',
      'Legacy Stage',
    ]) {
      expect(screen.getByRole('button', { name: new RegExp(stage, 'i') })).toBeInTheDocument();
    }
  });
});
