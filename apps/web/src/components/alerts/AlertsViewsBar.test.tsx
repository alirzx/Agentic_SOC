'use client';

import userEvent from '@testing-library/user-event';
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { AlertsViewsBar } from './AlertsViewsBar';

vi.mock('swr', () => ({
  default: () => ({ data: [] }),
}));

describe('AlertsViewsBar system view selection', () => {
  it('clears the active system view when its chip is clicked again', async () => {
    const user = userEvent.setup();
    const onClearSystemView = vi.fn();
    const onSelectView = vi.fn();

    render(
      <AlertsViewsBar
        activeViewId="needs_attention"
        counts={{ needs_attention: 12 }}
        filters={{}}
        onClearSystemView={onClearSystemView}
        onSelectView={onSelectView}
        onApplyFilters={vi.fn()}
      />,
    );

    await user.click(screen.getByRole('button', { name: /^Needs attention:/ }));

    expect(onClearSystemView).toHaveBeenCalledOnce();
    expect(onSelectView).not.toHaveBeenCalled();
  });

  it('switches to another system view when a different chip is clicked', async () => {
    const user = userEvent.setup();
    const onClearSystemView = vi.fn();
    const onSelectView = vi.fn();

    render(
      <AlertsViewsBar
        activeViewId="needs_attention"
        counts={{ needs_attention: 12, risk_signals: 3 }}
        filters={{}}
        onClearSystemView={onClearSystemView}
        onSelectView={onSelectView}
        onApplyFilters={vi.fn()}
      />,
    );

    await user.click(screen.getByRole('button', { name: /Risk signals/ }));

    expect(onSelectView).toHaveBeenCalledWith(
      expect.objectContaining({ id: 'risk_signals' }),
    );
    expect(onClearSystemView).not.toHaveBeenCalled();
  });

  it('clears an active Audit view when its chip is clicked again', async () => {
    const user = userEvent.setup();
    const onClearSystemView = vi.fn();

    render(
      <AlertsViewsBar
        activeViewId="ai_closed_review"
        counts={{ ai_closed_review: 5 }}
        filters={{}}
        onClearSystemView={onClearSystemView}
        onSelectView={vi.fn()}
        onApplyFilters={vi.fn()}
      />,
    );

    await user.click(screen.getByRole('button', { name: /^AI-closed, not high confidence:/ }));

    expect(onClearSystemView).toHaveBeenCalledOnce();
  });
});
