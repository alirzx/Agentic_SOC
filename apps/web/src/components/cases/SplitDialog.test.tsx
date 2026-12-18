import { fireEvent, render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const splitMock = vi.hoisted(() => vi.fn(async () => ({ parent_case_id: 'case-1' })));
const proposal = vi.hoisted(() => ({
  schema_version: 'aisoc.case-split-proposal.v1',
  case_id: 'case-1',
  membership_revision: 'sha256:abc',
  engine: { name: 'aisoc.case-split-local', version: 1, tkg_available: false },
  groups: [
    {
      group_id: 'g1',
      alert_ids: ['a1', 'a2'],
      label: 'PowerShell @ dc1',
      alert_count: 2,
      severity: 'high',
      host: 'dc1',
      rule_name: 'PowerShell',
      time_first: '2026-12-05T10:00:00Z',
      time_last: '2026-12-05T10:05:00Z',
      mitre_techniques: ['T1059'],
    },
    {
      group_id: 'g2',
      alert_ids: ['a3', 'a4'],
      label: 'Kerberos @ dc2',
      alert_count: 2,
      severity: 'medium',
      host: 'dc2',
      rule_name: 'Kerberos',
      time_first: '2026-12-05T10:10:00Z',
      time_last: '2026-12-05T10:15:00Z',
      mitre_techniques: ['T1558'],
    },
  ],
  unassigned_alert_ids: [],
  data_quality: {
    evidence_mode: 'local',
    alerts_total: 4,
    alerts_sampled: 4,
    alerts_missing: 0,
  },
  review_required: true as const,
}));

vi.mock('swr', () => ({
  __esModule: true,
  default: () => ({ data: proposal, error: undefined, isLoading: false }),
}));

vi.mock('@/lib/caseMerge', () => ({
  caseMergeApi: { split: splitMock },
}));

vi.mock('react-hot-toast', () => ({
  __esModule: true,
  default: Object.assign(vi.fn(), {
    success: vi.fn(),
    error: vi.fn(),
    loading: vi.fn(() => 'toast-id'),
  }),
}));

import { SplitDialog } from './SplitDialog';

describe('SplitDialog', () => {
  beforeEach(() => {
    splitMock.mockClear();
  });

  it('blocks a split that would empty the parent case', () => {
    render(<SplitDialog caseId="case-1" onClose={vi.fn()} onApplied={vi.fn()} />);

    fireEvent.click(screen.getByLabelText(/Kerberos @ dc2/));
    expect(screen.getByText(/At least one alert must remain/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Create 2 child cases/ })).toBeDisabled();
  });

  it('passes the membership revision and audit reason to the split endpoint', async () => {
    const onApplied = vi.fn();
    render(<SplitDialog caseId="case-1" onClose={vi.fn()} onApplied={onApplied} />);

    fireEvent.change(screen.getByLabelText('Audit reason'), {
      target: { value: 'Two distinct command paths' },
    });
    fireEvent.click(screen.getByRole('button', { name: /Create 1 child case/ }));

    await vi.waitFor(() => expect(splitMock).toHaveBeenCalledTimes(1));
    expect(splitMock).toHaveBeenCalledWith('case-1', expect.objectContaining({
      expected_parent_alerts: 4,
      expected_parent_revision: 'sha256:abc',
      reason: 'Two distinct command paths',
      allow_singleton: false,
    }));
    expect(onApplied).toHaveBeenCalledTimes(1);
  });
});
