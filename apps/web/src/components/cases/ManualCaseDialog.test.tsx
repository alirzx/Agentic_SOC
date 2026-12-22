import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SWRConfig } from 'swr';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const apiMocks = vi.hoisted(() => ({
  list: vi.fn(),
  create: vi.fn(),
}));

vi.mock('@/lib/api', () => ({
  alertsApi: { list: apiMocks.list },
  casesApi: { create: apiMocks.create },
}));

vi.mock('react-hot-toast', () => ({
  __esModule: true,
  default: Object.assign(vi.fn(), {
    success: vi.fn(),
    error: vi.fn(),
  }),
}));

import { ManualCaseDialog } from '@/components/cases/ManualCaseDialog';

const alerts = [
  {
    id: 'alert-1',
    title: 'Suspicious PowerShell on workstation',
    severity: 'critical',
    status: 'new',
    source: 'Endpoint',
    connectorId: 'connector-1',
    connectorName: 'Splunk SIEM',
    ruleName: 'ESCU - Rule A',
    ruleTitle: 'PowerShell launched from an unusual parent process',
    disposition: 'true_positive',
    createdAt: '2026-12-14T08:00:00Z',
    mitreAttack: [{ tactic: 'Execution', technique: 'PowerShell', techniqueId: 'T1059.001' }],
  },
  {
    id: 'alert-2',
    title: 'Rare service account login',
    severity: 'high',
    status: 'new',
    source: 'Identity',
    connectorId: 'connector-1',
    connectorName: 'Splunk SIEM',
    ruleName: 'ESCU - Rule B',
    ruleTitle: 'A rare service account authenticated outside its baseline',
    createdAt: '2026-12-14T08:05:00Z',
    mitreAttack: [{ tactic: 'Credential Access', technique: 'Valid Accounts', techniqueId: 'T1078' }],
  },
];

describe('ManualCaseDialog', () => {
  it('shows triage disposition badges for each uncased alert', async () => {
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <ManualCaseDialog open onClose={vi.fn()} onCreated={vi.fn()} />
      </SWRConfig>,
    );

    expect(await screen.findByText('true positive')).toBeInTheDocument();
    expect(screen.getAllByText('Triage waiting').length).toBeGreaterThan(0);
    const ruleLinks = screen.getAllByTitle('Open alert in a new tab');
    expect(ruleLinks.length).toBeGreaterThan(0);
    expect(ruleLinks[0]).not.toHaveTextContent('Open alert');
    expect(ruleLinks[0].parentElement).toHaveTextContent(alerts[0].ruleTitle);
    expect(ruleLinks[0]).toHaveAttribute('href', `/alerts/${alerts[0].id}`);
  });

  beforeEach(() => {
    apiMocks.list.mockReset();
    apiMocks.create.mockReset();
    apiMocks.list.mockResolvedValue({
      alerts,
      total: 2,
      page: 1,
      pageSize: 500,
      facets: {
        ruleNames: [
          { value: 'ESCU - Rule A', label: 'ESCU - Rule A', count: 7 },
          { value: 'ESCU - Rule B', label: 'ESCU - Rule B', count: 3 },
        ],
        connectors: [
          { value: 'connector-1', label: 'Splunk SIEM', count: 10 },
        ],
      },
    });
    apiMocks.create.mockResolvedValue({
      id: 'case-1',
      caseNumber: 'INC-900',
      title: 'Manual investigation',
      severity: 'critical',
      status: 'open',
      alertIds: ['alert-1', 'alert-2'],
      createdAt: '2026-12-14T09:00:00Z',
      updatedAt: '2026-12-14T09:00:00Z',
    });
  });

  it('creates a manual case from selected uncased alerts', async () => {
    const user = userEvent.setup();
    const onCreated = vi.fn();
    const onClose = vi.fn();
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <ManualCaseDialog
          open
          onClose={onClose}
          onCreated={onCreated}
        />
      </SWRConfig>,
    );

    expect(await screen.findByText(alerts[0].title)).toBeInTheDocument();
    expect(apiMocks.list).toHaveBeenCalledWith(
      expect.objectContaining({
        case_state: 'uncased',
        include_facets: true,
        pageSize: 500,
      }),
    );
    expect(screen.getByText('PowerShell launched from an unusual parent process')).toBeInTheDocument();
    expect(screen.queryByText('Endpoint')).not.toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'Filter rule ESCU - Rule A (7)' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create case (0 alerts)' })).toBeDisabled();

    await user.click(screen.getByRole('checkbox', { name: 'Filter rule ESCU - Rule A (7)' }));
    expect(apiMocks.list).toHaveBeenLastCalledWith(
      expect.objectContaining({ rule_names: ['ESCU - Rule A'] }),
    );
    await user.selectOptions(screen.getByLabelText('Filter connector'), 'connector-1');
    await user.selectOptions(screen.getByLabelText('Filter triage status'), 'true_positive');
    await waitFor(() => {
      expect(apiMocks.list).toHaveBeenLastCalledWith(
        expect.objectContaining({
          rule_names: ['ESCU - Rule A'],
          connector_ids: ['connector-1'],
          disposition: 'true_positive',
        }),
      );
    });

    await user.click(screen.getByRole('checkbox', { name: `Select ${alerts[0].title}` }));
    await user.click(screen.getByRole('checkbox', { name: `Select ${alerts[1].title}` }));
    expect(screen.getByRole('button', { name: 'Create case (2 alerts)' })).toBeInTheDocument();
    await user.type(screen.getByLabelText('Case title'), 'Manual investigation');
    await user.click(screen.getByRole('button', { name: 'Create case (2 alerts)' }));

    await waitFor(() => {
      expect(apiMocks.create).toHaveBeenCalledWith({
        title: 'Manual investigation',
        description: undefined,
        severity: 'critical',
        alertIds: ['alert-1', 'alert-2'],
        mitre: ['T1059.001', 'T1078'],
      });
    });
    expect(onCreated).toHaveBeenCalledTimes(1);
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it('uses a rules table and has no selected-alert or rules internal scroll', () => {
    const source = readFileSync(resolve(process.cwd(), 'src/components/cases/ManualCaseDialog.tsx'), 'utf8');

    expect(source).toContain('lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]');
    expect(source).toContain('grid-cols-[minmax(0,1.45fr)_minmax(0,0.55fr)]');
    expect(source).toContain('rows={4}');
    expect(source).toContain('grid-cols-[minmax(0,1fr)_48px_72px_52px]');
    expect(source).toContain('selectedByRule');
    expect(source).toContain('Selected');
    expect(source).toContain('Rule');
    expect(source).toContain('Alerts');
    expect(source).not.toContain('>Selected alerts<');
    expect(source).not.toContain('max-h-[24vh]');
    expect(source).not.toContain('mt-2 max-h-36 space-y-1 overflow-y-auto');
  });

  it('shows selected alert counts by rule in the Rules table', async () => {
    const user = userEvent.setup();
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <ManualCaseDialog open onClose={vi.fn()} onCreated={vi.fn()} />
      </SWRConfig>,
    );

    await screen.findByText(alerts[0].title);
    await user.click(screen.getByRole('checkbox', { name: `Select ${alerts[0].title}` }));

    expect(screen.getByLabelText('1 selected for ESCU - Rule A')).toBeInTheDocument();
  });

  it('selects and clears all visible alerts', async () => {
    const user = userEvent.setup();
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <ManualCaseDialog open onClose={vi.fn()} onCreated={vi.fn()} />
      </SWRConfig>,
    );

    await screen.findByText(alerts[0].title);
    const panel = screen.getByRole('dialog').firstElementChild as HTMLElement;
    expect(panel).toHaveClass('w-[calc(100vw-32px)]');
    expect(panel).toHaveClass('max-w-[1600px]');
    expect(panel).toHaveClass('max-h-[92vh]');

    const leftTitle = screen.getByLabelText('Case title');
    const grid = leftTitle.closest('section')?.parentElement;
    expect(grid).toHaveClass('lg:grid-cols-[minmax(0,1fr)_minmax(0,2fr)]');

    await user.click(screen.getByRole('button', { name: 'Select all visible alerts' }));
    expect(screen.getByText('2 alerts selected')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Clear all alert selections' }));
    expect(screen.getByText('0 alerts selected')).toBeInTheDocument();
  });

  it('keeps the dialog open and explains an ownership race', async () => {
    const user = userEvent.setup();
    apiMocks.create.mockRejectedValue(new Error('selected alert ownership changed'));
    render(
      <SWRConfig value={{ provider: () => new Map(), dedupingInterval: 0 }}>
        <ManualCaseDialog
          open
          onClose={vi.fn()}
          onCreated={vi.fn()}
        />
      </SWRConfig>,
    );

    await screen.findByText(alerts[0].title);
    await user.click(screen.getByRole('checkbox', { name: `Select ${alerts[0].title}` }));
    await user.type(screen.getByLabelText('Case title'), 'Manual investigation');
    await user.click(screen.getByRole('button', { name: 'Create case (1 alert)' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('selected alert ownership changed');
  });
});
