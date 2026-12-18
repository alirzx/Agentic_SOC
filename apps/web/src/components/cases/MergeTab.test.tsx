import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

const assessmentState = vi.hoisted(() => ({ job: undefined as Record<string, unknown> | undefined }));

const candidates = vi.hoisted(() => ({
  items: [
    {
      candidate_id: 'merge:left:right',
      pair_id: 'left:right',
      action: 'merge',
      left: {
        id: '8d143afc-0000-0000-0000-000000000001',
        case_number: 'CASE-1042',
        title: 'Credential theft followed by C2 beacon',
        severity: 'high',
        status: 'investigating',
        distinct_alerts: 14,
        alert_count: 14,
        occurrences: 28,
        time_first: '2026-12-05T09:00:00Z',
        time_last: '2026-12-05T10:15:00Z',
        membership_revision: 'sha256:left',
        rules: ['Suspicious LSASS access', 'C2 beacon'],
        techniques: ['T1003', 'T1071'],
      },
      right: {
        id: '6428f6ef-0000-0000-0000-000000000002',
        case_number: 'CASE-1051',
        title: 'Domain controller discovery burst',
        severity: 'medium',
        status: 'new',
        distinct_alerts: 238,
        alert_count: 238,
        occurrences: 238,
        time_first: '2026-12-05T09:40:00Z',
        time_last: '2026-12-05T10:30:00Z',
        membership_revision: 'sha256:right',
        rules: ['AD discovery'],
        techniques: ['T1018'],
      },
      score: {
        total: 68,
        components: { entity_overlap: 0.71, temporal_continuity: 1 },
      },
      verdict: 'hold',
      confidence: 0.68,
      rationale:
        'The cases share win-dc-44 and overlap in time. The rule and entity continuity supports one possible investigation.\n\nThe projected case count changes from 2 to 1. Analyst confirmation is still required.',
      rationale_source: 'template',
      rationale_meta: { fallback_reason: 'tkg_not_consulted' },
      score_changes: {
        projected: true,
        before: { case_count: 2, purity: 0.42, cohesion: 0.55 },
        after: { case_count: 1, purity: 0.61, cohesion: 0.68 },
        delta: { case_count: -1, purity: 0.19, cohesion: 0.13 },
      },
      shared_entities: [
        { kind: 'host', value: 'win-dc-44', alerts_left: 12, alerts_right: 91 },
      ],
      graph_links: [],
      conflicts: [],
      data_quality: { evidence_mode: 'local', tkg_available: false },
      review_required: true,
    },
  ],
  next_cursor: null,
}));

vi.mock('swr', () => ({
  __esModule: true,
  default: (key: unknown) => {
    if (Array.isArray(key) && key[0] === 'case-merge-candidates') {
      return {
        data: candidates,
        error: undefined,
        isLoading: false,
        mutate: vi.fn(async () => undefined),
      };
    }
    if (Array.isArray(key) && key[0] === 'case-merge-assessment') {
      return {
        data: assessmentState.job,
        error: undefined,
        isLoading: false,
        mutate: vi.fn(async () => undefined),
      };
    }
    return {
      data: undefined,
      error: undefined,
      isLoading: false,
      mutate: vi.fn(async () => undefined),
    };
  },
}));

vi.mock('@/lib/caseMerge', () => ({
  caseMergeApi: {
    candidates: vi.fn(),
    startAssessment: vi.fn(async () => ({
      job_id: 'job-1',
      state: 'queued',
      stage: 'precheck',
      left_case_id: '8d143afc-0000-0000-0000-000000000001',
      right_case_id: '6428f6ef-0000-0000-0000-000000000002',
      elapsed_ms: 0,
    })),
    assessmentJob: vi.fn(),
    merge: vi.fn(),
    dismiss: vi.fn(),
  },
}));

vi.mock('react-hot-toast', () => ({
  __esModule: true,
  default: Object.assign(vi.fn(), {
    success: vi.fn(),
    error: vi.fn(),
    loading: vi.fn(() => 'toast-id'),
  }),
}));

import { MergeTab } from './MergeTab';

describe('MergeTab candidate presentation', () => {
  it('shows source, target, and merged result status in confirmation', async () => {
    render(<MergeTab />);

    fireEvent.click(await screen.findByRole('button', { name: 'Merge' }));

    expect(screen.getByText(/Resulting status/i)).toBeInTheDocument();
    expect(screen.getByText(/Investigating/i)).toBeInTheDocument();
  });

  it('offers an opt-in closed-case filter', () => {
    render(<MergeTab />);

    const toggle = screen.getByRole('checkbox', { name: 'Include closed cases' });
    expect(toggle).not.toBeChecked();

    fireEvent.click(toggle);
    expect(toggle).toBeChecked();
  });

  it('uses independent scrolling with a sticky detail rail', () => {
    render(<MergeTab />);

    const list = screen.getByRole('button', {
      name: /Review Credential theft followed by C2 beacon with Domain controller discovery burst/,
    }).parentElement;
    const detail = screen.getByText('Review pair').closest('aside');

    expect(list).toHaveClass('xl:overflow-y-auto');
    expect(detail).toHaveClass('xl:overflow-y-auto');
    expect(detail).toHaveClass('xl:sticky');
    expect(detail).toHaveClass('xl:top-4');
    const detailBody = screen.getByText('Shared evidence').parentElement?.parentElement;
    expect(detailBody).toHaveClass('pb-24');
  });

  it('leads with case titles and exposes direct deep links', async () => {
    render(<MergeTab />);

    const row = await screen.findByRole('button', {
      name: /Review Credential theft followed by C2 beacon with Domain controller discovery burst/,
    });
    expect(row).toHaveTextContent('CASE-1042');
    expect(row).toHaveTextContent('CASE-1051');
    expect(row).toHaveTextContent('68');
    expect(row).toHaveTextContent('Hold for review');
    expect(row).toHaveTextContent('evidence fit');
    expect(screen.getByText('14 alerts')).toBeInTheDocument();
    expect(screen.getByText('2 rules')).toBeInTheDocument();
    expect(screen.getByText('238 alerts')).toBeInTheDocument();
    expect(screen.getByText('1 rule')).toBeInTheDocument();
    expect(screen.queryByText(/events$/)).not.toBeInTheDocument();

    const sourceLink = screen.getByRole('link', {
      name: /Open Credential theft followed by C2 beacon in a new tab/,
    });
    const targetLink = screen.getByRole('link', {
      name: /Open Domain controller discovery burst in a new tab/,
    });

    expect(sourceLink).toHaveAttribute('href', '/cases/CASE-1042');
    expect(targetLink).toHaveAttribute('href', '/cases/CASE-1051');
    expect(sourceLink).toHaveAttribute('target', '_blank');
    expect(targetLink).toHaveAttribute('target', '_blank');
  });

  it('separates the matching evidence from projected impact', async () => {
    render(<MergeTab />);

    expect(await screen.findByText('Why the cases match')).toBeInTheDocument();
    expect(screen.getByText('What changes after the action')).toBeInTheDocument();
    expect(screen.getByText(/The cases share win-dc-44/)).toBeInTheDocument();
    expect(screen.getByText(/projected case count changes from 2 to 1/i)).toBeInTheDocument();
  });

  it('keeps operation controls directly below assessment and before rationale', () => {
    render(<MergeTab />);

    const assess = screen.getByRole('button', { name: 'Assess with TKG' });
    const merge = screen.getByRole('button', { name: 'Merge' });
    const split = screen.getByRole('button', { name: 'Split instead' });
    const rationale = screen.getByText('Why this pair');

    expect(assess.compareDocumentPosition(merge) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(merge.compareDocumentPosition(split) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(split.compareDocumentPosition(rationale) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  });

  it('explains score, verdict, and projected percentage-point deltas', () => {
    render(<MergeTab />);

    expect(screen.getByText('42%')).toBeInTheDocument();
    expect(screen.getByText('61%')).toBeInTheDocument();
    expect(screen.getByText('+19 pts')).toBeInTheDocument();

    const purityTrigger = screen.getByText('Purity').closest('[tabindex="0"]');
    expect(purityTrigger).not.toBeNull();
    fireEvent.focus(purityTrigger!);
    expect(screen.getByRole('tooltip')).toHaveTextContent(/largest rule-and-host cluster/i);
    fireEvent.blur(purityTrigger!);

    const verdictTrigger = screen.getAllByText('Hold for review')
      .find((element) => element.closest('[tabindex="0"]'))
      ?.closest('[tabindex="0"]');
    expect(verdictTrigger).not.toBeNull();
    fireEvent.focus(verdictTrigger!);
    expect(screen.getByRole('tooltip')).toHaveTextContent(/incomplete or mixed/i);
  });

  it('keeps the TKG assessment control disabled until the reliability plan is complete', () => {
    render(<MergeTab />);

    const assess = screen.getByRole('button', { name: 'Assess with TKG' });
    expect(assess).toBeDisabled();
    expect(assess).toHaveAttribute(
      'title',
      'TKG assessment is temporarily disabled until the TKG relation reliability plan is complete.',
    );
  });
});
