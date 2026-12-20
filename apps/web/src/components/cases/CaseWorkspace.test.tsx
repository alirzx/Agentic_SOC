import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import type { AttackChainTimeline, Case, CaseAttackPath } from '@/lib/api';
import { caseStatusToBackend, casesApi } from '@/lib/api';

// We mock SWR rather than the real network layer so the test stays
// hermetic and so we can exercise both the loaded and fallback paths.
// The mock is key-aware so different panels in the workspace (the case
// header vs the attack-chain panel) can return different shapes.
const swrState = vi.hoisted(() => ({
  caseData: undefined as Case | undefined,
  caseError: undefined as Error | undefined,
  attackChainData: undefined as AttackChainTimeline | null | undefined,
  attackChainError: undefined as Error | undefined,
  attackChainLoading: false,
  attackPathData: undefined as CaseAttackPath | null | undefined,
  attackPathError: undefined as Error | undefined,
  attackPathLoading: false,
}));

function isAttackChainKey(key: unknown): boolean {
  if (Array.isArray(key)) return key[0] === 'case:attack-chain';
  return false;
}

function isCaseStreamKey(key: unknown): key is unknown[] {
  return Array.isArray(key) && (key[0] === 'case-timeline' || key[0] === 'case-alerts');
}

/** The investigation-brief panel has its own fetch and its own test file. */
function isCaseBriefKey(key: unknown): boolean {
  return Array.isArray(key) && key[0] === 'case-brief';
}

function isAttackPathKey(key: unknown): boolean {
  return typeof key === 'string' && key.startsWith('case:') && key.endsWith(':attack-path');
}

// The workspace now explicitly scopes its state and fetch keys to the active tenant.
vi.mock('@/components/layout/TenantProvider', () => ({
  useTenant: () => ({ current: { id: 'tenant-1' } }),
}));

vi.mock('swr', () => ({
  __esModule: true,
  default: (key: unknown) => {
    if (key === null || (Array.isArray(key) && key[0] === 'investigation-polling-settings')) {
      return { data: undefined, error: undefined, isLoading: false, mutate: vi.fn(async () => undefined) };
    }
    if (isAttackChainKey(key)) {
      return {
        data: swrState.attackChainData,
        error: swrState.attackChainError,
        isLoading:
          swrState.attackChainLoading ||
          (swrState.attackChainData === undefined && !swrState.attackChainError),
        mutate: vi.fn(async () => undefined),
      };
    }
    if (isCaseBriefKey(key)) {
      // Returning a case-shaped payload here made the brief panel crash on
      // `brief.what_we_did.length`; it renders nothing without its own data.
      return {
        data: undefined,
        error: undefined,
        isLoading: false,
        mutate: vi.fn(async () => undefined),
      };
    }
    if (isCaseStreamKey(key)) {
      // The timeline / linked-alert streams the workspace now fetches. These
      // tests don't exercise them; resolve empty so no real request is made.
      return {
        data: key[0] === 'case-timeline' ? { events: [] } : [],
        error: undefined,
        isLoading: false,
        mutate: vi.fn(async () => undefined),
      };
    }
    if (isAttackPathKey(key)) {
      return {
        data: swrState.attackPathData,
        error: swrState.attackPathError,
        isLoading:
          swrState.attackPathLoading ||
          (swrState.attackPathData === undefined && !swrState.attackPathError),
        mutate: vi.fn(async () => undefined),
      };
    }
    // Default: case workspace fetch.
    return {
      data: swrState.caseData,
      error: swrState.caseError,
      isLoading: !swrState.caseData && !swrState.caseError,
      mutate: vi.fn(async () => undefined),
    };
  },
}));

vi.mock('next/link', () => ({
  __esModule: true,
  default: ({ children, href, ...rest }: { children: React.ReactNode; href: string }) => (
    <a href={href} {...rest}>
      {children}
    </a>
  ),
}));

const searchParamsState = vi.hoisted(() => ({ params: new URLSearchParams() }));

vi.mock('next/navigation', () => ({
  useSearchParams: () => searchParamsState.params,
  useRouter: () => ({ push: vi.fn(), replace: vi.fn() }),
  usePathname: () => '/cases/INC-001',
}));

vi.mock('react-hot-toast', () => {
  const fn = vi.fn();
  // react-hot-toast exports both `toast()` and `toast.success/error`; mirror that.
  return {
    __esModule: true,
    default: Object.assign(fn, {
      success: vi.fn(),
      error: vi.fn(),
      loading: vi.fn(),
    }),
    toast: Object.assign(fn, {
      success: vi.fn(),
      error: vi.fn(),
      loading: vi.fn(),
    }),
    Toaster: () => null,
  };
});

// Stub the heavy children — they have their own SWR + WS deps and are
// not what we're smoke-testing here.
vi.mock('./InvestigationLedger', () => ({
  InvestigationLedger: () => <div data-testid="investigation-ledger" />,
}));

vi.mock('@/components/copilot/ContextualActions', () => ({
  ContextualActions: () => <div data-testid="contextual-actions" />,
}));

import { CaseWorkspace, getAllowedCaseStatusOptions } from './CaseWorkspace';

const fakeCase: Case = {
  id: 'INC-001',
  title: 'Suspected lateral movement from finance subnet',
  description: 'Multiple high-severity alerts indicate a pivot via SMB.',
  status: 'in_progress',
  severity: 'critical',
  assignee: 'sasha.lin@example.com',
  tags: ['lateral-movement'],
  mitre: ['T1021.002', 'T1078'],
  alertIds: ['alert-1'],
  alertCount: 1,
  entityRollup: [
    {
      entityType: 'domain',
      normalizedValue: 'tracker.dler.org',
      displayValue: 'tracker.dler.org',
      alertCount: 15,
      observationCount: 3,
      source: 'correlation_observations',
      alertIds: ['alert-1'],
      observationKeys: ['network_flow|tracker.dler.org'],
      dnsProvenance: [
        {
          observation_key: 'network_flow|tracker.dler.org',
          search_windows: [
            {
              window_id: 'window-1',
              earliest: '2026-12-04T12:50:00+03:30',
              latest: '2026-12-04T13:50:00+03:30',
              alert_ids: ['alert-1'],
            },
          ],
        },
      ],
    },
  ],
  createdBy: 'system',
  createdAt: new Date(Date.now() - 60_000).toISOString(),
  updatedAt: new Date(Date.now() - 30_000).toISOString(),
  timeline: [],
  tasks: [],
};

describe('CaseWorkspace', () => {
  it('offers only legal manual status transitions', () => {
    expect(getAllowedCaseStatusOptions('open')).toEqual(['open', 'pending']);
    expect(getAllowedCaseStatusOptions('pending')).toEqual(['pending', 'in_progress']);
    expect(getAllowedCaseStatusOptions('in_progress')).toEqual(['in_progress', 'resolved']);
    expect(getAllowedCaseStatusOptions('resolved')).toEqual(['resolved', 'closed']);
    expect(getAllowedCaseStatusOptions('closed')).toEqual(['closed']);
  });

  it('maps UI status values to canonical backend lifecycle values', () => {
    expect(caseStatusToBackend('open')).toBe('new');
    expect(caseStatusToBackend('pending')).toBe('triaged');
    expect(caseStatusToBackend('in_progress')).toBe('investigating');
    expect(caseStatusToBackend('resolved')).toBe('resolved');
    expect(caseStatusToBackend('closed')).toBe('closed');
  });

  beforeEach(() => {
    swrState.caseData = fakeCase;
    swrState.caseError = undefined;
    swrState.attackChainData = undefined;
    swrState.attackChainError = undefined;
    swrState.attackChainLoading = false;
    swrState.attackPathData = undefined;
    swrState.attackPathError = undefined;
    swrState.attackPathLoading = false;
    searchParamsState.params = new URLSearchParams();
  });

  afterEach(() => {
    sessionStorage.clear();
    vi.restoreAllMocks();
  });

  it('restores scoped terminal activity without relaunching', async () => {
    searchParamsState.params = new URLSearchParams('tab=investigation');
    sessionStorage.setItem('aisoc.case.invRun:tenant-1/INC-001', 'run-1');
    const launch = vi.spyOn(casesApi, 'investigate');
    const event = { schema_version: 1 as const, sequence: 2, timestamp: new Date().toISOString(),
      stage: 'recon', event_type: 'tool_completed', operation: 'search_history', result_count: 2 };
    vi.spyOn(casesApi, 'getInvestigation').mockResolvedValue({
      case_id: 'INC-001', run_id: 'run-1', status: 'cancelled', knowledge: 'pending', generation: 2,
      activity: [event, event, { ...event, sequence: 1, event_type: 'planner_started', iteration: 3 }],
    });
    render(<CaseWorkspace caseId="INC-001" />);
    expect(await screen.findByText(/iteration 3/)).toBeInTheDocument();
    expect(screen.getAllByText(/tool completed/)).toHaveLength(1);
    expect(screen.getByText(/Historical coverage is incomplete/)).toBeInTheDocument();
    expect(launch).not.toHaveBeenCalled();
  });

  it('drops a restored run for another case', async () => {
    searchParamsState.params = new URLSearchParams('tab=investigation');
    sessionStorage.setItem('aisoc.case.invRun:tenant-1/INC-001', 'run-1');
    vi.spyOn(casesApi, 'getInvestigation').mockResolvedValue({
      case_id: 'INC-002', run_id: 'run-1', status: 'completed', knowledge: 'foreign',
    });
    render(<CaseWorkspace caseId="INC-001" />);
    expect(await screen.findByText('Investigation unavailable')).toBeInTheDocument();
    expect(screen.queryByText(/foreign/)).toBeNull();
    expect(sessionStorage.getItem('aisoc.case.invRun:tenant-1/INC-001')).toBeNull();
  });

  it('renders the case header with title, severity, and MITRE chips', () => {
    render(<CaseWorkspace caseId="INC-001" />);

    expect(
      screen.getByRole('heading', { level: 1, name: /lateral movement from finance subnet/i }),
    ).toBeInTheDocument();
    expect(screen.getByText('critical')).toBeInTheDocument();

    // MITRE techniques should render as outbound links to attack.mitre.org.
    const t1021 = screen.getByRole('link', { name: /T1021\.002/ });
    expect(t1021).toHaveAttribute('href', 'https://attack.mitre.org/techniques/T1021/002/');
    expect(screen.getByRole('link', { name: /T1078/ })).toHaveAttribute(
      'href',
      'https://attack.mitre.org/techniques/T1078/',
    );
  });

  it('shows projected entity rollup and DNS provenance on the detail overview', () => {
    render(<CaseWorkspace caseId="INC-001" />);

    expect(screen.getByText(/Entities & DNS evidence \(1\)/i)).toBeInTheDocument();
    expect(screen.getAllByText('tracker.dler.org').length).toBeGreaterThan(0);
    expect(screen.getByText(/DNS provenance/i)).toBeInTheDocument();
    expect(screen.getByText(/1 direct alerts/i)).toBeInTheDocument();
  });

  it('renders a tenant-scoped loaded attack path tab', () => {
    swrState.attackPathData = {
      caseId: 'INC-001',
      nodes: [
        { id: 'case:INC-001', label: 'Case', properties: { title: 'FINANCE-01' } },
        { id: 'domain:tracker.dler.org', label: 'Domain', properties: { value: 'tracker.dler.org', entity_type: 'domain' } },
        { id: 'alert:alert-1', label: 'Alert', properties: { alert_id: 'alert-1' } },
      ],
      edges: [
        { source: 'case:INC-001', target: 'alert:alert-1', type: 'INCLUDES_ENTITY' },
        { source: 'alert:alert-1', target: 'domain:tracker.dler.org', type: 'USES_ENTITY' },
      ],
      nodeCount: 3,
      edgeCount: 2,
    };
    searchParamsState.params = new URLSearchParams('tab=attack-path');

    render(<CaseWorkspace caseId="INC-001" />);

    expect(screen.getByText(/Reconstructed attack path/i)).toBeInTheDocument();
    expect(screen.getByText(/3 nodes/)).toBeInTheDocument();
    expect(screen.getByText('tracker.dler.org')).toBeInTheDocument();
  });

  it('renders empty attack path state for a tenant-safe empty graph', () => {
    swrState.attackPathData = null;
    searchParamsState.params = new URLSearchParams('tab=attack-path');

    render(<CaseWorkspace caseId="INC-001" />);

    expect(screen.getByText(/No attack path yet/i)).toBeInTheDocument();
  });

  it('renders attack path error state without synthetic topology', () => {
    swrState.attackPathError = new Error('Graph query failed');
    searchParamsState.params = new URLSearchParams('tab=attack-path');

    render(<CaseWorkspace caseId="INC-001" />);

    expect(screen.getByText(/Failed to load attack path/i)).toBeInTheDocument();
  });

  it('shows case-not-found instead of a synthetic workspace when the API 404s', () => {
    swrState.caseData = undefined;
    swrState.caseError = new Error('API 404 Not Found — /api/v1/cases/case-1000');

    render(<CaseWorkspace caseId="case-1000" />);

    expect(screen.getByText(/case not found/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /investigate with agent/i })).not.toBeInTheDocument();
    expect(screen.getByRole('link', { name: /back to cases/i })).toHaveAttribute('href', '/cases');
  });

  describe('attack-chain panel', () => {
    beforeEach(() => {
      // Force the attack-chain tab to render by setting ?tab=attack-chain.
      searchParamsState.params = new URLSearchParams('tab=attack-chain');
    });

    it('renders an empty state when the backend returns no chain', () => {
      swrState.attackChainData = null;

      render(<CaseWorkspace caseId="INC-001" />);

      expect(screen.getByText(/no attack chain yet/i)).toBeInTheDocument();
    });

    it('renders an error state when the chain request fails', () => {
      swrState.attackChainData = undefined;
      swrState.attackChainError = new Error('boom');

      render(<CaseWorkspace caseId="INC-001" />);

      expect(screen.getByText(/failed to load attack chain/i)).toBeInTheDocument();
    });

    it('renders chain links, confidence, and entity summary when data is loaded', () => {
      const now = new Date('2026-05-15T00:00:00Z').toISOString();
      const timeline: AttackChainTimeline = {
        caseId: 'INC-001',
        tenantId: 'tenant-1',
        window: '24h',
        seedAlertId: 'alert-seed',
        chainSignature: 'sig-xyz',
        confidence: 0.82,
        generatedAt: now,
        chain: [
          {
            alertId: 'alert-seed',
            title: 'Seed — Suspicious PowerShell on FIN-WS-01',
            severity: 'critical',
            eventTime: now,
            score: 1.0,
            distance: 0,
            dtSeconds: 0,
            sharedEntities: [],
            mitreTechniques: ['T1059.001'],
            connectorType: 'edr',
            sourceEventIds: ['evt-1'],
          },
          {
            alertId: 'alert-2',
            title: 'Lateral SMB session to FIN-DB-02',
            severity: 'high',
            eventTime: new Date('2026-05-15T00:05:00Z').toISOString(),
            score: 0.74,
            distance: 1,
            dtSeconds: 300,
            sharedEntities: [{ kind: 'user', value: 'svc-finance' }],
            mitreTechniques: ['T1021.002'],
            connectorType: 'edr',
            sourceEventIds: ['evt-2'],
          },
        ],
        entityGraph: {
          nodes: [
            { id: 'alert-seed', kind: 'alert', severity: 'critical', event_time: now },
            { id: 'alert-2', kind: 'alert', severity: 'high' },
            { id: 'user:svc-finance', kind: 'user', label: 'svc-finance' },
          ],
          edges: [{ source: 'alert-seed', target: 'alert-2', kind: 'shares_entity' }],
        },
      };
      swrState.attackChainData = timeline;

      render(<CaseWorkspace caseId="INC-001" />);

      // Both chain links should render.
      expect(screen.getByText(/Seed — Suspicious PowerShell on FIN-WS-01/i)).toBeInTheDocument();
      expect(screen.getByText(/Lateral SMB session to FIN-DB-02/i)).toBeInTheDocument();

      // Confidence is surfaced as a percentage to the analyst.
      expect(screen.getByText(/82%/)).toBeInTheDocument();

      // MITRE techniques from the chain should be visible.
      expect(screen.getByText('T1059.001')).toBeInTheDocument();
      expect(screen.getByText('T1021.002')).toBeInTheDocument();
    });

    // Helper: read the active window from the WindowSelector. The UI is a
    // segmented button group (role=group, buttons with aria-pressed) rather
    // than a <select>, so we resolve the active choice by looking inside the
    // labelled group for the lone button with aria-pressed="true".
    const readActiveWindow = (): string | null => {
      const group = screen.getByLabelText(/attack chain time window/i);
      const pressed = within(group).getAllByRole('button', { pressed: true });
      // The component invariant is exactly one option pressed at a time.
      expect(pressed).toHaveLength(1);
      return pressed[0]?.textContent?.replace(/\s+/g, '') ?? null;
    };

    it('honors the ?window=… deep link on first render', () => {
      // Regression for PR #145 review: the changelog claims the window
      // selection survives reload via ?window=…. Mount with both the
      // tab AND window params set, and assert the WindowSelector is
      // showing the linked value rather than the default `24h`.
      searchParamsState.params = new URLSearchParams('tab=attack-chain&window=72h');
      swrState.attackChainData = null;

      render(<CaseWorkspace caseId="INC-001" />);

      // The window selector must show 72h as the active choice. Since
      // `WindowSelector value={windowParam}` is bound directly to the
      // panel state, the selector reading 72h proves the URL value
      // flowed through `initialWindow` into the state — which in turn
      // is what SWR keys the fetch on.
      expect(readActiveWindow()).toBe('72h');
    });

    it('falls back to the 24h default when ?window=… is missing or unknown', () => {
      // Just the tab, no window param → default `24h` (NOT the previous
      // `1h` default the PR shipped with; switched to 24h per review
      // because 1h showed an empty state for most realistic cases).
      searchParamsState.params = new URLSearchParams('tab=attack-chain');
      swrState.attackChainData = null;

      const { unmount } = render(<CaseWorkspace caseId="INC-001" />);
      expect(readActiveWindow()).toBe('24h');
      unmount();

      // An obviously-invalid value must also fall back to the default
      // (defence-in-depth: the type guard refuses anything outside the
      // closed `AttackChainWindow` set), not crash the panel.
      searchParamsState.params = new URLSearchParams('tab=attack-chain&window=900years');
      swrState.attackChainData = null;

      render(<CaseWorkspace caseId="INC-001" />);
      expect(readActiveWindow()).toBe('24h');
    });
  });
});
