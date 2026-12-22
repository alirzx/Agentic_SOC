import { useState } from 'react';
import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

import {
  CorrelationInspectModal,
  filterDeduplicatedGraph,
} from './CorrelationInspectModal';
import type { CandidateDetail } from '@/hooks/useCaseCandidates';

vi.mock('@/components/candidates/CandidateGraphView', () => ({
  KIND_LABEL: {},
  CandidateGraphView: ({
    onSelectEdge,
    onToggleFullscreen,
    fullscreenActive,
    observationMode,
    onToggleObservationMode,
    detailsOpen,
    onSelectNode,
    onToggleDetails,
    onOpenDetails,
  }: {
    onSelectEdge?: (edgeId: string | null) => void;
    onToggleFullscreen?: () => void;
    fullscreenActive?: boolean;
    observationMode?: 'node' | 'edge';
    onToggleObservationMode?: (mode: 'node' | 'edge') => void;
    detailsOpen?: boolean;
    onSelectNode?: (
      node: {
        id: string;
        kind: string;
        label: string;
        observation_key?: string;
        observation_keys?: string[];
        observation_count?: number;
      } | null,
      source?: 'canvas' | 'list',
    ) => void;
    onToggleDetails?: () => void;
    onOpenDetails?: (id: string, node?: {
      id: string;
      kind: string;
      label: string;
      observation_key?: string;
      observation_keys?: string[];
      observation_count?: number;
    }) => void;
  }) => (
    <div
      data-testid="candidate-graph"
      data-observation-mode={observationMode ?? 'node'}
      data-details-open={String(detailsOpen ?? false)}
    >
      <button type="button" onClick={() => onToggleObservationMode?.('edge')}>
        Edge mode
      </button>
      <button type="button" onClick={() => onSelectEdge?.('edge:test')}>
        Select edge
      </button>
      <button type="button" onClick={onToggleDetails}>
        Toggle auto details
      </button>
      <button
        type="button"
        onClick={() => onSelectNode?.({
          id: 'obs-group:test',
          kind: 'observation',
          label: 'credential_access:lsass',
          observation_key: 'obs-1',
          observation_keys: ['obs-1', 'obs-2'],
          observation_count: 2,
        }, 'list')}
      >
        Select folded observation
      </button>
      <button
        type="button"
        onClick={() => onOpenDetails?.('obs-group:test', {
          id: 'obs-group:test',
          kind: 'observation',
          label: 'credential_access:lsass',
          observation_key: 'obs-1',
          observation_keys: ['obs-1', 'obs-2'],
          observation_count: 2,
        })}
      >
        Double click folded observation
      </button>
      <button
        type="button"
        onClick={() => onOpenDetails?.('obs-group:test', {
          id: 'obs-group:test',
          kind: 'observation',
          label: 'credential_access:lsass',
          observation_key: 'obs-1',
          observation_keys: ['obs-1', 'obs-2'],
          observation_count: 2,
        })}
      >
        Right click folded observation
      </button>
      <button type="button" onClick={onToggleFullscreen}>
        {fullscreenActive ? 'Exit full screen' : 'Maximize'}
      </button>
    </div>
  ),
}));

vi.mock('./CorrelationPanels', () => ({
  AttackCoverageStrip: () => null,
  ScopeBar: () => null,
}));

vi.mock('./EdgeInspector', () => ({
  EdgeInspector: ({ edge }: { edge: { id: string } }) => (
    <div data-testid="edge-detail">Edge detail: {edge.id}</div>
  ),
}));
vi.mock('@/components/correlation/GraphEntityPanel', () => ({ EntityDetailCard: () => null }));

const detail: CandidateDetail = {
  candidate_key: 'case:test',
  campaign_theme: 'credential-access',
  score: 12,
  evidence_score: 12,
  severity: 'high',
  alert_ids: ['canonical-1', 'canonical-2', 'loser-1'],
  entity_summary: {},
  alert_count: 3,
  member_alert_count: 2,
  time_first: '2026-12-01T10:00:00Z',
  time_last: '2026-12-01T10:10:00Z',
  scope: null,
  techniques: ['T1003.001'],
  entities: {
    hosts: ['win-dc-01'],
    users: ['administrator'],
    ips: [],
    domains: [],
    hashes: [],
    process_guids: [],
    process_names: [],
    urls: [],
    files: [],
    registry_keys: [],
    commands: [],
  },
  observations: [],
  pair_scores: [],
  score_breakdown: null,
  rules: {},
  rule_alert_ids: {},
  timeline: [
    {
      alert_id: 'canonical-1',
      title: 'Canonical 1',
      payload_title: 'Canonical 1',
      severity: 'high',
      time: '2026-12-01T10:00:00Z',
      techniques: ['T1003.001'],
      deduplicated: false,
    },
    {
      alert_id: 'canonical-2',
      title: 'Canonical 2',
      payload_title: 'Canonical 2',
      severity: 'high',
      time: '2026-12-01T10:05:00Z',
      techniques: ['T1003.001'],
      deduplicated: false,
    },
    {
      alert_id: 'loser-1',
      title: 'Deduplicated witness',
      payload_title: 'Deduplicated witness',
      severity: 'medium',
      time: '2026-12-01T10:03:00Z',
      techniques: ['T1003.001'],
      deduplicated: true,
      occurrence_count: 2,
    },
  ],
  graph: {
    nodes: [
      { id: 'obs:1', kind: 'observation', label: 'Observation 1' },
      { id: 'host:win-dc-01', kind: 'host', label: 'win-dc-01' },
    ],
    edges: [
      { id: 'edge:test', source: 'obs:1', target: 'host:win-dc-01', kind: 'OBSERVED_ON' },
    ],
  },
};


describe('CorrelationInspectModal fullscreen layout', () => {
  it('hides modal chrome while keeping graph projection state', () => {
    const StatefulModal = () => {
      const [observationMode, setObservationMode] = useState<'node' | 'edge'>('node');
      return (
        <CorrelationInspectModal
          detail={detail}
          eyebrow="Case"
          eyebrowNote="case"
          scope={{ excluded_alert_ids: [], filters: [] }}
          onScopeChange={() => undefined}
          onClose={() => undefined}
          allowScopeEditing={false}
          observationMode={observationMode}
          onToggleObservationMode={setObservationMode}
        />
      );
    };

    render(<StatefulModal />);

    fireEvent.click(screen.getByRole('button', { name: 'Edge mode' }));
    expect(screen.getByTestId('candidate-graph').getAttribute('data-observation-mode')).toBe('edge');

    fireEvent.click(screen.getByRole('button', { name: 'Maximize' }));

    expect(screen.queryByRole('banner')).toBeNull();
    expect(screen.queryByRole('button', { name: /^Graph/ })).toBeNull();
    expect(screen.queryByRole('button', { name: /^Evidence/ })).toBeNull();
    expect(screen.getByTestId('candidate-graph').getAttribute('data-observation-mode')).toBe('edge');

    fireEvent.click(screen.getByRole('button', { name: 'Exit full screen' }));

    expect(screen.getByRole('banner')).toBeTruthy();
    expect(screen.getByRole('button', { name: /^Graph/ })).toBeTruthy();
    expect(screen.getByTestId('candidate-graph').getAttribute('data-observation-mode')).toBe('edge');
  });
});

describe('CorrelationInspectModal observation details', () => {
  it('shows provenance for every member of a folded observation node', () => {
    const foldedDetail: CandidateDetail = {
      ...detail,
      observations: [
        {
          observation_key: 'obs-1',
          role: 'credential_access:lsass',
          role_family: 'credential_access',
          role_detail: 'lsass',
          catalog_version: 'security-content:2026-12',
          normalizer_version: '2.4.3',
          techniques: ['T1003.001'],
          alert_ids: ['canonical-1'],
        },
        {
          observation_key: 'obs-2',
          role: 'credential_access:lsass',
          techniques: ['T1003.001'],
          alert_ids: ['canonical-2'],
        },
      ],
      timeline: [
        {
          ...detail.timeline![0],
          rule_name: 'ESCU - Access LSASS Memory - Rule',
          search_name: 'ESCU - Access LSASS Memory - Rule',
        },
        {
          ...detail.timeline![1],
          rule_name: 'Custom LSASS Dumping Rule',
          search_name: 'Custom LSASS Dumping Rule',
        },
      ],
    };

    render(
      <CorrelationInspectModal
        detail={foldedDetail}
        eyebrow="Case"
        eyebrowNote="case"
        scope={{ excluded_alert_ids: [], filters: [] }}
        onScopeChange={() => undefined}
        onClose={() => undefined}
        allowScopeEditing={false}
      />,
    );

    expect(screen.getByTestId('candidate-graph')).toHaveAttribute('data-details-open', 'false');
    fireEvent.click(screen.getByRole('button', { name: 'Double click folded observation' }));

    expect(screen.getByTestId('candidate-graph')).toHaveAttribute('data-details-open', 'true');
    const provenanceHeading = screen.getByText('label provenance');
    const provenanceColumn = provenanceHeading.parentElement?.parentElement;
    expect(provenanceColumn).toHaveClass('overflow-y-auto');
    expect(provenanceColumn?.querySelector('.overflow-y-auto')).toBeNull();
    expect(screen.getByText(/2 observations/)).toBeTruthy();
    expect(screen.getByText('ESCU - Access LSASS Memory - Rule')).toBeTruthy();
    expect(screen.getByText('Custom LSASS Dumping Rule')).toBeTruthy();
    expect(screen.getByText(/Rule catalog role metadata/)).toBeTruthy();
    expect(screen.getByText(/Rule, operator, or MITRE classification/)).toBeTruthy();

    const firstAlertLink = screen.getByRole('link', { name: /Canonical 1/ });
    const secondAlertLink = screen.getByRole('link', { name: /Canonical 2/ });
    expect(firstAlertLink).toHaveAttribute('href', '/alerts/canonical-1');
    expect(firstAlertLink).toHaveAttribute('target', '_blank');
    expect(firstAlertLink).toHaveAttribute('rel', 'noopener noreferrer');
    expect(secondAlertLink).toHaveAttribute('href', '/alerts/canonical-2');
    expect(secondAlertLink).toHaveAttribute('target', '_blank');
  });
});

describe('CorrelationInspectModal explicit node gestures', () => {
  it.each(['Double click folded observation', 'Right click folded observation'])(
    '%s opens details without Auto Details',
    (gesture) => {
      render(
        <CorrelationInspectModal
          detail={detail}
          eyebrow="Case"
          eyebrowNote="case"
          scope={{ excluded_alert_ids: [], filters: [] }}
          onScopeChange={() => undefined}
          onClose={() => undefined}
          allowScopeEditing={false}
        />,
      );

      fireEvent.click(screen.getByRole('button', { name: 'Select folded observation' }));
      expect(screen.getByTestId('candidate-graph')).toHaveAttribute('data-details-open', 'false');

      fireEvent.click(screen.getByRole('button', { name: gesture }));
      expect(screen.getByTestId('candidate-graph')).toHaveAttribute('data-details-open', 'true');
    },
  );
});

describe('CorrelationInspectModal explicit edge details', () => {
  it('opens edge details on click even when Auto Details is off', () => {
    render(
      <CorrelationInspectModal
        detail={detail}
        eyebrow="Case"
        eyebrowNote="case"
        scope={{ excluded_alert_ids: [], filters: [] }}
        onScopeChange={() => undefined}
        onClose={() => undefined}
        allowScopeEditing={false}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: 'Select edge' }));

    expect(screen.getByTestId('candidate-graph')).toHaveAttribute('data-details-open', 'true');
    expect(screen.getByTestId('edge-detail')).toHaveTextContent('edge:test');
  });
});

describe('CorrelationInspectModal dedup witness toggle', () => {
    it('removes synthetic witness observations and only-witness graph nodes when hidden', () => {
      const graph = {
        nodes: [
          { id: 'obs:canonical', kind: 'observation', label: 'Canonical', observation_key: 'obs:canonical' },
          { id: 'obs:dedup-1', kind: 'observation', label: 'Witness', observation_key: 'dedup:loser-1' },
          { id: 'host:win-dc-1', kind: 'host', label: 'win-dc-1' },
        ],
        edges: [
          { id: 'obs:canonical->host:win-dc-1', source: 'obs:canonical', target: 'host:win-dc-1', kind: 'OBSERVED_ON' },
          { id: 'obs:dedup-1->host:win-dc-1', source: 'obs:dedup-1', target: 'host:win-dc-1', kind: 'OBSERVED_ON' },
        ],
      };

      const hidden = filterDeduplicatedGraph(graph, true, new Set(['dedup:loser-1']));
      expect(hidden?.nodes.map((node) => node.id)).toEqual([
        'obs:canonical',
        'host:win-dc-1',
      ]);
      expect(hidden?.edges.map((edge) => edge.id)).toEqual([
        'obs:canonical->host:win-dc-1',
      ]);

      const shown = filterDeduplicatedGraph(graph, false, new Set(['dedup:loser-1']));
      expect(shown?.nodes).toHaveLength(3);
      expect(shown?.edges).toHaveLength(2);
    });

  it('shows the witness toggle and hides/shows loser timeline rows', () => {
    render(
      <CorrelationInspectModal
        detail={detail}
        eyebrow="Case"
        eyebrowNote="case"
        scope={{ excluded_alert_ids: [], filters: [] }}
        onScopeChange={() => undefined}
        onClose={() => undefined}
        allowScopeEditing={false}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: /^Alerts/ }));

    const dedupToggle = screen.getByRole('button', { name: /dedup hidden/i });
    expect(dedupToggle).toBeTruthy();

    expect(dedupToggle).toHaveAttribute('aria-pressed', 'true');

    fireEvent.click(screen.getByText(/Show$/));
    expect(screen.getAllByText('Deduplicated witness').length).toBeGreaterThan(0);
  });

  it('hides dedup witnesses in the Timeline and Observations tabs until toggled off', () => {
    const witnessDetail: CandidateDetail = {
      ...detail,
      observations: [
        {
          observation_key: 'obs-canonical',
          role: 'discovery',
          alert_ids: ['canonical-1'],
        },
        {
          observation_key: 'dedup:loser-1',
          role: 'deduplicated:witness',
          is_witness: true,
          alert_ids: ['loser-1'],
        },
      ],
    };
    render(
      <CorrelationInspectModal
        detail={witnessDetail}
        eyebrow="Case"
        eyebrowNote="case"
        scope={{ excluded_alert_ids: [], filters: [] }}
        onScopeChange={() => undefined}
        onClose={() => undefined}
        allowScopeEditing={false}
      />,
    );

    fireEvent.click(screen.getByRole('button', { name: /^Timeline/ }));
    expect(screen.queryByText('Deduplicated witness')).toBeNull();
    expect(screen.getByText(/hidden dedup occurrence/)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /^Observations/ }));
    expect(screen.queryByText('deduplicated:witness')).toBeNull();
    expect(screen.getByText(/hidden dedup observation/)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: /dedup hidden/i }));
    fireEvent.click(screen.getByRole('button', { name: /^Timeline/ }));
    expect(screen.getAllByText('Deduplicated witness').length).toBeGreaterThan(0);
    fireEvent.click(screen.getByRole('button', { name: /^Observations/ }));
    expect(screen.getAllByText('deduplicated:witness').length).toBeGreaterThan(0);
  });
});
