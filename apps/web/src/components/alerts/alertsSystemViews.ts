import type { AlertFilters } from '@/lib/api';

export interface SystemViewDef {
  id: string;
  name: string;
  group: 'work' | 'audit';
  /** Keep in counts/filters but do not show as a chip in the views bar. */
  hidden?: boolean;
  /** Short explanation shown on hover/focus of the view chip. */
  tooltip?: string;
  filter: AlertFilters;
}

/**
 * System saved views for the Alerts work queue.
 *
 * Definitions mirror `SYSTEM_VIEWS` in
 * `services/api/app/services/alert_views.py`; counts come from
 * `GET /api/v1/alerts/views/counts`, computed by the same filter engine as
 * the list query. They are read-only and shipped with the release.
 */
export const SYSTEM_VIEWS: SystemViewDef[] = [
  {
    id: 'needs_attention',
    name: 'Needs attention',
    group: 'work',
    tooltip:
      'Alerts waiting for an analyst decision: no case yet, status New or In progress, and not a hidden duplicate. Alerts the AI closed or suppressed are not included.',
    filter: {
      case: 'none',
      stage: ['triaged', 'investigating'],
      statuses: ['new', 'in_progress'],
      duplicates: 'hide',
    },
  },
  {
    id: 'high_crit_uncased',
    name: 'High / Critical, no case',
    group: 'work',
    tooltip:
      'The most urgent part of Needs attention: severity High or Critical and not in any case. Start here.',
    filter: {
      case: 'none',
      stage: ['triaged', 'investigating'],
      statuses: ['new', 'in_progress'],
      severities: ['high', 'critical'],
      duplicates: 'hide',
    },
  },
  {
    id: 'risk_signals',
    name: 'Risk signals',
    group: 'work',
    tooltip:
      'Aggregated Risk alerts saying a host or user crossed a risk threshold. They are signals, not evidence: attach them to the case of the same host or user.',
    filter: { signal: 'only', duplicates: 'hide' },
  },
  {
    id: 'bursts',
    name: 'Bursts',
    group: 'work',
    tooltip:
      'Alerts that fired many times in a short window and are shown as one row (×N). Open a row to see how varied its members are and look for rare ones.',
    filter: { duplicates: 'has' },
  },
  {
    id: 'in_cases',
    name: 'In cases',
    group: 'work',
    tooltip:
      'Alerts that already belong to a case. Work on them from the case; use this view to find which case an alert is in.',
    filter: { case: 'in', duplicates: 'hide' },
  },
  {
    id: 'ai_closed_review',
    name: 'AI-closed, not high confidence',
    group: 'audit',
    tooltip:
      'Alerts the AI closed on its own with low or medium confidence. No analyst decided these. Review a sample each shift and reopen anything suspicious.',
    filter: {
      resolved_by: ['ai'],
      confidence: ['low', 'medium'],
      duplicates: 'hide',
    },
  },
  {
    id: 'low_conf_benign',
    name: 'Low-confidence benign',
    group: 'audit',
    tooltip:
      'Alerts the AI judged likely benign but with low confidence. The most likely place for a missed attack.',
    filter: {
      resolved_by: ['ai'],
      dispositions: ['likely_benign'],
      confidence: ['low'],
      duplicates: 'hide',
    },
  },
  {
    id: 'high_risk_tactics_ai_closed',
    name: 'High-risk tactics closed by AI',
    group: 'audit',
    tooltip:
      'Alerts closed by the AI whose MITRE tactics include Credential Access, Command and Control, Lateral Movement or Exfiltration. These should not be closed without a person.',
    filter: {
      resolved_by: ['ai'],
      mitre_tactic: [
        'credential-access',
        'command-and-control',
        'lateral-movement',
        'exfiltration',
      ],
      duplicates: 'hide',
    },
  },
  {
    id: 'duplicates',
    name: 'Duplicates',
    group: 'audit',
    tooltip:
      'Repeat copies hidden from the main list (same rule, host and time window as a kept alert). Use it to inspect the members of a group.',
    filter: { duplicates: 'only' },
  },
  {
    id: 'suppressed',
    name: 'Suppressed',
    group: 'audit',
    hidden: true,
    filter: { stage: ['suppressed'], duplicates: 'hide' },
  },
  {
    // Same filter as the "Closed by AI" summary card (hidden from the bar).
    id: 'closed_by_ai',
    name: 'Closed by AI',
    group: 'audit',
    hidden: true,
    tooltip:
      'All alerts the AI closed or suppressed without an analyst, at any confidence.',
    filter: { resolved_by: ['ai'], duplicates: 'hide' },
  },
];

export const DEFAULT_VIEW_ID = 'needs_attention';

export function getSystemView(id: string | null | undefined): SystemViewDef | undefined {
  if (!id) return undefined;
  return SYSTEM_VIEWS.find((view) => view.id === id);
}

export const FILTER_QUERY_KEYS = [
  'stage',
  'statuses',
  'severities',
  'dispositions',
  'confidence',
  'resolved_by',
  'rule',
  'mitre_technique',
  'mitre_tactic',
  'tag',
] as const;

export const FILTER_STRING_KEYS = [
  'case',
  'duplicates',
  'group',
  'host',
  'user',
  'assigned_to',
  'signal',
  'sort',
  'search',
] as const;

/** Remove pagination / SWR-only fields before sending a query to facets. */
export function facetFilters(filters: AlertFilters): AlertFilters {
  const {
    page: _page,
    pageSize: _pageSize,
    include_facets: _includeFacets,
    ...rest
  } = filters;
  return rest;
}

/** Filters to save in a user saved view (no page or transient group view). */
export function savedFilters(filters: AlertFilters): AlertFilters {
  const {
    page: _page,
    pageSize: _pageSize,
    include_facets: _includeFacets,
    group: _group,
    ...rest
  } = filters;
  return rest;
}

export function filtersToSearchParams(
  filters: AlertFilters,
  activeViewId: string | null,
): URLSearchParams {
  const params = new URLSearchParams();
  if (activeViewId) params.set('view', activeViewId);
  if (filters.search) params.set('search', filters.search);
  for (const key of FILTER_STRING_KEYS) {
    const value = filters[key as keyof AlertFilters];
    if (typeof value === 'string' && value) params.set(key, value);
  }
  for (const key of FILTER_QUERY_KEYS) {
    const value = filters[key as keyof AlertFilters];
    if (Array.isArray(value)) {
      value.forEach((item) => {
        if (item) params.append(key, String(item));
      });
    }
  }
  if (filters.page && filters.page > 1) params.set('page', String(filters.page));
  return params;
}

export function filtersFromSearchParams(params: URLSearchParams): AlertFilters {
  const out: AlertFilters = {};
  const search = params.get('search');
  if (search) out.search = search;
  for (const key of FILTER_STRING_KEYS) {
    const value = params.get(key);
    if (value) (out as Record<string, unknown>)[key] = value;
  }
  for (const key of FILTER_QUERY_KEYS) {
    const values = params.getAll(key).filter(Boolean);
    if (values.length > 0) (out as Record<string, unknown>)[key] = values;
  }
  const page = Number(params.get('page'));
  if (Number.isFinite(page) && page > 1) out.page = page;
  return out;
}
