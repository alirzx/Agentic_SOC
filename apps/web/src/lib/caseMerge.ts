import { request } from './api';

export interface CaseOperationCard {
  id: string;
  case_number: string | null;
  title: string;
  severity: string;
  status: string;
  distinct_alerts: number;
  alert_count: number;
  occurrences: number;
  time_first: string | null;
  time_last: string | null;
  membership_revision: string;
  rules: string[];
  techniques: string[];
}

export interface ScoreComponents {
  entity_overlap?: number;
  temporal_continuity?: number;
  graph_path?: number;
  technique_continuity?: number;
  rule_family?: number;
  conflict_penalty?: number;
  separation?: number;
  cohesion?: number;
  size_balance?: number;
}

export interface OperationScore {
  total: number;
  raw_total?: number;
  actionable_total?: number;
  eligible?: boolean;
  eligibility?: string;
  positive_families?: string[];
  nearest_event_gap_seconds?: number | null;
  components: ScoreComponents;
}

export interface ScoreChanges {
  projected: true;
  before: Record<string, number>;
  after: Record<string, number>;
  delta: Record<string, number>;
}

export interface SharedEntity {
  kind: string;
  value: string;
  alerts_left: number;
  alerts_right: number;
}

export interface GraphLink {
  from_entity: string;
  to_entity: string;
  hops?: number | null;
  score?: number;
}

export interface CandidateConflict {
  code: string;
  detail?: string;
}

export interface MergeCandidate {
  candidate_id: string;
  pair_id: string;
  rank?: number;
  action: 'merge';
  left: CaseOperationCard;
  right: CaseOperationCard;
  score: OperationScore;
  verdict: 'merge' | 'hold' | 'reject' | string;
  confidence: number;
  rationale: string;
  rationale_source: string;
  rationale_meta?: {
    model?: string | null;
    prompt_version?: string;
    evidence_hash?: string;
    fallback_reason?: string | null;
  };
  score_changes: ScoreChanges;
  shared_entities: SharedEntity[];
  graph_links: GraphLink[];
  conflicts: CandidateConflict[];
  data_quality: Record<string, unknown>;
  review_required: true;
  assessment_status?: string;
  assessment_message?: string;
  schema_version?: string;
  left_case_id?: string;
  right_case_id?: string;
  generated_at?: string;
  engine?: Record<string, unknown>;
  recommendation?: Record<string, unknown>;
}

export interface SplitGroup {
  group_id: string;
  alert_ids: string[];
  label: string;
  alert_count: number;
  severity: string;
  host: string;
  rule_name: string;
  time_first: string | null;
  time_last: string | null;
  mitre_techniques: string[];
}

export interface SplitProposal {
  schema_version: string;
  case_id: string;
  generated_at?: string | null;
  membership_revision?: string;
  engine: { name: string; version: number; tkg_available: boolean };
  groups: SplitGroup[];
  unassigned_alert_ids: string[];
  data_quality: {
    evidence_mode: string;
    alerts_total: number;
    alerts_sampled: number;
    alerts_missing: number;
  };
  review_required: true;
}

export interface SplitSuggestion {
  candidate_id: string;
  rank?: number;
  action: 'split';
  verdict: 'split' | 'hold' | 'reject' | string;
  score: OperationScore;
  groups: SplitGroup[];
  rationale: string;
  rationale_source: string;
  rationale_meta?: MergeCandidate['rationale_meta'];
  score_changes: ScoreChanges;
  separating_factors: Array<{ kind: string; value: string; left: number; right: number }>;
  data_quality: Record<string, unknown>;
  review_required: true;
}

export interface MergeCandidatesResponse {
  items: MergeCandidate[];
  next_cursor: string | null;
  not_shown?: Record<string, number>;
}

export interface ActionSuggestions<T> {
  schema_version: string;
  case_id: string;
  action: 'merge' | 'split';
  engine: { name: string; version: number; tkg_available: boolean };
  candidates: T[];
  not_shown: Record<string, number>;
  review_required: true;
}

export interface AssessmentJob {
  job_id: string;
  state: 'queued' | 'running' | 'done' | 'failed' | string;
  stage: string;
  left_case_id: string;
  right_case_id: string;
  elapsed_ms: number;
  result?: MergeCandidate | null;
  error?: string | null;
}

const base = '/api/v1/cases';

export const caseMergeApi = {
  candidates: (caseId?: string, limit = 50, minScore = 45, includeClosed = false) =>
    request<MergeCandidatesResponse>(`${base}/merge-candidates`, {
      params: {
        case_id: caseId,
        include_closed: includeClosed,
        limit,
        min_score: minScore,
      },
    }),

  mergeSuggestions: (caseId: string, limit = 3, locale = 'en') =>
    request<ActionSuggestions<MergeCandidate>>(
      `${base}/${encodeURIComponent(caseId)}/merge-suggestions`,
      { params: { limit, locale } },
    ),

  splitSuggestions: (caseId: string, limit = 2, locale = 'en') =>
    request<ActionSuggestions<SplitSuggestion>>(
      `${base}/${encodeURIComponent(caseId)}/split-suggestions`,
      { params: { limit, locale } },
    ),

  splitProposal: (caseId: string) =>
    request<SplitProposal>(`${base}/${encodeURIComponent(caseId)}/split-proposal`),

  startAssessment: (leftCaseId: string, rightCaseId: string, useTkg = true) =>
    request<AssessmentJob>(`${base}/${encodeURIComponent(leftCaseId)}/merge-assessments`, {
      method: 'POST',
      body: JSON.stringify({ right_case_id: rightCaseId, use_tkg: useTkg }),
    }),

  assessmentJob: (jobId: string) =>
    request<AssessmentJob>(`${base}/merge-assessments/${encodeURIComponent(jobId)}`),

  merge: (
    sourceCaseId: string,
    body: {
      target_case_id: string;
      expected_source_alerts: number;
      expected_source_revision?: string;
      expected_target_alerts?: number;
      expected_target_revision?: string;
      reason: string;
      method?: 'manual' | 'tkg_suggested' | 'api';
      assessment?: Record<string, unknown>;
    },
  ) =>
    request<Record<string, unknown>>(`${base}/${encodeURIComponent(sourceCaseId)}/merge`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  unmerge: (sourceCaseId: string) =>
    request<Record<string, unknown>>(`${base}/${encodeURIComponent(sourceCaseId)}/unmerge`, {
      method: 'POST',
    }),

  split: (
    caseId: string,
    body: {
      groups: Array<{ alert_ids: string[]; title?: string; severity?: string }>;
      expected_parent_alerts: number;
      expected_parent_revision?: string;
      reason: string;
      allow_singleton: boolean;
    },
  ) =>
    request<Record<string, unknown>>(`${base}/${encodeURIComponent(caseId)}/split`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),

  unsplit: (childCaseId: string) =>
    request<Record<string, unknown>>(`${base}/${encodeURIComponent(childCaseId)}/unsplit`, {
      method: 'POST',
    }),

  dismiss: (leftCaseId: string, rightCaseId: string) =>
    request<{ dismissed: boolean }>(`${base}/merge-candidates/dismiss`, {
      method: 'POST',
      body: JSON.stringify({ left_case_id: leftCaseId, right_case_id: rightCaseId }),
    }),
};
