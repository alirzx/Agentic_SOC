import { request } from './api';

export interface GraphBinding {
  enabled: boolean;
  state: string;
  workspace_id: string;
  knowledge_base: { id: string; name: string } | null;
  refresh_seconds: number | null;
  binding_generation?: string | null;
}

export type GraphJson = string | number | boolean | null | GraphJson[] | { [key: string]: GraphJson };

export interface FactContest {
  kind: string;
  ref_id: string;
  derived?: string | null;
}

export interface GraphKB {
  id: string;
  workspace_id?: string | null;
  name: string;
  kind?: string | null;
  description?: string | null;
  visibility?: string | null;
  is_default?: boolean | null;
  auto_extend_ontology?: boolean | null;
  materialize_inferences?: boolean | null;
  auto_type_resolution?: boolean | null;
  governance?: boolean | null;
  governance_since?: string | null;
  inference_interval_minutes?: number | null;
  last_inference_at?: string | null;
  ontology_lang?: string | null;
  data_description?: string | null;
  data_questions?: GraphJson | null;
  data_conventions?: string | null;
  created_at?: string | null;
  updated_at?: string | null;
  my_role?: string | null;
}

export interface FactQualifier {
  qualifier_type_id: string;
  key: string;
  label: string;
  value?: GraphJson | null;
  entity_id?: string | null;
  entity_name?: string | null;
}

export interface KnowledgeNode {
  id: string;
  name: string;
  type_key: string | null;
  type_label: string | null;
  color: string;
  shape: string;
  degree: number;
  disambiguator?: string | null;
}

export interface KnowledgeEdge {
  id: string;
  source: string;
  target: string;
  predicate: string | null;
  label: string | null;
  said_as?: string | null;
  inferred?: boolean | null;
  derived?: boolean | null;
  qualifiers?: FactQualifier[] | null;
  rule?: string | null;
  premises?: string[] | null;
  valid_from?: string | null;
  valid_to?: string | null;
  holds_from?: string | null;
  holds_to?: string | null;
  confidence?: number | null;
  contested?: boolean | null;
  blocked?: boolean | null;
}

export interface GraphName {
  fact_id: string;
  name: string;
  canonical?: boolean | null;
  recorded_at?: string | null;
  valid_from?: string | null;
  valid_from_precision?: string | null;
  valid_to?: string | null;
  valid_to_precision?: string | null;
  document_ids?: string[] | null;
  evidence_count?: number | null;
}

export interface GraphFact {
  id: string;
  said_as?: string | null;
  recorded_at?: string | null;
  invalidated_at?: string | null;
  supersedes?: string | null;
  document_ids?: string[] | null;
  direction: 'in' | 'out';
  predicate_key: string | null;
  predicate_label: string | null;
  inferred?: boolean | null;
  temporal?: string | null;
  other_id: string | null;
  other_name: string | null;
  other_type?: string | null;
  object_value: GraphJson | null;
  qualifiers?: FactQualifier[] | null;
  valid_from?: string | null;
  valid_to?: string | null;
  valid_from_precision?: string | null;
  valid_to_precision?: string | null;
  holds_from: string | null;
  holds_to: string | null;
  attested_by?: string | null;
  confidence?: number | null;
  evidence_count: number;
  stale?: boolean | null;
  corrected?: boolean | null;
  end_derived?: boolean | null;
  time_corrected?: boolean | null;
  corrected_ends?: string | null;
  closed_by_id?: string | null;
  closed_by?: string | null;
  closed_by_value?: GraphJson | null;
  correction_note?: string | null;
  last_evidence_time?: string | null;
  contested?: FactContest | null;
}

export interface HistoryEvent {
  fact_id: string | null;
  at: string;
  kind: string;
  direction?: string | null;
  predicate_label: string | null;
  other_name: string | null;
  object_value?: GraphJson | null;
  valid_from?: string | null;
  valid_to?: string | null;
  valid_from_precision?: string | null;
  valid_to_precision?: string | null;
  confidence?: number | null;
  actor_name?: string | null;
  action?: string | null;
  document_id?: string | null;
  filename?: string | null;
  quote?: string | null;
  from_type_label?: string | null;
  to_type_label?: string | null;
}

export interface EntityType {
  id: string;
  key: string;
  label: string;
  color?: string | null;
  shape?: string | null;
  builtin?: boolean | null;
  parents?: string[] | null;
  primary_parent?: string | null;
  disjoint?: string[] | null;
  description?: string | null;
  usage?: number | null;
}

export interface RelationType {
  id: string;
  key: string;
  label: string;
  temporal?: string | null;
  functional?: boolean | null;
  inverse_functional?: boolean | null;
  is_transitive?: boolean | null;
  is_symmetric?: boolean | null;
  is_asymmetric?: boolean | null;
  is_irreflexive?: boolean | null;
  inverse_of?: string | null;
  sub_property_of?: string | null;
  builtin?: boolean | null;
  description?: string | null;
  kind?: string | null;
  domains?: string[] | null;
  ranges?: string[] | null;
  qualifiers?: string[] | null;
  datatype?: string | null;
  unit?: string | null;
  usage?: number | null;
}

export interface GraphEvidence {
  proposed_predicate?: string | null;
  quote: string | null;
  chunk_id?: string | null;
  document_id?: string | null;
  filename: string;
  seq?: number | null;
  doc_version: number;
  stale: boolean;
  document_deleted: boolean;
  origin?: string | null;
  origin_model?: string | null;
  anchor?: GraphJson | null;
}

export interface DerivedFact {
  id: string;
  predicate_id?: string | null;
  object_value?: GraphJson | null;
  rule_id?: string | null;
  attribute_rule_id?: string | null;
  invalidated_at?: string | null;
  valid_from_precision?: string | null;
  valid_to_precision?: string | null;
  subject_id?: string | null;
  subject?: string | null;
  object_id?: string | null;
  object: string;
  predicate: string;
  rule?: string | null;
  rule_name?: string | null;
  rule_version?: number | null;
  rule_definition?: GraphJson | null;
  valid_from?: string | null;
  valid_to?: string | null;
  confidence?: number | null;
  derived_at?: string | null;
  premises?: string[] | null;
}

export interface BlockedDerivation {
  violation_id: string;
  subject_id?: string | null;
  subject?: string | null;
  object_id?: string | null;
  object: string;
  predicate: string;
  rule?: string | null;
  via_label?: string | null;
  valid_from?: string | null;
  valid_to?: string | null;
  against_fact?: string | null;
  against_text?: string | null;
  premises?: string[] | null;
}

export interface GraphProofStep {
  seq: number;
  fact_id: string;
  derived?: boolean | null;
  subject_id?: string | null;
  subject: string;
  predicate_id?: string | null;
  predicate: string | null;
  object_id?: string | null;
  object: string | null;
  valid_from?: string | null;
  valid_to?: string | null;
  confidence?: number | null;
  retracted?: boolean | null;
  evidence: GraphEvidence[];
  premises: GraphProofStep[];
}

export interface DerivedProof {
  derived: DerivedFact;
  steps: GraphProofStep[];
}

export interface KnowledgeGraph {
  nodes: KnowledgeNode[];
  edges: KnowledgeEdge[];
  total_nodes?: number;
  total_edges?: number;
}

export interface GraphOverview extends KnowledgeGraph {
  total_nodes: number;
  total_edges: number;
}

export interface EntityMatches {
  entities: KnowledgeNode[];
  total: number;
}

export interface EntityInspector {
  entity: KnowledgeNode;
  facts: GraphFact[];
  names: GraphName[];
  derived: DerivedFact[];
  blocked: BlockedDerivation[];
  same_name: KnowledgeNode[];
}

export interface GraphHistory {
  events: HistoryEvent[];
  total: number;
}

export interface GraphOntology {
  entity_types: EntityType[];
  relation_types: RelationType[];
}

export interface GraphEvidenceResponse {
  evidence: GraphEvidence[];
}

export interface GraphDerivedProofResponse {
  proof: DerivedProof | null;
}

export interface GraphViolationProofResponse {
  steps: GraphProofStep[] | null;
}

export type GraphParams = Record<string, string | number | undefined>;

export function graphRead<T>(workspace: string, route: string, params: GraphParams, signal: AbortSignal, binding?: string | null) {
  return request<T>(`/api/v1/tkg${route}`, {
    params,
    signal,
    headers: { 'X-Tenant-Id': workspace, ...(binding && { 'X-Graph-Binding': binding }) },
  });
}

export function displayGraphName(name: string | null | undefined) {
  return !name || /^soorin:[a-z_]+:[0-9a-f]{24,}$/i.test(name.trim()) ? 'Unnamed entity' : name;
}

export function graphEdgeKind(edge: KnowledgeEdge) {
  if (edge.blocked) return 'Blocked';
  if (edge.contested) return 'Contested';
  if (edge.derived) return 'Derived';
  if (edge.inferred) return 'Open predicate';
  return 'Ontology relation';
}
