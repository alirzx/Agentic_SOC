import { request } from './api';

export interface GraphBinding {
  enabled: boolean;
  state: string;
  workspace_id: string;
  knowledge_base: { id: string; name: string } | null;
  refresh_seconds: number | null;
}

export interface KnowledgeNode {
  id: string;
  name: string;
  degree: number;
  type_key: string | null;
  type_label: string | null;
  color: string;
  shape: string;
  disambiguator?: string | null;
}

export interface KnowledgeEdge {
  id: string;
  source: string;
  target: string;
  predicate: string | null;
  label: string | null;
  derived: boolean;
  contested?: boolean;
  blocked?: boolean;
  inferred?: boolean;
  holds_from?: string | null;
  holds_to?: string | null;
}

export interface KnowledgeGraph {
  nodes: KnowledgeNode[];
  edges: KnowledgeEdge[];
  total_nodes?: number;
  total_edges?: number;
}

export interface EntityMatches {
  entities: KnowledgeNode[];
  total: number;
}

export interface GraphFact {
  id: string;
  direction: 'in' | 'out';
  predicate_key: string | null;
  predicate_label: string | null;
  other_id: string | null;
  other_name: string | null;
  object_value: unknown;
  evidence_count: number;
  holds_from: string | null;
  holds_to: string | null;
}

export interface GraphEvidence {
  quote: string | null;
  filename: string;
  doc_version: number;
  stale: boolean;
  document_deleted: boolean;
}

export interface GraphProofStep {
  seq: number;
  fact_id: string;
  subject: string;
  predicate: string | null;
  object: string | null;
  evidence: GraphEvidence[];
  premises: GraphProofStep[];
}

export interface EntityInspector {
  entity: KnowledgeNode;
  names: { fact_id: string; name: string }[];
  facts: GraphFact[];
  derived: { id: string; predicate: string | null; object: string | null }[];
  blocked: { violation_id: string; predicate: string | null; object: string | null }[];
}

export interface GraphHistory {
  events: { fact_id: string | null; at: string; kind: string; predicate_label: string | null; other_name: string | null }[];
  total: number;
}

export interface GraphOntology {
  entity_types: { id: string; key: string; label: string; color: string | null; shape: string | null }[];
  relation_types: { id: string; key: string; label: string }[];
}

export type GraphParams = Record<string, string | number | undefined>;

export function graphRead<T>(workspace: string, route: string, params: GraphParams, signal: AbortSignal) {
  return request<T>(`/api/v1/tkg${route}`, {
    params,
    signal,
    headers: { 'X-Tenant-Id': workspace },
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
