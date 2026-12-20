"""Public graph schemas projected from the native TKG read contracts.

Document metadata, fact qualifiers, rule definitions and evidence anchors retain
only their documented fields or JSON-valued extension points.
"""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, FiniteFloat, JsonValue, StrictBool, StrictInt, StrictStr


class PublicGraphModel(BaseModel):
    model_config = ConfigDict(extra="ignore")


class FactContest(PublicGraphModel):
    kind: StrictStr
    ref_id: UUID
    derived: StrictStr | None = None


class KB(PublicGraphModel):
    id: UUID
    workspace_id: UUID | None = None
    name: StrictStr
    kind: StrictStr | None = None
    description: StrictStr | None = None
    visibility: StrictStr | None = None
    is_default: StrictBool | None = None
    auto_extend_ontology: StrictBool | None = None
    materialize_inferences: StrictBool | None = None
    auto_type_resolution: StrictBool | None = None
    governance: StrictBool | None = None
    governance_since: StrictStr | None = None
    inference_interval_minutes: StrictInt | None = None
    last_inference_at: StrictStr | None = None
    ontology_lang: StrictStr | None = None
    data_description: StrictStr | None = None
    data_questions: JsonValue | None = None
    data_conventions: StrictStr | None = None
    created_at: StrictStr | None = None
    updated_at: StrictStr | None = None
    my_role: StrictStr | None = None


class FactQualifier(PublicGraphModel):
    qualifier_type_id: UUID
    key: StrictStr
    label: StrictStr
    value: JsonValue | None = None
    entity_id: UUID | None = None
    entity_name: StrictStr | None = None


class GraphNode(PublicGraphModel):
    id: UUID
    name: StrictStr
    type_key: StrictStr | None
    type_label: StrictStr | None
    color: StrictStr
    shape: StrictStr
    degree: StrictInt
    disambiguator: StrictStr | None = None


class GraphEdge(PublicGraphModel):
    id: UUID
    source: UUID
    target: UUID
    predicate: StrictStr | None
    label: StrictStr | None
    said_as: StrictStr | None = None
    inferred: StrictBool | None = None
    derived: StrictBool | None = None
    qualifiers: list[FactQualifier] | None = None
    rule: StrictStr | None = None
    premises: list[UUID] | None = None
    valid_from: StrictStr | None = None
    valid_to: StrictStr | None = None
    holds_from: StrictStr | None = None
    holds_to: StrictStr | None = None
    confidence: FiniteFloat | None = None
    contested: StrictBool | None = None
    blocked: StrictBool | None = None


class GraphName(PublicGraphModel):
    fact_id: UUID
    name: StrictStr
    canonical: StrictBool | None = None
    recorded_at: StrictStr | None = None
    valid_from: StrictStr | None = None
    valid_from_precision: StrictStr | None = None
    valid_to: StrictStr | None = None
    valid_to_precision: StrictStr | None = None
    document_ids: list[UUID] | None = None
    evidence_count: StrictInt | None = None


class GraphFact(PublicGraphModel):
    id: UUID
    said_as: StrictStr | None = None
    recorded_at: StrictStr | None = None
    invalidated_at: StrictStr | None = None
    supersedes: UUID | None = None
    document_ids: list[UUID] | None = None
    direction: Literal["in", "out"]
    predicate_key: StrictStr | None
    predicate_label: StrictStr | None
    inferred: StrictBool | None = None
    temporal: StrictStr | None = None
    other_id: UUID | None
    other_name: StrictStr | None
    other_type: StrictStr | None = None
    object_value: JsonValue | None
    qualifiers: list[FactQualifier] | None = None
    valid_from: StrictStr | None = None
    valid_to: StrictStr | None = None
    valid_from_precision: StrictStr | None = None
    valid_to_precision: StrictStr | None = None
    holds_from: StrictStr | None
    holds_to: StrictStr | None
    attested_by: StrictStr | None = None
    confidence: FiniteFloat | None = None
    evidence_count: StrictInt
    stale: StrictBool | None = None
    corrected: StrictBool | None = None
    end_derived: StrictBool | None = None
    time_corrected: StrictBool | None = None
    corrected_ends: StrictStr | None = None
    closed_by_id: UUID | None = None
    closed_by: StrictStr | None = None
    closed_by_value: JsonValue | None = None
    correction_note: StrictStr | None = None
    last_evidence_time: StrictStr | None = None
    contested: FactContest | None = None


class HistoryEvent(PublicGraphModel):
    fact_id: UUID | None
    at: StrictStr
    kind: StrictStr
    direction: StrictStr | None = None
    predicate_label: StrictStr | None
    other_name: StrictStr | None
    object_value: JsonValue | None = None
    valid_from: StrictStr | None = None
    valid_to: StrictStr | None = None
    valid_from_precision: StrictStr | None = None
    valid_to_precision: StrictStr | None = None
    confidence: FiniteFloat | None = None
    actor_name: StrictStr | None = None
    action: StrictStr | None = None
    document_id: UUID | None = None
    filename: StrictStr | None = None
    quote: StrictStr | None = None
    from_type_label: StrictStr | None = None
    to_type_label: StrictStr | None = None


class EntityType(PublicGraphModel):
    id: UUID
    key: StrictStr
    label: StrictStr
    color: StrictStr | None = None
    shape: StrictStr | None = None
    builtin: StrictBool | None = None
    parents: list[UUID] | None = None
    primary_parent: UUID | None = None
    disjoint: list[UUID] | None = None
    description: StrictStr | None = None
    usage: StrictInt | None = None


class RelationType(PublicGraphModel):
    id: UUID
    key: StrictStr
    label: StrictStr
    temporal: StrictStr | None = None
    functional: StrictBool | None = None
    inverse_functional: StrictBool | None = None
    is_transitive: StrictBool | None = None
    is_symmetric: StrictBool | None = None
    is_asymmetric: StrictBool | None = None
    is_irreflexive: StrictBool | None = None
    inverse_of: UUID | None = None
    sub_property_of: UUID | None = None
    builtin: StrictBool | None = None
    description: StrictStr | None = None
    kind: StrictStr | None = None
    domains: list[UUID] | None = None
    ranges: list[UUID] | None = None
    qualifiers: list[UUID] | None = None
    datatype: StrictStr | None = None
    unit: StrictStr | None = None
    usage: StrictInt | None = None


class EvidenceItem(PublicGraphModel):
    proposed_predicate: StrictStr | None = None
    quote: StrictStr | None
    chunk_id: UUID | None = None
    document_id: UUID | None = None
    filename: StrictStr
    seq: StrictInt | None = None
    doc_version: StrictInt
    stale: StrictBool
    document_deleted: StrictBool
    origin: StrictStr | None = None
    origin_model: StrictStr | None = None
    anchor: JsonValue | None = None


class DerivedFact(PublicGraphModel):
    id: UUID
    predicate_id: UUID | None = None
    object_value: JsonValue | None = None
    rule_id: UUID | None = None
    attribute_rule_id: UUID | None = None
    invalidated_at: StrictStr | None = None
    valid_from_precision: StrictStr | None = None
    valid_to_precision: StrictStr | None = None
    subject_id: UUID | None = None
    subject: StrictStr | None = None
    object_id: UUID | None = None
    object: StrictStr
    predicate: StrictStr
    rule: StrictStr | None = None
    rule_name: StrictStr | None = None
    rule_version: StrictInt | None = None
    rule_definition: JsonValue | None = None
    valid_from: StrictStr | None = None
    valid_to: StrictStr | None = None
    confidence: FiniteFloat | None = None
    derived_at: StrictStr | None = None
    premises: list[StrictStr] | None = None


class BlockedDerivation(PublicGraphModel):
    violation_id: UUID
    subject_id: UUID | None = None
    subject: StrictStr | None = None
    object_id: UUID | None = None
    object: StrictStr
    predicate: StrictStr
    rule: StrictStr | None = None
    via_label: StrictStr | None = None
    valid_from: StrictStr | None = None
    valid_to: StrictStr | None = None
    against_fact: UUID | None = None
    against_text: StrictStr | None = None
    premises: list[UUID] | None = None


class ProofStep(PublicGraphModel):
    seq: StrictInt
    fact_id: UUID
    derived: StrictBool | None = None
    subject_id: UUID | None = None
    subject: StrictStr
    predicate_id: UUID | None = None
    predicate: StrictStr | None
    object_id: UUID | None = None
    object: StrictStr | None
    valid_from: StrictStr | None = None
    valid_to: StrictStr | None = None
    confidence: FiniteFloat | None = None
    retracted: StrictBool | None = None
    evidence: list[EvidenceItem]
    premises: list[ProofStep]


class DerivedProof(PublicGraphModel):
    derived: DerivedFact
    steps: list[ProofStep]


class Neighborhood(PublicGraphModel):
    nodes: list[GraphNode]
    edges: list[GraphEdge]


class Overview(Neighborhood):
    total_nodes: StrictInt
    total_edges: StrictInt


class EntitySearch(PublicGraphModel):
    entities: list[GraphNode]
    total: StrictInt


class EntityDetail(PublicGraphModel):
    entity: GraphNode
    facts: list[GraphFact]
    names: list[GraphName]
    derived: list[DerivedFact]
    blocked: list[BlockedDerivation]
    same_name: list[GraphNode]


class History(PublicGraphModel):
    events: list[HistoryEvent]
    total: StrictInt


class Ontology(PublicGraphModel):
    entity_types: list[EntityType]
    relation_types: list[RelationType]


class Evidence(PublicGraphModel):
    evidence: list[EvidenceItem]


class Proof(PublicGraphModel):
    proof: DerivedProof | None


class ViolationProof(PublicGraphModel):
    steps: list[ProofStep] | None
