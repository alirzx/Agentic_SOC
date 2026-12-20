from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Iterable, Mapping, Sequence

from app._vendor.correlation_core import (
    EvidenceFamily,
    classify_evidence_families,
    is_ambient_account,
)


class MergeEligibility(StrEnum):
    ELIGIBLE = "eligible"
    WEAK_AMBIENT_IDENTITY = "weak_ambient_identity"
    UNRESOLVED_PRIVATE_IP = "unresolved_private_ip"
    INSUFFICIENT_FAMILIES = "insufficient_families"


@dataclass(frozen=True)
class MergeEvidenceResult:
    eligible: bool
    eligibility: MergeEligibility
    positive_families: tuple[EvidenceFamily, ...]
    family_weights: Mapping[EvidenceFamily, int]
    corroborated_entity_overlap: float
    shared_entities: tuple[dict[str, Any], ...]


def _shared_entity_token(entity: Mapping[str, Any]) -> tuple[str, str] | None:
    kind = str(entity.get("kind") or "").strip().lower()
    value = str(entity.get("value") or "").strip()
    if not kind or not value:
        return None

    kind_map = {
        "host": "host",
        "domain": "domain",
        "user": "user",
        "ip": "ip",
        "url": "url",
        "hash": "hash",
        "process": "process",
        "process_guid": "process_guid",
        "process_name": "process",
        "file": "file",
        "registry": "registry",
        "registry_key": "registry",
        "command": "command",
    }
    token_kind = kind_map.get(kind)
    if token_kind is None:
        return None
    return token_kind, f"{token_kind}:{value}"


def evaluate_merge_evidence(
    shared_entities: Iterable[Mapping[str, Any]],
    *,
    techniques: Sequence[str] = (),
) -> MergeEvidenceResult:
    shared_tuple = tuple(dict(entity) for entity in shared_entities)
    tokens: list[str] = []
    weights: dict[str, int] = {}
    resolved_assets: set[str] = set()

    for entity in shared_tuple:
        converted = _shared_entity_token(entity)
        if converted is None:
            continue
        kind, token = converted
        tokens.append(token)
        if kind == "host":
            weights[token] = 2
            resolved_assets.add(token)
        elif kind == "domain":
            weights[token] = 2
            resolved_assets.add(token)
        elif kind == "user":
            weights[token] = 0 if is_ambient_account(str(entity.get("value") or "")) else 1
        elif kind in {"process_guid", "hash", "file", "registry", "command"}:
            weights[token] = 3
        elif kind == "process":
            weights[token] = 1
        else:
            weights[token] = 2

    for technique in dict.fromkeys(str(value).strip().upper() for value in techniques if str(value).strip()):
        token = f"technique:{technique}"
        tokens.append(token)
        weights[token] = 2

    result = classify_evidence_families(
        tuple(tokens),
        token_weights=weights,
        resolved_asset_tokens=frozenset(resolved_assets),
    )

    positive = result.positive_families
    non_identity_weights = {
        family: result.family_weights.get(family, 0)
        for family in (
            EvidenceFamily.ASSET,
            EvidenceFamily.NETWORK,
            EvidenceFamily.PROCESS,
            EvidenceFamily.TECHNIQUE,
        )
    }

    if not positive and result.unresolved_tokens:
        eligibility = MergeEligibility.UNRESOLVED_PRIVATE_IP
        eligible = False
    elif EvidenceFamily.ASSET in positive and result.ambient_tokens:
        eligibility = MergeEligibility.WEAK_AMBIENT_IDENTITY
        eligible = False
    elif len(positive) < 2:
        eligibility = MergeEligibility.INSUFFICIENT_FAMILIES
        eligible = False
    elif not any(weight >= 2 for weight in non_identity_weights.values()):
        eligibility = MergeEligibility.INSUFFICIENT_FAMILIES
        eligible = False
    else:
        eligibility = MergeEligibility.ELIGIBLE
        eligible = True

    positive_support = len(result.supporting_tokens)
    corroborated_overlap = (
        min(1.0, positive_support / max(1, len(shared_tuple)))
        if positive_support
        else 0.0
    )

    return MergeEvidenceResult(
        eligible=eligible,
        eligibility=eligibility,
        positive_families=positive,
        family_weights=dict(result.family_weights),
        corroborated_entity_overlap=corroborated_overlap,
        shared_entities=shared_tuple,
    )
