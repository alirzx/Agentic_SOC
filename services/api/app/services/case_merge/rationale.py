"""Bounded deterministic rationale generated from one candidate's evidence."""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from typing import Any

MAX_RATIONALE_CHARS = 1200


def evidence_hash(evidence: Mapping[str, Any]) -> str:
    encoded = json.dumps(evidence, sort_keys=True, default=str, ensure_ascii=True)
    return "sha256:" + hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _percentage(value: Any) -> str:
    return f"{float(value or 0) * 100:.0f}%"


def _bounded(paragraph_one: str, paragraph_two: str) -> str:
    text = paragraph_one.strip() + "\n\n" + paragraph_two.strip()
    if len(text) <= MAX_RATIONALE_CHARS:
        return text
    return text[: MAX_RATIONALE_CHARS - 3].rstrip() + "..."


def merge_rationale(
    *,
    left: Mapping[str, Any],
    right: Mapping[str, Any],
    shared_entities: Sequence[Mapping[str, Any]],
    graph_links: Sequence[Mapping[str, Any]],
    conflicts: Sequence[Mapping[str, Any]],
    score_changes: Mapping[str, Any],
    evidence_mode: str,
) -> str:
    shared_text = ", ".join(
        f"{entity.get('kind')}:{entity.get('value')}"
        for entity in shared_entities[:3]
    ) or "none"
    paragraph_one = (
        f"Case {left.get('label')} ({left.get('alerts')} alerts) and case "
        f"{right.get('label')} ({right.get('alerts')} alerts) share "
        f"{len(shared_entities)} distinguishing entities, including {shared_text}. "
        "The overlap is consistent with one continuing investigation when combined "
        "with the displayed timing and rule evidence."
    )
    valid_hops = [
        int(link["hops"])
        for link in graph_links
        if isinstance(link.get("hops"), int)
    ]
    if valid_hops:
        paragraph_one += f" The TKG found a graph path of {min(valid_hops)} hop(s)."

    before = score_changes.get("before") or {}
    after = score_changes.get("after") or {}
    risk = "No conflict was recorded." if not conflicts else f"{len(conflicts)} conflict(s) require review."
    paragraph_two = (
        "Applying the action would change the case count from 2 to 1; projected purity "
        f"changes from {_percentage(before.get('purity'))} to {_percentage(after.get('purity'))} "
        f"and cohesion from {_percentage(before.get('cohesion'))} to "
        f"{_percentage(after.get('cohesion'))}. {risk} Evidence mode: {evidence_mode}. "
        "The scores are projected and analyst confirmation is still required."
    )
    return _bounded(paragraph_one, paragraph_two)


def split_rationale(
    *,
    group_labels: Sequence[str],
    score_changes: Mapping[str, Any],
    separation_score: float,
    evidence_mode: str,
) -> str:
    labels = ", ".join(str(value) for value in group_labels[:3]) or "no labelled groups"
    paragraph_one = (
        f"The case separates into {len(group_labels)} behavioural clusters ({labels}). "
        f"Cross-group affinity is {separation_score:.2f}; lower values mean the groups "
        "are less likely to represent one continuous activity."
    )
    before = score_changes.get("before") or {}
    after = score_changes.get("after") or {}
    paragraph_two = (
        "Applying the proposed split would move alert ownership without deleting evidence. "
        f"Projected purity changes from {_percentage(before.get('purity'))} to "
        f"{_percentage(after.get('purity'))} and cohesion from "
        f"{_percentage(before.get('cohesion'))} to {_percentage(after.get('cohesion'))}. "
        f"Evidence mode: {evidence_mode}. Analyst confirmation is required."
    )
    return _bounded(paragraph_one, paragraph_two)
