from __future__ import annotations

from uuid import UUID

from app.scripts.reconcile_canonical_occurrences import parse_canonical_id


CANONICAL_ID = UUID("11111111-2222-4333-8444-555555555555")


def test_parse_canonical_id_from_legacy_tag() -> None:
    assert parse_canonical_id([f"deduplicated_into:{CANONICAL_ID}"]) == CANONICAL_ID


def test_parse_canonical_id_from_canonical_tag() -> None:
    assert parse_canonical_id([f"canonical_alert:{CANONICAL_ID}"]) == CANONICAL_ID


def test_parse_canonical_id_from_dict_tags() -> None:
    assert parse_canonical_id({"deduplicated_into": str(CANONICAL_ID)}) == CANONICAL_ID


def test_parse_canonical_id_ignores_unrelated_tags() -> None:
    assert parse_canonical_id(["deduplicated", "occurrence_of_logical_alert"] ) is None
