"""Unit tests for soft-dedup TP → canonical winner propagation helpers."""

from __future__ import annotations

import uuid

from app.services.canonical_disposition import _winner_ids_from_tags


def test_winner_ids_from_tag_list():
    winner = uuid.uuid4()
    tags = [
        "deduplicated",
        f"deduplicated_into:{winner}",
        "occurrence_of_logical_alert",
        f"deduplicated_into:{winner}",  # duplicate tag noise
    ]
    assert _winner_ids_from_tags(tags) == [winner]


def test_winner_ids_ignores_garbage():
    assert _winner_ids_from_tags(["deduplicated_into:not-a-uuid", "false_positive"]) == []
    assert _winner_ids_from_tags(None) == []
    assert _winner_ids_from_tags({}) == []
