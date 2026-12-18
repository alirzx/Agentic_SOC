"""Security-content entity typing for the generated correlation catalog."""

from __future__ import annotations

from pathlib import Path

from app.scripts.build_rule_catalog import build_entry


def _detection(tmp_path: Path, *, fields: list[str], threat_objects: list[dict[str, str]]):
    root = tmp_path / "detections"
    path = root / "network" / "typed_entities.yml"
    path.parent.mkdir(parents=True)
    threat_yaml = "\n".join(
        f"  - field: {item['field']}\n    type: {item['type']}"
        for item in threat_objects
    )
    projected_fields = " ".join(fields)
    path.write_text(
        "\n".join(
            (
                "name: Typed Entity Detection",
                "id: 11111111-1111-4111-8111-111111111111",
                "category: network",
                "security_domain: network",
                f"search: '| table {projected_fields}'",
                "threat_objects:",
                threat_yaml,
            )
        ),
        encoding="utf-8",
    )
    return path, root


def test_typed_threat_object_adds_missing_field_kind(tmp_path: Path):
    path, root = _detection(
        tmp_path,
        fields=["src", "http_client"],
        threat_objects=[{"field": "http_client", "type": "http_user_agent"}],
    )

    entry = build_entry(path, root)

    assert entry is not None
    assert entry["field_kinds"]["http_client"] == "user_agent"
    assert entry["key_columns_by_kind"]["user_agent"] == ["http_client"]
    assert entry["threat_object_types"] == {"http_client": "http_user_agent"}


def test_specific_field_name_wins_over_generic_threat_object_type(tmp_path: Path):
    path, root = _detection(
        tmp_path,
        fields=["dest", "command"],
        threat_objects=[{"field": "command", "type": "process"}],
    )

    entry = build_entry(path, root)

    assert entry is not None
    assert entry["field_kinds"]["command"] == "command"
    assert entry["threat_object_types"] == {"command": "process"}


def test_declared_address_type_wins_for_ambiguous_network_field(tmp_path: Path):
    path, root = _detection(
        tmp_path,
        fields=["src", "count"],
        threat_objects=[{"field": "src", "type": "ip_address"}],
    )

    entry = build_entry(path, root)

    assert entry is not None
    assert entry["field_kinds"]["src"] == "ip"
    assert entry["observation_shape"] == "network_flow"
    assert entry["observation_key_columns"] == ["src"]
    assert entry["threat_object_types"] == {"src": "ip_address"}
