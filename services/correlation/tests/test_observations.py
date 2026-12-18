"""Graph-based dedup: raw alerts → observations (doc §4.2)."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from app.normalizer.extract_keys import extract_keys
from app.normalizer.roles import assign_role
from app.services.observations import (
    MAX_OBSERVATION_KEY_CHARS,
    Observation,
    bounded_key,
    build_observation,
    group_observations,
    observation_signature,
)

from tests.conftest import extract_with_schema

LSASS_RULE = "ESCU - Windows Possible Credential Dumping - Rule"
THREE_CX_APP = "ESCU - Hunting 3CXDesktopApp Software - Rule"
SMB_RULE = "ESCU - Executable File Written in Administrative SMB Share - Rule"
RISK_RULE = "Risk - 24 Hour Risk Threshold Exceeded - Rule"


def make(payload, *, rule_schema=None):
    keys = extract_keys(payload, rule_schema=rule_schema) if rule_schema else extract_with_schema(payload)
    role = assign_role(
        rule_name=payload.get("rule_name"),
        alert_fields=payload.get("alert_fields"),
        techniques=keys.techniques,
    )
    return build_observation(payload, keys, alert_id=payload["alert_id"], role=role)


def test_merge_promotes_first_event_without_retaining_fallback_extremes():
    fallback = Observation(
        key="same-action",
        alert_ids=["fallback"],
        first_seen=datetime(2026, 11, 12, 12, tzinfo=UTC),
        last_seen=datetime(2026, 11, 30, 20, tzinfo=UTC),
        time_quality="alert_time_fallback",
    )
    confirmed = Observation(
        key="same-action",
        alert_ids=["confirmed"],
        first_seen=datetime(2026, 11, 29, 10, tzinfo=UTC),
        last_seen=datetime(2026, 11, 29, 11, tzinfo=UTC),
        time_quality="first_event",
    )

    merged = fallback.merge(confirmed)

    assert merged.time_quality == "first_event"
    assert merged.alert_ids == ["fallback", "confirmed"]
    assert merged.first_seen == confirmed.first_seen
    assert merged.last_seen == confirmed.last_seen


def test_build_observation_preserves_absolute_search_window():
    payload = {
        "alert_id": "a1",
        "rule_name": LSASS_RULE,
        "severity": "medium",
        "event_time": "2026-12-03T10:05:00+00:00",
        "event_time_source": "first_event",
        "time_window": {
            "earliest": "2026-12-03T09:50:00+00:00",
            "latest": "2026-12-03T10:50:00+00:00",
            "search_time": "2026-12-03T11:00:00+00:00",
            "source": "notable_info",
        },
        "alert_fields": {"dest": "srv1"},
    }

    observation = make(payload)

    assert len(observation.search_windows) == 1
    window = observation.search_windows[0]
    assert window.earliest == "2026-12-03T09:50:00+00:00"
    assert window.latest == "2026-12-03T10:50:00+00:00"
    assert window.score_contribution == 0


def test_merge_preserves_typed_entity_artifacts():
    left = Observation(
        key="same-action",
        alert_ids=["left"],
        entity_artifacts={"user_agent": ["curl/8.1"], "signature": ["sig-a"]},
    )
    right = Observation(
        key="same-action",
        alert_ids=["right"],
        entity_artifacts={"user_agent": ["curl/8.1", "wget/1.0"], "service": ["WinRM"]},
    )

    merged = left.merge(right)

    assert merged.entity_artifacts == {
        "user_agent": ["curl/8.1", "wget/1.0"],
        "signature": ["sig-a"],
        "service": ["WinRM"],
    }


def test_merge_promotes_generic_role_from_specific_evidence():
    generic = Observation(
        key="same-action",
        alert_ids=["ambiguous"],
        role="general:intrusion",
    )
    specific = Observation(
        key="same-action",
        alert_ids=["execution"],
        role="execution",
        role_family="execution",
    )

    merged = generic.merge(specific)

    assert merged.role == "execution"
    assert merged.role_family == "execution"
    assert merged.alert_ids == ["ambiguous", "execution"]


def test_first_event_observation_ignores_later_fallback_extremes():
    confirmed = Observation(
        key="same-action",
        alert_ids=["confirmed"],
        first_seen=datetime(2026, 11, 29, 10, tzinfo=UTC),
        last_seen=datetime(2026, 11, 29, 11, tzinfo=UTC),
        time_quality="first_event",
    )
    fallback = Observation(
        key="same-action",
        alert_ids=["fallback"],
        first_seen=datetime(2026, 11, 12, 12, tzinfo=UTC),
        last_seen=datetime(2026, 11, 30, 20, tzinfo=UTC),
        time_quality="alert_time_fallback",
    )

    merged = confirmed.merge(fallback)

    assert merged.time_quality == "first_event"
    assert merged.first_seen == confirmed.first_seen
    assert merged.last_seen == confirmed.last_seen


def test_lsass_identity_is_the_process_pair(by_rule):
    payloads = by_rule[LSASS_RULE]
    observations = [make(p) for p in payloads]

    # ``process_injection`` keys on host + the two GUIDs the rule's SPL emits.
    assert all(o.key.startswith("process_injection|") for o in observations)
    # 72 notables collapse to far fewer distinct LSASS accesses.
    assert len(group_observations(observations)) < len(payloads)


def test_same_process_pair_groups_and_different_pair_does_not(by_rule):
    payloads = by_rule[LSASS_RULE]
    first = payloads[0]
    twin = dict(first)
    twin["alert_id"] = "11111111-2222-3333-4444-555555555555"

    assert observation_signature(twin, extract_with_schema(twin), alert_id=twin["alert_id"]) == observation_signature(
        first, extract_with_schema(first), alert_id=first["alert_id"]
    )

    changed = dict(first)
    changed["alert_id"] = "99999999-2222-3333-4444-555555555555"
    changed["alert_fields"] = dict(first["alert_fields"], TargetProcessGUID="{00000000-0000-0000-0000-00000000DEAD}")
    assert observation_signature(changed, extract_with_schema(changed), alert_id=changed["alert_id"]) != observation_signature(
        first, extract_with_schema(first), alert_id=first["alert_id"]
    )


def test_3cx_app_identity_is_the_process_instance(by_rule):
    """``process_exec`` keys on host + ``process_guid`` + ``process_name``.

    The previous hardcoded signature keyed this rule family on the binary hash.
    The catalog derives the identity from the rule's own SPL instead, which
    separates two runs of the same signed binary and joins two alerts that
    describe the same process instance.
    """
    payload = by_rule[THREE_CX_APP][0]
    observation = make(payload)

    assert observation.key.startswith("process_exec|mswin-dc01")
    assert "3cxdesktopapp.exe" in observation.key
    assert observation.time_quality == "first_event"


def test_smb_identity_is_user_and_target_file(by_rule):
    payload = by_rule[SMB_RULE][0]
    observation = make(payload)

    assert observation.key.startswith("smb_write|ar-win-dc")
    assert "administrator" in observation.key
    assert "test.exe" in observation.key.lower()
    assert "c$" in observation.key.lower()


def test_http_outcome_status_code_splits_observations(by_rule):
    base = by_rule[THREE_CX_APP][0]
    ok = {
        **base,
        "alert_id": "11111111-2222-3333-4444-555555555501",
        "alert_fields": {**base["alert_fields"], "status_code": 200},
    }
    not_found = {
        **base,
        "alert_id": "11111111-2222-3333-4444-555555555502",
        "alert_fields": {**base["alert_fields"], "status_code": 404},
    }
    bad_request = {
        **base,
        "alert_id": "11111111-2222-3333-4444-555555555503",
        "alert_fields": {**base["alert_fields"], "status_code": 400},
    }

    ok_observation = make(ok)
    not_found_observation = make(not_found)
    bad_request_observation = make(bad_request)

    assert ok_observation.key != not_found_observation.key
    assert not_found_observation.key != bad_request_observation.key
    assert "outcome:status:200" in ok_observation.key
    assert "outcome:status:404" in not_found_observation.key
    assert "outcome:status:400" in bad_request_observation.key


@pytest.mark.parametrize(
    ("ok_fields", "fail_fields"),
    (
        ({"outcome": {"result": "SUCCESS"}}, {"outcome": {"result": "FAILURE"}}),
        ({"responseStatus": {"code": 200}}, {"responseStatus": {"code": 404}}),
        ({"reply_code": 0}, {"reply_code": 404}),
        ({"action": "allowed"}, {"action": "blocked"}),
    ),
)
def test_catalog_outcome_fields_split_observations(by_rule, ok_fields, fail_fields):
    base = by_rule[THREE_CX_APP][0]
    ok = {
        **base,
        "alert_id": "11111111-2222-3333-4444-555555555511",
        "alert_fields": {**base["alert_fields"], **ok_fields},
    }
    fail = {
        **base,
        "alert_id": "11111111-2222-3333-4444-555555555512",
        "alert_fields": {**base["alert_fields"], **fail_fields},
    }

    assert make(ok).key != make(fail).key


def test_risk_threshold_alerts_group_by_risk_object(by_rule):
    """A risk notable's identity is the risk object it is about.

    When the payload carries no ``risk_object`` the key degrades to
    ``alert|<id>``, so an RBA threshold notable still never merges with an
    unrelated one.
    """
    payloads = by_rule[RISK_RULE]
    observations = [make(p) for p in payloads]

    assert all(o.key.startswith("risk_correlation|") or o.key.startswith("alert|") for o in observations)
    assert all(not o.time_quality_ok for o in observations)
    # Alerts about the same risk object share one observation; the others stay
    # apart, so the grouping neither collapses everything nor splits everything.
    grouped = group_observations(observations)
    assert 1 < len(grouped) < len(observations)


def _hash_blob(lines: int = 3) -> str:
    """A ``process_hash`` the way Splunk sometimes carries it: every hash of the
    file, one line per digest. Long enough to blow the 512-char API contract."""
    return "\n".join(
        f"sha1={i:040x},md5={i:032x},sha256={i:064x},imphash={i:032x}"
        for i in range(1, lines + 1)
    )


def test_long_file_identity_is_bounded_for_the_case_contract(by_rule):
    """Regression: a multi-line file digest blob 422'd the whole case bundle.

    ``POST /api/v1/cases/from-correlation`` caps ``observation_id`` at 512
    characters, so ``file|<host>|<blob>`` was rejected and no case was created
    for any alert in the bundle.
    """
    base = by_rule[THREE_CX_APP][0]
    blob = _hash_blob()
    payload = {
        **base,
        "alert_id": "12121212-3434-5656-7878-909090909090",
        "alert_fields": {**base["alert_fields"], "process_hash": blob},
    }

    # A file-identity schema keys on the hash, which is where a digest blob
    # reaches the 512-char contract.
    schema = {"observation_shape": "file_identity", "observation_key_columns": ("dest", "process_hash")}
    first = make(payload, rule_schema=schema)
    assert first.key.startswith("file_identity|")
    assert len(first.key) <= MAX_OBSERVATION_KEY_CHARS
    assert "|#" in first.key  # readable prefix + stable digest suffix
    assert "\n" not in first.key  # printable on one timeline line

    # Same evidence → same bounded key, so graph dedup still collapses repeats.
    twin = make({**payload, "alert_id": "abababab-cdcd-efef-0101-232323232323"}, rule_schema=schema)
    assert twin.key == first.key

    # A different digest blob must not collide just because the prefixes match.
    other = make(
        {
            **payload,
            "alert_id": "45454545-6767-8989-abab-cdcdcdcdcdcd",
            "alert_fields": {**base["alert_fields"], "process_hash": blob + "\nextra=1"},
        },
        rule_schema=schema,
    )
    assert other.key != first.key
    assert len(other.key) <= MAX_OBSERVATION_KEY_CHARS


def test_short_observations_are_not_rewritten(by_rule):
    """Bounding only applies to keys that actually exceed the cap."""
    payload = by_rule[THREE_CX_APP][0]
    key = observation_signature(payload, extract_with_schema(payload), alert_id=payload["alert_id"])

    assert "|#" not in key
    assert key.count("|") == 4  # shape | host | process_guid | process_name | outcome


def test_bounded_key_keeps_short_keys_and_truncates_deterministically():
    short = "smb|ar-win-dc|user|20261108T1015|test.exe|share"
    assert bounded_key(short) == short

    long = "file|srv1|" + "a" * (MAX_OBSERVATION_KEY_CHARS * 2)
    bounded = bounded_key(long)
    assert len(bounded) <= MAX_OBSERVATION_KEY_CHARS
    assert bounded.startswith("file|srv1|aaa")
    assert bounded == bounded_key(long)  # stable across calls / restarts
    assert bounded != bounded_key(long + "b")  # suffix comes from the full key


def test_merge_preserves_union_of_alerts_and_evidence(by_rule):
    payload = by_rule[LSASS_RULE][0]
    a = make(payload)
    b = make({**payload, "alert_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"})
    b.key = a.key

    merged = group_observations([a, b])
    assert len(merged) == 1
    assert len(merged[0].alert_ids) == 2
    assert set(a.tokens) <= set(merged[0].tokens)
