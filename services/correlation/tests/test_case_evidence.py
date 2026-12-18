from app.services.case_evidence import evaluate_case_evidence


def test_one_physical_alert_is_ineligible():
    result = evaluate_case_evidence(
        canonical_alert_ids=["winner"],
        source_event_ids={"winner": ["event-1"]},
        observation_roles={"winner": "process_exec"},
        observation_rollup={"winner": False},
        time_quality={"winner": "first_event"},
    )

    assert result.case_model == "ineligible"
    assert result.reason == "single_physical_occurrence"


def test_one_winner_with_distinct_physical_occurrences_is_valid():
    result = evaluate_case_evidence(
        canonical_alert_ids=["winner"],
        source_event_ids={
            "winner": ["event-1", "event-2"],
        },
        observation_roles={"winner": "process_exec"},
        observation_rollup={"winner": False},
        time_quality={"winner": "first_event"},
    )

    assert result.case_model == "dedupe_occurrence_backed"
    assert result.physical_evidence_count == 2


def test_multi_canonical_requires_two_distinct_winners():
    result = evaluate_case_evidence(
        canonical_alert_ids=["a", "b"],
        source_event_ids={"a": ["event-a"], "b": ["event-b"]},
        observation_roles={"a": "credential_access", "b": "discovery"},
        observation_rollup={"a": False, "b": False},
        time_quality={"a": "first_event", "b": "first_event"},
    )

    assert result.case_model == "multi_canonical"
    assert result.physical_evidence_count == 2
