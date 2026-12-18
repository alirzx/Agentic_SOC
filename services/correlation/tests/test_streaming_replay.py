import uuid
from datetime import UTC, datetime, timedelta

from app.normalizer.extract_keys import Key
from app.services.active_case_candidates import AttachTier
from app.services.observations import Observation

from tests.replay.stream_replay import ReplayCase, evaluate_stream_replay


def _observation(key: str, at: datetime, *, ambient_only: bool = False) -> Observation:
    keys = (
        [Key("host", "srv1", 1), Key("user", "administrator", 1)]
        if ambient_only
        else [Key("host", "srv1", 2), Key("ip", "10.0.0.5", 3)]
    )
    return Observation(
        key=key,
        alert_ids=[str(uuid.uuid4())],
        keys=keys,
        hosts=["srv1"],
        users=["administrator"] if ambient_only else [],
        ips=[] if ambient_only else ["10.0.0.5"],
        techniques=["T1003.001"],
        first_seen=at,
        last_seen=at + timedelta(minutes=5),
        time_quality="first_event",
        normalizer_version="2.5.0",
    )


def test_replay_attaches_stage_after_three_days():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    replay_case = ReplayCase(uuid.uuid4(), (_observation("anchor", start),))

    result = evaluate_stream_replay(
        _observation("stage-2", start + timedelta(days=3)), [replay_case]
    )

    assert result.tier == AttachTier.STRONG
    assert result.winner and result.winner.case_id == replay_case.case_id


def test_replay_keeps_forty_day_match_as_candidate_only():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    replay_case = ReplayCase(uuid.uuid4(), (_observation("anchor", start),))

    result = evaluate_stream_replay(
        _observation("stage-3", start + timedelta(days=40)), [replay_case]
    )

    assert result.tier == AttachTier.WEAK
    assert result.winner is not None


def test_replay_rejects_ambient_only_match():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    replay_case = ReplayCase(
        uuid.uuid4(), (_observation("ambient-anchor", start, ambient_only=True),)
    )

    result = evaluate_stream_replay(
        _observation("ambient-new", start + timedelta(hours=1), ambient_only=True),
        [replay_case],
    )

    assert result.tier == AttachTier.NONE
    assert result.winner is None


def test_replay_marks_equal_case_scores_ambiguous():
    start = datetime(2026, 1, 1, tzinfo=UTC)
    cases = [
        ReplayCase(uuid.uuid4(), (_observation("anchor-a", start),)),
        ReplayCase(uuid.uuid4(), (_observation("anchor-b", start),)),
    ]

    result = evaluate_stream_replay(
        _observation("ambiguous", start + timedelta(days=1)), cases
    )

    assert result.tier == AttachTier.AMBIGUOUS
    assert result.winner is None
