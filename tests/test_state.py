import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vuln_radar.models import (
    BASIS_CPE_RANGE,
    BASIS_NAME_ONLY,
    MATCH_CONFIRMED,
    MATCH_REVIEW,
    PRIORITY_ORDER,
    MatchResult,
    PriorityResult,
)
from vuln_radar.policy import load_policy
from vuln_radar.state import Level, StateError, apply, load_state, plan, save_state

NOW = datetime(2026, 12, 11, tzinfo=UTC)
LATER = NOW + timedelta(days=1)
CVE = "CVE-2026-1001"
KEY = (CVE, "server")


@pytest.fixture
def should_notify():
    return load_policy(Path(__file__).resolve().parents[1] / "config.yaml").should_notify


def pair(priority, status=MATCH_CONFIRMED, asset_id="server"):
    basis = BASIS_CPE_RANGE if status == MATCH_CONFIRMED else BASIS_NAME_ONLY
    return MatchResult(CVE, asset_id, basis, "fixture"), PriorityResult(CVE, priority)


def baseline(pairs, should_notify):
    return apply(None, plan(None, pairs, should_notify), delivered=set(), now=NOW)


def test_level_order():
    expected = [
        Level(priority, status)
        for priority in reversed(PRIORITY_ORDER)
        for status in (MATCH_REVIEW, MATCH_CONFIRMED)
    ]
    assert sorted(reversed(expected)) == expected
    assert Level("low", MATCH_CONFIRMED) < Level("unscored", MATCH_REVIEW)
    assert Level("unscored", MATCH_CONFIRMED) < Level("medium", MATCH_REVIEW)


def test_baseline_records_every_pair(should_notify):
    pairs = [pair("high"), pair("low", asset_id="other")]
    scheduled = plan(None, iter(pairs), should_notify)
    assert scheduled.baseline
    assert not scheduled.to_notify
    assert scheduled.counts_by_priority() == {"high": 1, "low": 1}
    state = apply(None, scheduled, delivered=set(), now=NOW)
    assert state.baseline_at == state.updated_at == NOW
    assert set(state.entries) == {KEY, (CVE, "other")}
    for entry in state.entries.values():
        assert entry.first_seen == entry.last_seen == NOW
        assert entry.notified_at is None


def test_new_pairs_follow_policy(should_notify):
    state = baseline([], should_notify)
    high = pair("high", MATCH_REVIEW)
    unscored = pair("unscored", asset_id="other")
    scheduled = plan(state, [high, unscored], should_notify)
    assert not scheduled.baseline
    assert scheduled.to_notify == ((*high, None),)
    updated = apply(state, scheduled, delivered={KEY}, now=LATER)
    assert updated.entries[KEY].notified_at == LATER
    assert updated.entries[CVE, "other"].notified_at is None
    assert updated.updated_at == LATER
    assert updated.baseline_at == NOW
    assert state.entries == {}


@pytest.mark.parametrize(
    ("before", "after", "notify"),
    [
        (("medium", MATCH_CONFIRMED), ("high", MATCH_REVIEW), True),
        (("high", MATCH_REVIEW), ("high", MATCH_CONFIRMED), True),
        (("high", MATCH_CONFIRMED), ("high", MATCH_REVIEW), False),
        (("high", MATCH_REVIEW), ("medium", MATCH_CONFIRMED), False),
        (("unscored", MATCH_CONFIRMED), ("medium", MATCH_CONFIRMED), True),
        (("unscored", MATCH_CONFIRMED), ("medium", MATCH_REVIEW), False),
    ],
)
def test_level_changes(before, after, notify, should_notify):
    state = baseline([pair(*before)], should_notify)
    current = pair(*after)
    scheduled = plan(state, [current], should_notify)
    expected = ((*current, Level(*before)),) if notify else ()
    assert scheduled.to_notify == expected
    updated = apply(state, scheduled, delivered={KEY} if notify else set(), now=LATER)
    entry = updated.entries[KEY]
    assert entry.level == max(Level(*before), Level(*after))
    assert entry.first_seen == NOW
    assert entry.last_seen == LATER
    assert entry.notified_at == (LATER if notify else None)
    assert state.entries[KEY].level == Level(*before)
    assert state.entries[KEY].last_seen == NOW
    assert state.entries[KEY].notified_at is None


def test_return_to_previous_high_does_not_notify(should_notify):
    high = pair("high")
    state = baseline([high, pair("low", asset_id="absent")], should_notify)
    downgraded = plan(state, [pair("medium")], should_notify)
    updated = apply(state, downgraded, delivered=set(), now=LATER)
    assert updated.entries[CVE, "absent"] == state.entries[CVE, "absent"]
    assert not plan(updated, [high], should_notify).to_notify


def test_failed_delivery_preserves_entries_and_retries(should_notify):
    state = baseline([pair("medium")], should_notify)
    pairs = [pair("high"), pair("high", asset_id="new"), pair("high", asset_id="sent")]
    sent_key = (CVE, "sent")
    scheduled = plan(state, pairs, should_notify)
    updated = apply(state, scheduled, delivered={sent_key}, now=LATER)
    assert updated.entries[KEY] == state.entries[KEY]
    assert (CVE, "new") not in updated.entries
    assert updated.entries[sent_key].notified_at == LATER
    assert plan(updated, pairs, should_notify).to_notify == scheduled.to_notify[:2]


@pytest.mark.parametrize("reverse", [False, True])
def test_duplicate_pairs_keep_the_highest_level(should_notify, reverse):
    high = pair("high", MATCH_CONFIRMED)
    pairs = [pair("medium"), pair("high", MATCH_REVIEW), high]
    if reverse:
        pairs.reverse()
    scheduled = plan(baseline([], should_notify), pairs, should_notify)
    assert scheduled.pairs == (high,)
    assert scheduled.to_notify == ((*high, None),)
    assert scheduled.counts_by_priority() == {"high": 1}


def test_save_load_and_deterministic_bytes(tmp_path, should_notify):
    path = tmp_path / "history" / "state.json"
    state = baseline([pair("medium", asset_id="장비"), pair("low")], should_notify)
    updated = apply(
        state, plan(state, [pair("high")], should_notify), delivered={KEY}, now=LATER,
    )
    save_state(updated, path)
    first = path.read_bytes()
    assert first.endswith(b"\n")
    assert "장비".encode("utf-8") in first
    assert b"\r" not in first
    assert load_state(path) == updated
    save_state(load_state(path), path)
    assert path.read_bytes() == first


def test_missing_state(tmp_path):
    assert load_state(tmp_path / "missing.json") is None


@pytest.mark.parametrize(
    "text",
    [
        "{",
        "[]",
        '{"version": 2}',
        '{"version": true}',
        '{"version": 1, "entries": []}',
        '{"version": 1, "entries": {"CVE-2026-1001": {"server": {}}}}',
        '{"version": 1, "version": 1}',
    ],
)
def test_invalid_state_raises(tmp_path, text):
    path = tmp_path / "state.json"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(StateError):
        load_state(path)


def test_invalid_timestamp_raises(tmp_path, should_notify):
    path = tmp_path / "state.json"
    save_state(baseline([], should_notify), path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["baseline_at"] = "2026-12-11"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(StateError):
        load_state(path)


def test_nvd_collected_at_round_trip_and_legacy_files(tmp_path):
    from datetime import UTC, datetime
    from vuln_radar import state as st
    when = datetime(2026, 12, 14, 0, 17, tzinfo=UTC)
    path = tmp_path / "state.json"
    base = st.AlertState(baseline_at=when, updated_at=when, entries={})
    st.save_state(base, path)
    assert json.loads(path.read_text(encoding="utf-8"))["nvd_collected_at"] is None
    assert st.load_state(path).nvd_collected_at is None

    st.save_state(st.AlertState(baseline_at=when, updated_at=when, entries={}, nvd_collected_at=when), path)
    assert st.load_state(path).nvd_collected_at == when

    data = json.loads(path.read_text(encoding="utf-8"))
    del data["nvd_collected_at"]  # 필드가 생기기 전 기록
    path.write_text(json.dumps(data), encoding="utf-8")
    assert st.load_state(path).nvd_collected_at is None

    for bad in ("2026-12-14T00:17:00", 5, "x"):
        data["nvd_collected_at"] = bad
        path.write_text(json.dumps(data), encoding="utf-8")
        with pytest.raises(st.StateError):
            st.load_state(path)

    previous = st.AlertState(baseline_at=when, updated_at=when, entries={}, nvd_collected_at=when)
    empty = st.plan(previous, [], lambda priority, status: True)
    assert st.apply(previous, empty, delivered=set(), now=when).nvd_collected_at == when
