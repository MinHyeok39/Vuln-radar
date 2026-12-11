from pathlib import Path

import pytest
import yaml

from vuln_radar.models import (
    MATCH_CONFIRMED,
    MATCH_REVIEW,
    PRIORITY_HIGH,
    PRIORITY_LOW,
    PRIORITY_MEDIUM,
    PRIORITY_UNSCORED,
    PRIORITY_URGENT,
)
from vuln_radar.policy import CHANNEL_SLACK, load_policy

CONFIG_PATH = Path(__file__).resolve().parents[1] / "config.yaml"


@pytest.mark.parametrize(
    ("priority", "status", "expected"),
    [
        (PRIORITY_URGENT, MATCH_CONFIRMED, True),
        (PRIORITY_URGENT, MATCH_REVIEW, True),
        (PRIORITY_HIGH, MATCH_CONFIRMED, True),
        (PRIORITY_HIGH, MATCH_REVIEW, True),
        (PRIORITY_MEDIUM, MATCH_CONFIRMED, True),
        (PRIORITY_MEDIUM, MATCH_REVIEW, False),
        (PRIORITY_UNSCORED, MATCH_CONFIRMED, False),
        (PRIORITY_UNSCORED, MATCH_REVIEW, False),
        (PRIORITY_LOW, MATCH_CONFIRMED, False),
        (PRIORITY_LOW, MATCH_REVIEW, False),
    ],
)
def test_repository_policy_follows_decision(priority, status, expected):
    policy = load_policy(CONFIG_PATH)
    assert policy.channel == CHANNEL_SLACK
    assert policy.should_notify(priority, status) is expected


def test_should_notify_rejects_unknown_values():
    policy = load_policy(CONFIG_PATH)
    with pytest.raises(ValueError):
        policy.should_notify("critical", MATCH_CONFIRMED)
    with pytest.raises(ValueError):
        policy.should_notify(PRIORITY_HIGH, "maybe")


@pytest.mark.parametrize(
    ("key", "value", "remove"),
    [
        ("notify", None, True),
        ("notify.channel", None, True),
        ("notify.channel", "discord", False),
        ("notify.extra", 1, False),
        ("notify.rules", None, True),
        ("notify.rules", [], False),
        ("notify.rules.medium", None, True),
        ("notify.rules.critical", [], False),
        ("notify.rules.high", "confirmed", False),
        ("notify.rules.high", ["confirmed", "maybe"], False),
    ],
)
def test_invalid_policy_identifies_key(tmp_path, key, value, remove):
    config = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))
    section = config
    *parents, leaf = key.split(".")
    for parent in parents:
        section = section[parent]
    if remove:
        del section[leaf]
    else:
        section[leaf] = value
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    with pytest.raises(ValueError) as error:
        load_policy(path)
    assert key in str(error.value)


def test_null_rule_means_never(tmp_path):
    config = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))
    config["notify"]["rules"]["low"] = None
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(config), encoding="utf-8")
    assert load_policy(path).should_notify(PRIORITY_LOW, MATCH_CONFIRMED) is False
