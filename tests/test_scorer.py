from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from vuln_radar.models import (
    PRIORITY_HIGH,
    PRIORITY_LOW,
    PRIORITY_MEDIUM,
    PRIORITY_UNSCORED,
    PRIORITY_URGENT,
    VulnRecord,
)
from vuln_radar.scorer import ScoringConfig, load_config, score, score_cve

CVE = "CVE-2026-1234"
CONFIG_PATH = Path(__file__).resolve().parents[1] / "config.yaml"


@pytest.mark.parametrize(
    ("epss", "cvss", "priority", "reasons"),
    [
        (0.1, None, PRIORITY_HIGH, ["EPSS 0.1 >= 0.1"]),
        (0.0999, None, PRIORITY_LOW, ["EPSS 0.0999"]),
        (None, 9.0, PRIORITY_HIGH, ["CVSS 9.0 >= 9.0"]),
        (None, 8.9, PRIORITY_MEDIUM, ["CVSS 8.9 >= 7.0"]),
        (None, 7.0, PRIORITY_MEDIUM, ["CVSS 7.0 >= 7.0"]),
        (None, 6.9, PRIORITY_LOW, ["CVSS 6.9"]),
        (None, None, PRIORITY_UNSCORED, ["EPSS·CVSS 모두 없음"]),
        (0.01, 5.3, PRIORITY_LOW, ["CVSS 5.3, EPSS 0.01"]),
        (0.0, 0.0, PRIORITY_LOW, ["CVSS 0.0, EPSS 0.0"]),
        (0.23, 9.8, PRIORITY_HIGH, ["EPSS 0.23 >= 0.1", "CVSS 9.8 >= 9.0"]),
    ],
)
def test_score_thresholds(epss, cvss, priority, reasons):
    records = [
        VulnRecord(CVE, "epss", epss_score=epss),
        VulnRecord(CVE, "nvd", cvss_score=cvss),
    ]
    result = score_cve(CVE, iter(records), ScoringConfig())
    assert result.priority == priority
    assert result.reasons == reasons
    assert result.epss_score == epss
    assert result.cvss_score == cvss
    assert result.in_kev is False
    assert result.ransomware is False


@pytest.mark.parametrize("ransomware", [True, False, None])
@pytest.mark.parametrize(("epss", "cvss"), [(None, None), (0.85, 9.8)])
def test_kev_takes_precedence(ransomware, epss, cvss):
    records = [
        VulnRecord(CVE, "kev", in_kev=True, kev_known_ransomware=ransomware),
        VulnRecord(CVE, "epss", epss_score=epss),
        VulnRecord(CVE, "nvd", cvss_score=cvss),
    ]
    result = score_cve(CVE, records, ScoringConfig())
    assert result.priority == PRIORITY_URGENT
    assert result.in_kev is True
    assert result.ransomware is (ransomware is True)
    assert result.epss_score == epss
    assert result.cvss_score == cvss
    reasons = ["KEV 포함"]
    if ransomware:
        reasons.append("랜섬웨어 캠페인 사용 Known")
    assert result.reasons == reasons


def test_score_groups_by_normalized_cve_and_takes_maximum_scores():
    other_cve = "CVE-2026-5678"
    records = [
        VulnRecord(f" {CVE.lower()} ", "kev", in_kev=True),
        VulnRecord(CVE, "kev", kev_known_ransomware=True),
        VulnRecord(CVE, "nvd", cvss_score=9.8),
        VulnRecord(CVE, "nvd", cvss_score=4.0),
        VulnRecord(CVE, "epss", epss_score=0.02),
        VulnRecord(CVE, "epss", epss_score=0.35),
        VulnRecord(other_cve, "kev", kev_known_ransomware=True),
    ]
    results = score(iter(records), ScoringConfig())
    assert results.keys() == {CVE, other_cve}
    assert results[CVE].cve_id == CVE
    assert results[CVE].priority == PRIORITY_URGENT
    assert results[CVE].ransomware is True
    assert results[CVE].cvss_score == 9.8
    assert results[CVE].epss_score == 0.35
    assert results[other_cve].priority == PRIORITY_UNSCORED
    assert results[other_cve].ransomware is False
    assert score([], ScoringConfig()) == {}


def test_repository_config_matches_defaults():
    assert load_config(CONFIG_PATH) == ScoringConfig()


def test_custom_config_changes_priority(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text(
        "priority:\n"
        "  high: {epss_min: 0.2, cvss_min: 10}\n"
        "  medium: {cvss_min: 6}\n"
        "  unscored: {max_age_days: 3}\n"
        "future: {enabled: true}\n",
        encoding="utf-8",
    )
    records = [VulnRecord(CVE, "nvd", cvss_score=6.5)]
    assert score(records, ScoringConfig())[CVE].priority == PRIORITY_LOW
    assert score(records, load_config(path))[CVE].priority == PRIORITY_MEDIUM


@pytest.mark.parametrize(
    ("key", "value", "remove"),
    [
        ("priority", None, True),
        ("priority.high", None, True),
        ("priority.medium.cvss_min", None, True),
        ("priority.high.epss_min", None, True),
        ("priority.high.cvss_min", None, True),
        ("priority.extra", {}, False),
        ("priority.high.extra", 1, False),
        ("priority.medium.epss_min", 0.1, False),
        ("priority.high", [], False),
        ("priority.high.epss_min", "0.1", False),
        ("priority.high.epss_min", True, False),
        ("priority.high.epss_min", -0.01, False),
        ("priority.high.epss_min", 1.01, False),
        ("priority.high.cvss_min", 10.1, False),
        ("priority.medium.cvss_min", -1, False),
        ("priority.medium.cvss_min", float("nan"), False),
        ("priority.unscored", None, True),
        ("priority.unscored.max_age_days", None, True),
        ("priority.unscored.max_age_days", 1.5, False),
        ("priority.unscored.max_age_days", "14", False),
        ("priority.unscored.max_age_days", True, False),
        ("priority.unscored.max_age_days", -1, False),
        ("priority.unscored.extra", 1, False),
    ],
)
def test_invalid_config_identifies_key(tmp_path, key, value, remove):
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
        load_config(path)
    assert key in str(error.value)


def test_missing_config_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.yaml")


NOW = datetime(2026, 12, 11, 12, tzinfo=UTC)


@pytest.mark.parametrize(
    ("age", "priority", "reasons"),
    [
        (timedelta(days=0), PRIORITY_UNSCORED, ["EPSS·CVSS 모두 없음", "게시 0일째 <= 14일"]),
        (timedelta(days=14), PRIORITY_UNSCORED, ["EPSS·CVSS 모두 없음", "게시 14일째 <= 14일"]),
        (timedelta(days=14, seconds=1), PRIORITY_LOW, ["EPSS·CVSS 모두 없음", "게시 14일째 > 14일"]),
        (timedelta(days=400), PRIORITY_LOW, ["EPSS·CVSS 모두 없음", "게시 400일째 > 14일"]),
        (timedelta(days=-1), PRIORITY_UNSCORED, ["EPSS·CVSS 모두 없음", "게시 0일째 <= 14일"]),
    ],
)
def test_unscored_only_within_max_age(age, priority, reasons):
    records = [VulnRecord(CVE, "nvd", published=NOW - age)]
    result = score_cve(CVE, records, ScoringConfig(), now=NOW)
    assert (result.priority, result.reasons) == (priority, reasons)
    assert score(records, ScoringConfig(), now=NOW)[CVE].priority == priority


def test_unscored_age_uses_earliest_published_and_config_limit():
    records = [
        VulnRecord(CVE, "nvd", published=NOW - timedelta(days=5)),
        VulnRecord(CVE, "kev", published=NOW - timedelta(days=2)),
    ]
    assert score_cve(CVE, records, ScoringConfig(unscored_max_age_days=4), now=NOW).priority == PRIORITY_LOW
    assert score_cve(CVE, records, ScoringConfig(unscored_max_age_days=5), now=NOW).priority == PRIORITY_UNSCORED


def test_age_limit_does_not_touch_scored_cves():
    old = NOW - timedelta(days=400)
    records = [VulnRecord(CVE, "nvd", published=old, cvss_score=7.5)]
    assert score_cve(CVE, records, ScoringConfig(), now=NOW).priority == PRIORITY_MEDIUM
    kev = [VulnRecord(CVE, "kev", in_kev=True), VulnRecord(CVE, "nvd", published=old)]
    assert score_cve(CVE, kev, ScoringConfig(), now=NOW).priority == PRIORITY_URGENT
