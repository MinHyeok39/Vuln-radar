"""NVD 재조회 결과 저장(nvd_cache) 테스트."""

import json
from datetime import UTC, datetime, timedelta, timezone

import pytest

from vuln_radar import nvd_cache
from vuln_radar.nvd_cache import (
    CacheError,
    NvdCache,
    load_cache,
    load_cache_days,
    load_unanalyzed_cache_days,
    save_cache,
)

NOW = datetime(2026, 12, 11, 6, tzinfo=UTC)


def _cve(cve_id="CVE-2026-0003", status="Analyzed"):
    return {
        "id": cve_id, "vulnStatus": status, "published": "2026-11-11T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "désc <b>"}],
        "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [{
            "vulnerable": True, "criteria": "cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
            "versionEndExcluding": "7.2.7", "matchCriteriaId": "A"}]}]}],
    }


def test_missing_file_is_empty(tmp_path):
    assert load_cache(tmp_path / "none.json").entries == {}


def test_round_trip_one_line_per_cve_and_record_rebuilt(tmp_path):
    cache = NvdCache()
    cache.put("cve-2026-0003", _cve(), NOW)
    cache.put("CVE-2026-0001", None, NOW.astimezone(timezone(timedelta(hours=9))))
    path = tmp_path / "bot" / "nvd_cache.json"
    save_cache(cache, path)

    text = path.read_text(encoding="utf-8")
    entry_lines = [line for line in text.splitlines() if line.startswith('    "CVE-')]
    assert [line.split('"')[1] for line in entry_lines] == ["CVE-2026-0001", "CVE-2026-0003"]
    assert json.loads(text)["version"] == 1
    assert not list(path.parent.glob("*.tmp")) and len(list(path.parent.iterdir())) == 1

    loaded = load_cache(path)
    assert loaded.entries["CVE-2026-0001"].fetched_at == NOW
    assert loaded.record("CVE-2026-0001") is None
    assert loaded.record("CVE-2026-9999") is None
    record = loaded.record("CVE-2026-0003")
    assert record.cve_id == "CVE-2026-0003" and record.source == "nvd"
    assert record.description == "désc <b>"
    assert record.cpe_matches[0].product == "fortios"
    assert record.cpe_matches[0].version_end_excluding == "7.2.7"


def test_empty_cache_round_trip(tmp_path):
    save_cache(NvdCache(), tmp_path / "c.json")
    assert load_cache(tmp_path / "c.json").entries == {}


def test_rejected_cached_cve_gives_no_record():
    cache = NvdCache()
    cache.put("CVE-2026-0003", _cve(status="Rejected"), NOW)
    assert cache.record("CVE-2026-0003") is None


def test_is_fresh_boundary():
    cache = NvdCache()
    cache.put("CVE-2026-0003", None, NOW)
    assert cache.is_fresh("CVE-2026-0003", NOW + timedelta(days=30), 30)
    assert not cache.is_fresh("CVE-2026-0003", NOW + timedelta(days=30, seconds=1), 30)
    assert not cache.is_fresh("CVE-2026-0004", NOW, 30)
    assert not cache.is_fresh("CVE-2026-0003", NOW + timedelta(seconds=1), 0)


@pytest.mark.parametrize("content", [
    "{broken",
    "[]",
    '{"version": 2, "entries": {}}',
    '{"version": 1}',
    '{"version": 1, "entries": {"cve-2026-0003": {"fetched_at": "2026-12-11T06:00:00+00:00", "cve": null}}}',
    '{"version": 1, "entries": {"CVE-2026-0003": {"fetched_at": "2026-12-11T06:00:00", "cve": null}}}',
    '{"version": 1, "entries": {"CVE-2026-0003": {"fetched_at": "2026-12-11T06:00:00+00:00", "cve": {"id": "CVE-2026-0004"}}}}',
    '{"version": 1, "entries": {"CVE-2026-0003": {"cve": null}}}',
    '{"version": 1, "entries": {"CVE-2026-0003": []}}',
])
def test_corrupt_cache_raises(tmp_path, content):
    path = tmp_path / "nvd_cache.json"
    path.write_text(content, encoding="utf-8")
    with pytest.raises(CacheError):
        load_cache(path)


@pytest.mark.parametrize("status, stale", [
    ("Received", True), ("Awaiting Analysis", True), ("Undergoing Analysis", True),
    ("Analyzed", False), ("Modified", False), ("Deferred", False),
])
def test_only_unanalyzed_records_go_stale_after_the_short_limit(status, stale):
    cache = NvdCache()
    cache.put("CVE-2026-0003", _cve(status=status), NOW)
    assert not cache.is_stale_unanalyzed("CVE-2026-0003", NOW + timedelta(days=1), 1)  # 딱 하루는 아직 믿는다
    assert cache.is_stale_unanalyzed("CVE-2026-0003", NOW + timedelta(days=1, seconds=1), 1) is stale
    assert cache.is_stale_unanalyzed("CVE-2026-0003", NOW + timedelta(seconds=1), 0) is stale
    assert cache.is_fresh("CVE-2026-0003", NOW + timedelta(days=30), 30)  # 30일 규칙은 상태와 관계없이 그대로


def test_missing_and_none_entries_are_not_stale_unanalyzed():
    cache = NvdCache()
    cache.put("CVE-2026-0004", None, NOW)  # NVD에 없음으로 저장
    assert not cache.is_stale_unanalyzed("CVE-2026-0004", NOW + timedelta(days=29), 1)
    assert not cache.is_stale_unanalyzed("CVE-2026-0005", NOW + timedelta(days=29), 1)  # 항목 없음


def _config(tmp_path, text):
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_cache_days_from_config(tmp_path):
    assert load_cache_days(_config(tmp_path, "nvd_requery:\n  cache_days: 7\n")) == 7
    assert load_cache_days(_config(tmp_path, "priority: {}\n")) == nvd_cache.DEFAULT_CACHE_DAYS
    assert load_cache_days(_config(tmp_path, "nvd_requery: {}\n")) == 30


@pytest.mark.parametrize("text", [
    "nvd_requery: 30\n",
    "nvd_requery:\n  cache_days: -1\n",
    "nvd_requery:\n  cache_days: true\n",
    "nvd_requery:\n  cache_days: 1.5\n",
    "nvd_requery:\n  cache_day: 30\n",
])
def test_invalid_cache_days(tmp_path, text):
    with pytest.raises(ValueError, match="nvd_requery"):
        load_cache_days(_config(tmp_path, text))


def test_repository_config_sets_30_days():
    from pathlib import Path
    assert load_cache_days(Path(__file__).resolve().parents[1] / "config.yaml") == 30


def test_unanalyzed_cache_days_from_config(tmp_path):
    both = _config(tmp_path, "nvd_requery:\n  cache_days: 7\n  unanalyzed_cache_days: 3\n")
    assert (load_cache_days(both), load_unanalyzed_cache_days(both)) == (7, 3)
    assert load_unanalyzed_cache_days(_config(tmp_path, "nvd_requery:\n  unanalyzed_cache_days: 0\n")) == 0
    # 절이나 값이 없으면 기본 1일. 한쪽만 적어도 다른 쪽은 기본값
    assert nvd_cache.DEFAULT_UNANALYZED_CACHE_DAYS == 1
    assert load_unanalyzed_cache_days(_config(tmp_path, "priority: {}\n")) == 1
    assert load_unanalyzed_cache_days(_config(tmp_path, "nvd_requery: {}\n")) == 1
    assert load_unanalyzed_cache_days(_config(tmp_path, "nvd_requery:\n  cache_days: 7\n")) == 1
    assert load_cache_days(_config(tmp_path, "nvd_requery:\n  unanalyzed_cache_days: 3\n")) == 30


@pytest.mark.parametrize("text", [
    "nvd_requery: 1\n",
    "nvd_requery:\n  unanalyzed_cache_days: -1\n",
    "nvd_requery:\n  unanalyzed_cache_days: true\n",
    "nvd_requery:\n  unanalyzed_cache_days: 1.5\n",
    "nvd_requery:\n  unanalyzed_cache_days: '1'\n",
    "nvd_requery:\n  unanalyzed_cache_days:\n",
    "nvd_requery:\n  unanalyzed_cache_day: 1\n",
])
def test_invalid_unanalyzed_cache_days(tmp_path, text):
    with pytest.raises(ValueError, match="nvd_requery"):
        load_unanalyzed_cache_days(_config(tmp_path, text))


def test_repository_config_sets_unanalyzed_1_day():
    from pathlib import Path
    assert load_unanalyzed_cache_days(Path(__file__).resolve().parents[1] / "config.yaml") == 1
    assert "unanalyzed_cache_days: 1" in (Path(__file__).resolve().parents[1] / "config.yaml").read_text(encoding="utf-8")
