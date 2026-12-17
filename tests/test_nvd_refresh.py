"""NVD 저장 결과 갱신(네트워크 없음): 수정분에 온 CVE는 새 레코드로 교체, 분석 전 레코드는 기간이 지나면 다시 조회."""

import json
from datetime import timedelta

import pytest

from vuln_radar import pipeline
from vuln_radar.collectors import nvd
from vuln_radar.models import VulnRecord
from vuln_radar.nvd_cache import load_cache, save_cache

from test_pipeline import FORTI, NOW, WINDOWS, _cache, _entries, _forti_nvd, _run, _run_at, slack, world  # noqa: F401

LATE = "CVE-2026-0900"  # NVD 수정분에만 오는 CVE. os-01(Microsoft Windows)에 확인 필요로 걸린다
REPLACED = "이번 수정분에 온 CVE 중 저장 결과가 있던 {}건을 새 NVD 레코드로 교체"
AGED = "분석 전 상태로 저장된 지 1일이 지난 NVD 레코드 {}건 중 {}건을 CVE ID로 다시 조회"


def _win_raw(cve=LATE, *, status="Received", score=None):
    """NVD 원본. score를 주면 CVSS가 붙는다(NVD가 나중에 점수를 붙인 상황)."""
    raw = {"id": cve, "vulnStatus": status, "published": "2026-12-10T00:00:00.000",
           "lastModified": "2026-12-10T00:00:00.000", "descriptions": [{"lang": "en", "value": "test"}],
           "affected": [{"source": "secure@microsoft.com", "affectedData": [{
               "vendor": "Microsoft", "product": "Windows",
               "versions": [{"version": "unspecified", "status": "affected"}]}]}]}
    if score is not None:
        raw["metrics"] = {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": score, "baseSeverity": "CRITICAL", "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N"}}]}
    return raw


def _window(raw):
    """수집기가 수정분에서 돌려주는 레코드(원본이 raw에 붙는다)."""
    return nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": raw}]})[0]


def _lookup(raw):
    """CVE ID 재조회 응답(가짜 수집기가 raw를 다시 파싱한다)."""
    return VulnRecord(raw["id"], "nvd", raw=raw)


def _put(tmp_path, cve, raw, when):
    path = tmp_path / "state" / "nvd_cache.json"
    cache = load_cache(path)
    cache.put(cve, raw, when)
    save_cache(cache, path)


def _item(tmp_path, cve, asset="os-01"):
    board = json.loads((tmp_path / "state" / "dashboard.json").read_text(encoding="utf-8"))
    return next(i for i in board["items"] if i["cve_id"] == cve and i["asset"]["id"] == asset)


def _baseline(tmp_path, world, *raws):
    """기준선 실행. raws는 그 실행의 수정분에만 있고 다음 실행부터는 빠진다."""
    base = list(world["nvd"])
    world["nvd"] = base + [_window(raw) for raw in raws]
    assert _run(tmp_path, []) == 0
    world["nvd"] = base
    world["requested"].clear()
    return base


# ---------------------------------------------------------------- A. 수정분에 온 CVE는 새 레코드로 교체

@pytest.mark.parametrize("first_lookup", ["received", "none"])
def test_window_record_replaces_cached_entry_and_next_run_keeps_cvss_and_priority(
        tmp_path, world, slack, first_lookup):
    base = _baseline(tmp_path, world, _win_raw())
    assert _entries(tmp_path)[(LATE, "os-01")]["status"] == "review"
    assert LATE not in _cache(tmp_path)  # 저장 결과가 없던 수정분 CVE까지 저장하지는 않는다

    # 수정분에서 빠진 실행: CVE ID로 조회해 저장(점수 없는 Received 레코드, 또는 NVD에 없음)
    if first_lookup == "received":
        world["requery"].append(_lookup(_win_raw()))
    assert _run_at(tmp_path, NOW + timedelta(hours=3)) == 0
    assert world["requested"] == [[LATE]]
    stored = _cache(tmp_path)[LATE]["cve"]
    assert stored is None if first_lookup == "none" else "metrics" not in stored
    assert _item(tmp_path, LATE)["cvss"] is None

    # NVD가 점수를 붙여 수정분에 다시 왔다: 저장 결과를 새 레코드와 이 실행 시각으로 바꾼다
    scored_at = NOW + timedelta(hours=6)
    world["nvd"] = base + [_window(_win_raw(status="Awaiting Analysis", score=9.1))]
    world["requested"].clear()
    lines = []
    assert _run_at(tmp_path, scored_at, lines) == 0
    assert world["requested"] == []
    assert sum(REPLACED.format(1) in line for line in lines) == 1
    entry = _cache(tmp_path)[LATE]
    assert entry["fetched_at"] == scored_at.isoformat()
    assert entry["cve"]["metrics"]["cvssMetricV31"][0]["cvssData"]["baseScore"] == 9.1
    assert (_item(tmp_path, LATE)["cvss"], _item(tmp_path, LATE)["priority"]) == (9.1, "high")

    # 다음 실행에는 수정분에 없다: 예전에는 점수 없는 옛 저장 결과로 되돌아가 등급이 내려갔다
    world["nvd"] = base
    slack.payloads.clear()
    lines = []
    assert _run_at(tmp_path, NOW + timedelta(hours=9), lines) == 0
    assert world["requested"] == []
    assert not any("새 NVD 레코드로 교체" in line for line in lines)
    assert (_item(tmp_path, LATE)["cvss"], _item(tmp_path, LATE)["priority"]) == (9.1, "high")
    assert _entries(tmp_path)[(LATE, "os-01")]["priority"] == "high"
    assert slack.payloads == []


# ---------------------------------------------------------------- B. 분석 전 레코드는 기간이 지나면 다시 조회

OLD, YOUNG, DONE = "CVE-2026-0901", "CVE-2026-0902", "CVE-2026-0903"


def test_stale_unanalyzed_entry_is_requeried_but_young_and_analyzed_are_not(tmp_path, world, slack):
    _baseline(tmp_path, world, _win_raw(OLD), _win_raw(YOUNG), _win_raw(DONE))
    later = NOW + timedelta(days=2)
    _put(tmp_path, OLD, _win_raw(OLD), NOW)                              # 분석 전, 2일 전 저장
    _put(tmp_path, YOUNG, _win_raw(YOUNG), later - timedelta(hours=12))  # 분석 전, 12시간 전 저장
    _put(tmp_path, DONE, _win_raw(DONE, status="Modified"), NOW)         # 분석 끝, 2일 전 저장
    before = _cache(tmp_path)
    assert before[FORTI]["cve"]["vulnStatus"] == "Analyzed" and before[WINDOWS]["cve"] is None  # 둘 다 2일 전 저장

    world["requery"].append(_lookup(_win_raw(OLD, status="Awaiting Analysis", score=9.1)))
    lines = []
    assert _run_at(tmp_path, later, lines) == 0
    assert world["requested"] == [[OLD]]
    assert sum(AGED.format(1, 1) in line and OLD in line for line in lines) == 1
    after = _cache(tmp_path)
    assert after[OLD]["fetched_at"] == later.isoformat() and "metrics" in after[OLD]["cve"]
    assert {cve: after[cve] for cve in (YOUNG, DONE, FORTI, WINDOWS)} == \
        {cve: before[cve] for cve in (YOUNG, DONE, FORTI, WINDOWS)}
    assert _item(tmp_path, OLD)["cvss"] == 9.1

    # 다시 조회한 결과는 그 시각으로 저장돼 하루 안에는 다시 조회하지 않는다
    world["requested"].clear()
    assert _run_at(tmp_path, later + timedelta(hours=3)) == 0
    assert world["requested"] == []


def test_stale_unanalyzed_entry_counts_as_missing_for_new_combination(tmp_path, world, slack):
    forti = _forti_nvd().raw | {"vulnStatus": "Awaiting Analysis"}
    world["requery"] = [_lookup(forti)]
    _baseline(tmp_path, world)
    (tmp_path / "state" / "state.json").unlink()  # 기록이 없어 모두 새 조합. 저장 결과는 30일 안이라 예전에는 그대로 썼다
    later = NOW + timedelta(days=2)
    lines = []
    assert _run_at(tmp_path, later, lines) == 0
    assert world["requested"] == [[FORTI]]  # 없음으로 저장된 WINDOWS는 30일 규칙 그대로
    assert sum(AGED.format(1, 1) in line for line in lines) == 1
    assert _cache(tmp_path)[FORTI]["fetched_at"] == later.isoformat()


def test_stale_unanalyzed_lookup_shares_the_cap_after_uncached_and_oldest_first(tmp_path, world, slack, monkeypatch):
    none, two_h, one_h, three_h = "CVE-2026-0919", "CVE-2026-0911", "CVE-2026-0912", "CVE-2026-0913"
    raws = {cve: _win_raw(cve) for cve in (none, two_h, one_h, three_h)}
    _baseline(tmp_path, world, *raws.values())
    for cve, hours in ((two_h, 2), (one_h, 1), (three_h, 3)):  # none은 저장 결과가 아예 없다
        _put(tmp_path, cve, raws[cve], NOW + timedelta(hours=hours))
    world["requery"] += [_lookup(raw) for raw in raws.values()]  # 다시 조회해도 여전히 분석 전
    monkeypatch.setattr(pipeline, "UNCACHED_RECORDED_PER_RUN", 2)

    later = NOW + timedelta(days=3)
    lines = []
    assert _run_at(tmp_path, later, lines) == 0
    assert world["requested"] == [[none, one_h]]  # 저장 결과가 없는 것 먼저, 남은 한 자리는 가장 오래된 것
    assert sum(AGED.format(3, 1) in line and "실행당 최대 2건" in line for line in lines) == 1

    world["requested"].clear()
    lines = []
    assert _run_at(tmp_path, later + timedelta(hours=3), lines) == 0
    assert world["requested"] == [[two_h, three_h]]  # CVE 번호 순이 아니라 저장 시각이 오래된 순
    assert sum(AGED.format(2, 2) in line for line in lines) == 1

    world["requested"].clear()
    lines = []
    assert _run_at(tmp_path, later + timedelta(hours=6), lines) == 0
    assert world["requested"] == []
    assert not any("분석 전 상태로 저장된 지" in line for line in lines)


def test_cap_zero_keeps_using_the_stored_record(tmp_path, world, slack, monkeypatch):
    _baseline(tmp_path, world, _win_raw(OLD, score=9.1))
    _put(tmp_path, OLD, _win_raw(OLD, score=9.1), NOW)
    monkeypatch.setattr(pipeline, "UNCACHED_RECORDED_PER_RUN", 0)
    lines = []
    assert _run_at(tmp_path, NOW + timedelta(days=2), lines) == 0
    assert world["requested"] == []
    assert sum(AGED.format(1, 0) in line for line in lines) == 1
    assert _item(tmp_path, OLD)["cvss"] == 9.1  # 다시 조회하기 전까지는 저장된 레코드를 그대로 쓴다


# ---------------------------------------------------------------- dry-run, 알림

def test_dry_run_refreshes_in_memory_but_writes_nothing(tmp_path, world, slack):
    base = _baseline(tmp_path, world, _win_raw(OLD), _win_raw(YOUNG))
    later = NOW + timedelta(days=2)
    _put(tmp_path, OLD, _win_raw(OLD), NOW)
    _put(tmp_path, YOUNG, _win_raw(YOUNG), later - timedelta(hours=1))
    world["nvd"] = base + [_window(_win_raw(YOUNG, status="Awaiting Analysis", score=9.1))]  # 수정분에 다시 왔다
    world["requery"].append(_lookup(_win_raw(OLD, status="Awaiting Analysis", score=9.1)))
    folder = tmp_path / "state"
    before = {path.name: path.read_bytes() for path in folder.iterdir()}
    slack.payloads.clear()
    lines = []
    assert _run_at(tmp_path, later, lines, dry_run=True) == 0
    assert world["requested"] == [[OLD]]
    assert sum(REPLACED.format(1) + "(dry-run이라 파일에는 안 씀)" in line for line in lines) == 1
    assert sum(AGED.format(1, 1) in line for line in lines) == 1
    assert {path.name: path.read_bytes() for path in folder.iterdir()} == before
    assert slack.payloads == []


def test_rereading_the_same_record_sends_no_alert(tmp_path, world, slack):
    forti = _forti_nvd().raw | {"vulnStatus": "Undergoing Analysis"}  # 기록된 KEV 이름 일치 조합(확정·긴급)
    late = _win_raw(status="Awaiting Analysis", score=9.1)            # 다시 평가 대상(확인 필요·높음: 알림 등급)
    world["requery"] = [_lookup(forti), _lookup(late)]
    _baseline(tmp_path, world, late)
    _put(tmp_path, LATE, late, NOW)
    before = _entries(tmp_path)
    assert (before[(LATE, "os-01")]["priority"], before[(LATE, "os-01")]["status"]) == ("high", "review")
    assert before[(FORTI, "fw-01")]["status"] == "confirmed"

    slack.payloads.clear()
    later = NOW + timedelta(days=2)
    assert _run_at(tmp_path, later) == 0
    assert world["requested"] == [[FORTI, LATE]]  # 둘 다 다시 읽었고 결과는 같다
    assert _cache(tmp_path)[FORTI]["fetched_at"] == _cache(tmp_path)[LATE]["fetched_at"] == later.isoformat()
    assert slack.payloads == []
    after = _entries(tmp_path)
    for key in ((FORTI, "fw-01"), (LATE, "os-01")):
        assert {k: after[key][k] for k in ("priority", "status", "notified_at")} == \
            {k: before[key][k] for k in ("priority", "status", "notified_at")}
