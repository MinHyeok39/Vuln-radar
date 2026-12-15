"""진입점(pipeline.run) 통합 테스트. 수집기와 슬랙은 모두 가짜로 바꾼다(네트워크 없음)."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from vuln_radar import pipeline
from vuln_radar.collectors import epss, kev, nvd
from vuln_radar.collectors._common import CollectorError
from vuln_radar.models import BASIS_NAME_ONLY, CpeMatch, VulnRecord
from vuln_radar.notifier import SlackNotifier

NOW = datetime(2026, 12, 11, 6, tzinfo=UTC)
WEBHOOK = "https://example.invalid/services/T000/B000/SECRETTOKEN"  # 가짜 주소(.invalid는 실제로 연결되지 않음)

CHROME = "CVE-2026-0001"   # NVD 수정분, CPE 범위 안 → 확정, CVSS 9.6 → 높음
EXCHANGE = "CVE-2026-0002"  # NVD 수정분, 버전 경계 비교 불가 → 확인 필요, CVSS 7.5 → 보통(확인 필요는 알림 안 함)
FORTI = "CVE-2026-0003"    # KEV만(이름 일치) → NVD 재조회 → CPE 범위 안 → 확정, KEV → 긴급
WINDOWS = "CVE-2026-0004"  # KEV만, 재조회에 없음 → 확인 필요, KEV → 긴급, os-01은 지원 종료


def _chrome(cvss=9.6):
    return VulnRecord(
        CHROME, "nvd", published=NOW - timedelta(days=1), cvss_score=cvss,
        description="Use after free in <!channel> Chrome & friends <https://evil.example|click>",
        cpe_matches=[CpeMatch("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "google", "chrome",
                              version_end_excluding="159.0.8154.58")],
    )


def _exchange():
    return VulnRecord(
        EXCHANGE, "nvd", published=NOW - timedelta(days=1), cvss_score=7.5,
        cpe_matches=[CpeMatch("cpe:2.3:a:microsoft:exchange_server:*:*:*:*:*:*:*:*", "microsoft",
                              "exchange_server", version_end_excluding="15.2.1258.x")],
    )


def _kev():
    return [
        VulnRecord(FORTI, "kev", vendor="Fortinet", product="FortiOS", in_kev=True,
                   title="Fortinet FortiOS Out-of-Bound Write", kev_known_ransomware=True),
        VulnRecord(WINDOWS, "kev", vendor="Microsoft", product="Windows", in_kev=True,
                   title="Microsoft Windows Privilege Escalation"),
    ]


def _forti_nvd():
    """재조회 응답. 저장소에는 NVD 원본(cve 객체)이 들어가므로 원본에서 파싱한 레코드를 쓴다."""
    raw = {
        "id": FORTI, "vulnStatus": "Analyzed", "published": "2026-11-11T00:00:00.000",
        "lastModified": "2026-11-12T00:00:00.000", "cisaExploitAdd": "2026-11-11",
        "descriptions": [{"lang": "en", "value": "FortiOS out-of-bounds write"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": 9.8, "baseSeverity": "CRITICAL", "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
        "affected": [{"source": "psirt@fortinet.com", "affectedData": [{
            "vendor": "Fortinet", "product": "FortiOS", "defaultStatus": "unaffected",
            "versions": [{"version": "7.2.0", "status": "affected", "lessThanOrEqual": "7.2.6",
                          "versionType": "semver"}]}]}],
    }
    return VulnRecord(FORTI, "nvd", raw=raw)


class FakePost:
    def __init__(self, statuses=None):
        self.statuses = list(statuses or [])
        self.payloads = []

    def post(self, url, json=None, timeout=None):
        assert url == WEBHOOK
        self.payloads.append(json)
        status = self.statuses.pop(0) if self.statuses else 200
        return type("R", (), {"status_code": status, "text": "ok" if status == 200 else "invalid_blocks",
                              "headers": {}})()


@pytest.fixture
def world(monkeypatch):
    """가짜 수집기. world['nvd']를 바꿔 실행마다 다른 결과를 준다."""
    data = {"kev": _kev(), "nvd": [_chrome(), _exchange()], "requery": [_forti_nvd()],
            "requested": [], "fail": None, "windows": []}

    def fake_kev(**kwargs):
        if data["fail"] == "kev":
            raise CollectorError("GET kev failed")
        return list(data["kev"])

    def fake_nvd(*, since, now):
        if data["fail"] == "nvd":
            raise CollectorError("GET nvd failed")
        data["windows"].append((since, now))
        return list(data["nvd"])

    def fake_cves(ids, on_result=None):
        ids = list(ids)
        data["requested"].append(ids)
        found = []
        for index, cve in enumerate(ids):
            if data["fail"] == "requery" and index == 1:
                raise CollectorError("GET nvd failed")
            record = next((r for r in data["requery"] if r.cve_id == cve), None)
            if record is not None:
                record = nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": record.raw}]})[0]
                found.append(record)
            if on_result is not None:
                on_result(cve, record)
        return found

    def fake_epss(ids):
        return [VulnRecord(cve, "epss", epss_score=0.01) for cve in ids]

    monkeypatch.setattr(kev, "collect", fake_kev)
    monkeypatch.setattr(nvd, "collect", fake_nvd)
    monkeypatch.setattr(nvd, "collect_cves", fake_cves)
    monkeypatch.setattr(epss, "collect", fake_epss)
    return data


@pytest.fixture
def slack(monkeypatch):
    session = FakePost()

    def factory(channel, *, environ=None):
        assert channel == "slack"
        return SlackNotifier(WEBHOOK, session=session, sleep=lambda s: None)

    monkeypatch.setattr(pipeline, "create_notifier", factory)
    return session


def _run(tmp_path, lines, **kwargs):
    return pipeline.run(state_path=tmp_path / "state" / "state.json", now=NOW, environ={},
                        out=lines.append, **kwargs)


def _entries(tmp_path):
    data = json.loads((tmp_path / "state" / "state.json").read_text(encoding="utf-8"))
    return {(cve, asset): entry for cve, assets in data["entries"].items() for asset, entry in assets.items()}


def test_dry_run_first_run_prints_baseline_and_samples_without_writing(tmp_path, world, slack):
    lines = []
    assert _run(tmp_path, lines, dry_run=True, preview_limit=3) == 0
    text = "\n".join(lines)
    assert not (tmp_path / "state").exists()
    assert slack.payloads == []
    assert world["requested"] == [[FORTI, WINDOWS]]
    assert "기준선 4건 기록" in text
    assert "기준선이 아니었다면 알림 대상 3건" in text
    assert "<!channel>" not in text and "&lt;!channel&gt;" in text
    assert ":warning: *확인 필요*" in text and "*지원 종료 버전*" in text
    assert "https://nvd.nist.gov/vuln/detail/" in text


def test_first_run_records_baseline_then_only_changes_alert(tmp_path, world, slack):
    lines = []
    assert _run(tmp_path, lines) == 0
    # 머리 메시지(실행 시각·기준선 건수) 다음에 기준선 요약
    assert len(slack.payloads) == 2 and "vuln-radar 스캔" in json.dumps(slack.payloads[0], ensure_ascii=False)
    assert "기준선 4건 기록" in json.dumps(slack.payloads[1], ensure_ascii=False)
    entries = _entries(tmp_path)
    assert entries[(FORTI, "fw-01")]["status"] == "confirmed"
    assert entries[(WINDOWS, "os-01")]["status"] == "review"
    assert all(entry["notified_at"] is None for entry in entries.values())

    # 같은 결과로 다시 돌리면: 알림 없음, 이미 기록된 KEV 쌍은 재조회하지 않는다.
    slack.payloads.clear()
    world["requested"].clear()
    assert _run(tmp_path, []) == 0
    assert slack.payloads == []
    assert world["requested"] == []

    # 보통(확인 필요)은 알리지 않고, 높음 → 긴급 같은 상승만 알린다. 등급 하락은 알리지 않는다.
    world["nvd"] = [_chrome(cvss=5.0), _exchange()]
    assert _run(tmp_path, []) == 0
    assert slack.payloads == []
    assert _entries(tmp_path)[(CHROME, "brw-01")]["priority"] == "high"

    world["kev"] = _kev() + [VulnRecord(CHROME, "kev", vendor="Google", product="Chromium", in_kev=True)]
    assert _run(tmp_path, []) == 0
    body = json.dumps(slack.payloads, ensure_ascii=False)
    assert len(slack.payloads) == 2 and CHROME in body and "재알림: 이전 높음/확정" in body
    entry = _entries(tmp_path)[(CHROME, "brw-01")]
    assert (entry["priority"], entry["notified_at"]) == ("urgent", NOW.isoformat())


def test_failed_delivery_is_not_recorded_and_fails(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0  # 기준선
    world["kev"] = _kev() + [VulnRecord("CVE-2026-0009", "kev", vendor="Google", product="Chrome", in_kev=True)]
    slack.statuses = [400]
    lines = []
    assert _run(tmp_path, lines) == 1
    assert any("전송 실패" in line for line in lines)
    assert ("CVE-2026-0009", "brw-01") not in _entries(tmp_path)
    assert all("SECRETTOKEN" not in line for line in lines)

    slack.statuses = []
    assert _run(tmp_path, []) == 0
    assert _entries(tmp_path)[("CVE-2026-0009", "brw-01")]["notified_at"] is not None


def test_failed_baseline_delivery_writes_nothing(tmp_path, world, slack):
    slack.statuses = [500] * 10
    assert _run(tmp_path, []) == 1
    assert not (tmp_path / "state" / "state.json").exists()


def test_collector_failure_sends_and_writes_nothing(tmp_path, world, slack):
    world["fail"] = "kev"
    lines = []
    assert _run(tmp_path, lines) == 1
    assert slack.payloads == []
    # 알림 기록·대시보드는 쓰지 않고 실행 기록(runs.json)에만 실패를 남긴다
    assert sorted(path.name for path in (tmp_path / "state").iterdir()) == ["runs.json"]
    assert any("수집 실패" in line for line in lines)


def test_corrupt_state_fails(tmp_path, world, slack):
    path = tmp_path / "state" / "state.json"
    path.parent.mkdir()
    path.write_text("{broken", encoding="utf-8")
    assert _run(tmp_path, []) == 1
    assert slack.payloads == []


def test_main_requires_webhook_unless_dry_run(tmp_path, world, monkeypatch, capsys):
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    assert pipeline.main(["--state", str(tmp_path / "s.json")]) == 1
    assert "SLACK_WEBHOOK_URL" in capsys.readouterr().out
    assert pipeline.main(["--state", str(tmp_path / "s.json"), "--dry-run"]) == 0
    assert not (tmp_path / "s.json").exists()


def _cache(tmp_path):
    data = json.loads((tmp_path / "state" / "nvd_cache.json").read_text(encoding="utf-8"))
    return data["entries"]


def test_requery_results_are_cached_per_cve_and_reused(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0
    cache = _cache(tmp_path)
    assert set(cache) == {FORTI, WINDOWS}
    assert cache[FORTI]["cve"]["id"] == FORTI and cache[WINDOWS]["cve"] is None  # NVD에 없음도 저장
    assert cache[FORTI]["fetched_at"] == NOW.isoformat()

    # 기록이 없어진 상황(새 조합)이라도 30일 안의 저장 결과가 있으면 조회하지 않고 그대로 쓴다.
    (tmp_path / "state" / "state.json").unlink()
    world["requested"].clear()
    lines = []
    assert _run(tmp_path, lines) == 0
    assert world["requested"] == []
    assert any("NVD 레코드 1건 사용(이번 조회 0건" in line for line in lines)
    assert _entries(tmp_path)[(FORTI, "fw-01")]["status"] == "confirmed"


def test_cached_results_older_than_cache_days_are_fetched_again_for_new_pairs(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0
    later = NOW + timedelta(days=31)

    # 이미 기록된 조합은 기간이 지나도 다시 조회하지 않는다(저장 결과로 매칭).
    world["requested"].clear()
    assert pipeline.run(state_path=tmp_path / "state" / "state.json", now=later, environ={}, out=[].append) == 0
    assert world["requested"] == []

    # 기록에 없는 새 조합이 필요로 하면 30일 지난 결과는 다시 조회한다.
    (tmp_path / "state" / "state.json").unlink()
    assert pipeline.run(state_path=tmp_path / "state" / "state.json", now=later, environ={}, out=[].append) == 0
    assert world["requested"] == [[FORTI, WINDOWS]]
    assert _cache(tmp_path)[FORTI]["fetched_at"] == later.isoformat()


def test_interrupted_requery_keeps_progress_and_resumes(tmp_path, world, slack):
    world["fail"] = "requery"
    lines = []
    assert _run(tmp_path, lines) == 1
    assert any("NVD 재조회 실패" in line for line in lines)
    assert not (tmp_path / "state" / "state.json").exists()
    assert set(_cache(tmp_path)) == {FORTI}

    world["fail"] = None
    world["requested"].clear()
    assert _run(tmp_path, []) == 0
    assert world["requested"] == [[WINDOWS]]


def test_dry_run_uses_cache_but_never_writes_it(tmp_path, world, slack):
    assert _run(tmp_path, [], dry_run=True) == 0
    assert not (tmp_path / "state").exists()
    assert _run(tmp_path, []) == 0
    before = (tmp_path / "state" / "nvd_cache.json").read_bytes()
    (tmp_path / "state" / "state.json").unlink()
    world["requested"].clear()
    assert _run(tmp_path, [], dry_run=True) == 0
    assert world["requested"] == []
    assert (tmp_path / "state" / "nvd_cache.json").read_bytes() == before


def test_corrupt_cache_fails(tmp_path, world, slack):
    path = tmp_path / "state" / "nvd_cache.json"
    path.parent.mkdir()
    path.write_text('{"version": 1, "entries": {"CVE-2026-0003": {"fetched_at": "x", "cve": null}}}',
                    encoding="utf-8")
    lines = []
    assert _run(tmp_path, lines) == 1
    assert slack.payloads == []


def _state(tmp_path):
    return json.loads((tmp_path / "state" / "state.json").read_text(encoding="utf-8"))


def _run_at(tmp_path, when, lines=None, **kwargs):
    return pipeline.run(state_path=tmp_path / "state" / "state.json", now=when, environ={},
                        out=(lines if lines is not None else []).append, **kwargs)


def test_nvd_window_starts_one_hour_before_last_successful_collection(tmp_path, world, slack):
    lines = []
    assert _run(tmp_path, lines) == 0
    assert world["windows"] == [(NOW - timedelta(hours=12), NOW)]  # 기록 없음: 최근 12시간
    assert _state(tmp_path)["nvd_collected_at"] == NOW.isoformat()
    assert any("기록 없음, 최근 12시간" in line for line in lines)

    later = NOW + timedelta(hours=7)  # 실행이 늦거나 빠져도 마지막 성공부터 이어서 본다
    assert _run_at(tmp_path, later) == 0
    assert world["windows"][-1] == (NOW - timedelta(hours=1), later)
    assert _state(tmp_path)["nvd_collected_at"] == later.isoformat()


def test_failed_collection_keeps_last_collection_time(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0
    world["fail"] = "nvd"
    assert _run_at(tmp_path, NOW + timedelta(hours=3)) == 1
    assert _state(tmp_path)["nvd_collected_at"] == NOW.isoformat()
    world["fail"] = None
    later = NOW + timedelta(hours=6)
    assert _run_at(tmp_path, later) == 0
    assert world["windows"][-1] == (NOW - timedelta(hours=1), later)


def test_failed_delivery_keeps_last_collection_time(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0
    world["kev"] = _kev() + [VulnRecord("CVE-2026-0009", "kev", vendor="Google", product="Chrome", in_kev=True)]
    slack.statuses = [400]
    assert _run_at(tmp_path, NOW + timedelta(hours=3)) == 1
    assert _state(tmp_path)["nvd_collected_at"] == NOW.isoformat()


def test_legacy_state_without_collection_time_uses_updated_at(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0
    path = tmp_path / "state" / "state.json"
    data = _state(tmp_path)
    del data["nvd_collected_at"]
    data["updated_at"] = (NOW - timedelta(hours=20)).isoformat()
    path.write_text(json.dumps(data), encoding="utf-8")
    assert _run(tmp_path, []) == 0
    assert world["windows"][-1] == (NOW - timedelta(hours=21), NOW)


def test_nvd_window_is_capped_at_120_days(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0
    later = NOW + timedelta(days=200)
    lines = []
    assert _run_at(tmp_path, later, lines) == 0
    assert world["windows"][-1] == (later - timedelta(days=120), later)
    assert any("120일까지만" in line for line in lines)


def test_kev_named_cve_in_nvd_window_is_cached_for_later_runs(tmp_path, world, slack):
    """KEV 이름 일치 CVE가 기준선 때 NVD 수정분에 있으면 재조회 대상이 아니다. 그 레코드를 저장해야
    다음 실행(수정분에서 빠지고 이미 기록된 조합)에서도 NVD 레코드로 매칭된다."""
    forti = _forti_nvd()
    world["nvd"] = [_chrome(), _exchange(), nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": forti.raw}]})[0]]
    assert _run(tmp_path, []) == 0
    assert world["requested"] == [[WINDOWS]]  # FORTI는 수정분에 있어 조회하지 않음
    assert _cache(tmp_path)[FORTI]["cve"]["id"] == FORTI

    world["nvd"] = [_chrome(), _exchange()]
    world["requested"].clear()
    lines = []
    assert _run_at(tmp_path, NOW + timedelta(hours=3), lines) == 0
    assert world["requested"] == []
    assert any("NVD 레코드 1건 사용" in line and "NVD 레코드 없음 1건: " + WINDOWS in line for line in lines)
    assert slack.payloads[-1:] and "기준선" in json.dumps(slack.payloads[0], ensure_ascii=False)
    assert len(slack.payloads) == 2  # 머리 메시지와 기준선 요약뿐. 같은 결과라 알림 없음


# ---------------------------------------------------------------- 기록된 이름 일치 CVE 중 저장 결과가 없는 것

PATH_EQUIV = "CVE-2026-105519"  # 실제 bot-state: os-01 이름 일치, 기준선 때 수정분에 있어 재조회에서 빠지고 저장도 안 됨


def _kev_path_equiv():
    return VulnRecord(PATH_EQUIV, "kev", vendor="Microsoft", product="Windows", in_kev=True,
                      title="Microsoft Windows Improper Resolution of Path Equivalence Vulnerability")


def _nvd_path_equiv():
    raw = {"id": PATH_EQUIV, "vulnStatus": "Received", "published": "2026-12-10T00:00:00.000",
           "lastModified": "2026-12-11T00:00:00.000",
           "descriptions": [{"lang": "en", "value": "Windows path equivalence"}]}
    return nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": raw}]})[0]


def _drop_from_cache(tmp_path, *cve_ids):
    """43aab6d 전 코드처럼 수정분에 있던 KEV 이름 일치 CVE를 저장하지 않은 상태를 만든다."""
    path = tmp_path / "state" / "nvd_cache.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    for cve_id in cve_ids:
        data["entries"].pop(cve_id)
    path.write_text(json.dumps(data), encoding="utf-8")


def test_uncached_recorded_name_only_cve_is_fetched_once(tmp_path, world, slack):
    world["kev"] = _kev() + [_kev_path_equiv()]
    world["nvd"] = [_chrome(), _exchange(), _nvd_path_equiv()]  # 기준선 때 수정분에 있었다
    assert _run(tmp_path, []) == 0
    assert world["requested"] == [[FORTI, WINDOWS]]  # 수정분에 있는 PATH_EQUIV는 새 조합 재조회 대상이 아님
    assert (PATH_EQUIV, "os-01") in _entries(tmp_path)
    _drop_from_cache(tmp_path, PATH_EQUIV)

    # 다음 실행: 수정분에서 빠졌고 이미 기록된 조합. 예전에는 다시 조회되지 않았다.
    world["nvd"] = [_chrome(), _exchange()]
    world["requested"].clear()
    lines = []
    assert _run_at(tmp_path, NOW + timedelta(hours=3), lines) == 0
    assert world["requested"] == [[PATH_EQUIV]]
    assert any("저장 결과가 아예 없는 1건에서 1건" in line and PATH_EQUIV in line for line in lines)
    assert PATH_EQUIV in _cache(tmp_path) and _cache(tmp_path)[PATH_EQUIV]["cve"] is None  # NVD에 없음도 저장
    runs = json.loads((tmp_path / "state" / "runs.json").read_text(encoding="utf-8"))["runs"]
    assert runs[-1]["collected"]["requeried"] == 1

    # 한 번 저장했으면(없음 포함) 다시 조회하지 않는다.
    world["requested"].clear()
    assert _run_at(tmp_path, NOW + timedelta(hours=6)) == 0
    assert world["requested"] == []


def test_uncached_recorded_lookup_is_capped_per_run(tmp_path, world, slack, monkeypatch):
    assert _run(tmp_path, []) == 0
    _drop_from_cache(tmp_path, FORTI, WINDOWS)
    monkeypatch.setattr(pipeline, "UNCACHED_RECORDED_PER_RUN", 1)
    world["requested"].clear()
    for hours in (3, 6, 9):
        assert _run_at(tmp_path, NOW + timedelta(hours=hours)) == 0
    assert world["requested"] == [[FORTI], [WINDOWS]]  # 실행당 1건, 다 채운 뒤에는 조회 없음
    assert _entries(tmp_path)[(FORTI, "fw-01")]["status"] == "confirmed"


def test_uncached_recorded_targets_include_path_equivalence_cve():
    from vuln_radar.models import MatchResult
    from vuln_radar.nvd_cache import NvdCache

    def m(cve, asset="os-01", basis=BASIS_NAME_ONLY):
        return MatchResult(cve_id=cve, asset_id=asset, basis=basis, evidence="KEV 이름 일치")

    cache = NvdCache()
    cache.put("CVE-2002-0367", None, NOW - timedelta(days=60))  # 오래됐어도 항목이 있으면 대상 아님
    matches = [m(PATH_EQUIV), m("CVE-2002-0367"), m("CVE-2026-0005"), m("CVE-2026-0006"),
               m("CVE-2026-0007", basis="cpe_range")]
    recorded = {(PATH_EQUIV, "os-01"), ("CVE-2002-0367", "os-01"), ("CVE-2026-0006", "os-01"),
                ("CVE-2026-0007", "os-01")}
    window = {"CVE-2026-0006"}  # 이번 수정분에 있으면 그 레코드를 쓰고 저장한다
    # CVE-2026-0005는 기록에 없는 새 조합이라 _requery_targets 쪽에서 조회한다
    assert pipeline._uncached_recorded(matches, window, recorded, cache) == [PATH_EQUIV]
