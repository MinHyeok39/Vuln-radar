"""진입점(pipeline.run) 통합 테스트. 수집기와 슬랙은 모두 가짜로 바꾼다(네트워크 없음)."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from vuln_radar import pipeline
from vuln_radar.collectors import epss, kev, nvd
from vuln_radar.collectors._common import CollectorError
from vuln_radar.models import AffectedProduct, AffectedVersion, CpeMatch, VulnRecord
from vuln_radar.notifier import SlackNotifier

NOW = datetime(2026, 12, 11, 6, tzinfo=UTC)
WEBHOOK = "https://hooks.slack.com/services/T000/B000/SECRETTOKEN"

CHROME = "CVE-2026-0001"   # NVD 수정분, CPE 범위 안 → 확정, CVSS 9.6 → 높음
EXCHANGE = "CVE-2026-0002"  # NVD 수정분, 자산 버전 비교 불가 → 확인 필요, CVSS 7.5 → 보통(확인 필요는 알림 안 함)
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
                              "exchange_server", version_end_excluding="15.2.1258.32")],
    )


def _kev():
    return [
        VulnRecord(FORTI, "kev", vendor="Fortinet", product="FortiOS", in_kev=True,
                   title="Fortinet FortiOS Out-of-Bound Write", kev_known_ransomware=True),
        VulnRecord(WINDOWS, "kev", vendor="Microsoft", product="Windows", in_kev=True,
                   title="Microsoft Windows Privilege Escalation"),
    ]


def _forti_nvd():
    return VulnRecord(
        FORTI, "nvd", published=NOW - timedelta(days=30), cvss_score=9.8, in_kev=True,
        affected=[AffectedProduct(vendor="Fortinet", product="FortiOS", versions=[
            AffectedVersion("7.2.0", "affected", less_than_or_equal="7.2.6", version_type="semver")])],
    )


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
            "requested": [], "fail": None}

    def fake_kev(**kwargs):
        if data["fail"] == "kev":
            raise CollectorError("GET kev failed")
        return list(data["kev"])

    def fake_nvd(**kwargs):
        assert kwargs["hours"] == 12
        return list(data["nvd"])

    def fake_cves(ids):
        ids = list(ids)
        data["requested"].append(ids)
        return [r for r in data["requery"] if r.cve_id in ids]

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
    assert len(slack.payloads) == 1 and "기준선 4건 기록" in json.dumps(slack.payloads[0], ensure_ascii=False)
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
    assert len(slack.payloads) == 1 and CHROME in body and "재알림: 이전 높음/확정" in body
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
    assert not (tmp_path / "state").exists()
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
