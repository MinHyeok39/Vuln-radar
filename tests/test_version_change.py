"""자산 버전 변경 처리: 버전이 바뀐 자산의 기록을 다시 판정(해당 없어짐), 되돌리면 다시 알림, 자동 확인 실패 시 7일 안의
마지막 성공값으로 비교. 네트워크 없음(가짜 수집기·probe·슬랙)."""

import json
import socket
from datetime import UTC, datetime, timedelta

import pytest

from vuln_radar.collectors import nvd
from vuln_radar.discovery import discover_assets, log_line
from vuln_radar.models import DISCOVER_SSH, Asset, DiscoverSpec, LastDiscovery
from vuln_radar.notifier import discovered_suffix
from vuln_radar.state import AssetRecord, StateError, load_state, save_state
from vuln_radar import state as st

from test_discovery import _probes
from test_pipeline import NOW, _run_at, slack, world  # noqa: F401  (fixture 재사용)

OPENSSH = "CVE-2026-0601"  # KEV 아님. OpenSSH < 9.6p1, CVSS 9.8 → 높음
OLD_BANNER = "SSH-2.0-OpenSSH_9.3"      # 업스트림 빌드 배너 → 선언값 9.3p1로 비교
NEW_BANNER = "SSH-2.0-OpenSSH_9.8p1"    # 범위 밖


def _openssh_raw():
    return {
        "id": OPENSSH, "vulnStatus": "Analyzed", "published": "2026-12-10T00:00:00.000",
        "lastModified": "2026-12-11T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "OpenSSH remote issue"}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": 9.8, "baseSeverity": "CRITICAL", "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
        "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [{
            "vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
            "versionEndExcluding": "9.6p1", "matchCriteriaId": "00000000-0000-0000-0000-000000000001"}]}]}],
    }


def _openssh():
    return nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": _openssh_raw()}]})[0]


def _state_json(tmp_path):
    return json.loads((tmp_path / "state" / "state.json").read_text(encoding="utf-8"))


def _board(tmp_path):
    return json.loads((tmp_path / "state" / "dashboard.json").read_text(encoding="utf-8"))


def _texts(payloads):
    return json.dumps(payloads, ensure_ascii=False)


def _run(tmp_path, when, banner, lines=None):
    probes, _ = _probes(http="Apache/2.4.58 (Unix)", ssh=banner)
    return _run_at(tmp_path, when, lines, discovery_probes=probes)


def _alerted(tmp_path, world, slack):
    """기준선 → OpenSSH CVE가 NVD 수정분에 들어와 ssh-01(9.3p1)에 확정·알림."""
    assert _run(tmp_path, NOW, OLD_BANNER) == 0
    world["nvd"] = world["nvd"] + [_openssh()]
    slack.payloads.clear()
    assert _run(tmp_path, NOW + timedelta(hours=3), OLD_BANNER) == 0
    assert OPENSSH in _texts(slack.payloads)
    data = _state_json(tmp_path)
    assert data["entries"][OPENSSH]["ssh-01"]["status"] == "confirmed"
    assert data["assets"]["ssh-01"] == {"compared": "9.3p1", "last_discovery": {
        "banner_version": "9.3", "compared": "9.3p1", "checked_at": "2026-12-11T09:00:00Z", "status": "ok",
        "declared": "9.3p1"}}


# ------------------------------------------------------------------ 버전 변경 → 해당 없어짐 → 되돌리면 다시 알림

def test_version_bump_clears_match_from_stored_record_and_going_back_realerts(tmp_path, world, slack):
    _alerted(tmp_path, world, slack)

    # 수정분에서 빠진 뒤 버전을 올린다. 예전에는 다시 평가되지 않아 확정 기록이 그대로 남았다.
    world["nvd"] = [r for r in world["nvd"] if r.cve_id != OPENSSH]
    world["requery"].append(_openssh())
    world["requested"].clear()
    slack.payloads.clear()
    lines = []
    assert _run(tmp_path, NOW + timedelta(hours=6), NEW_BANNER, lines) == 0
    assert "[버전 변경] ssh-01 9.3p1 → 9.8p1. 이 자산의 기록과 해당 없어졌던 쌍을 다시 판정" in lines
    assert world["requested"] == [[OPENSSH]]  # 저장 결과가 없어 한 번 조회(실행당 상한 안)
    assert f"[해당 없어짐] 자산 버전이 바뀌어 기록에서 지울 쌍 1건: {OPENSSH}·ssh-01(9.3p1 → 9.8p1)" in lines
    data = _state_json(tmp_path)
    assert OPENSSH not in data["entries"]
    assert data["assets"]["ssh-01"]["compared"] == "9.8p1" and data["assets"]["ssh-01"]["resolved"] == [OPENSSH]
    # 다른 알림이 없어도 머리 메시지 한 건으로 알린다
    assert len(slack.payloads) == 1 and "해당 없어짐 1건(자산 버전 변경)" in slack.payloads[0]["text"]
    excluded = {(e["cve_id"], e["asset_id"]): e for e in _board(tmp_path)["excluded"]}
    assert excluded[(OPENSSH, "ssh-01")]["reason"] == "range"
    assert excluded[(OPENSSH, "ssh-01")]["version_change"] == {"from": "9.3p1", "to": "9.8p1"}

    # 같은 버전으로 한 번 더: 바뀐 것이 없으니 다시 판정도 해당 없어짐도 없다
    slack.payloads.clear()
    lines = []
    assert _run(tmp_path, NOW + timedelta(hours=9), NEW_BANNER, lines) == 0
    assert not any(line.startswith(("[버전 변경]", "[해당 없어짐]")) for line in lines)
    assert slack.payloads == []
    assert all("version_change" not in e for e in _board(tmp_path)["excluded"])

    # 버전을 되돌리면 저장한 레코드로 다시 판정해 새 매칭으로 다시 알린다(조회 없음)
    world["requested"].clear()
    lines = []
    assert _run(tmp_path, NOW + timedelta(hours=12), OLD_BANNER, lines) == 0
    assert "[버전 변경] ssh-01 9.8p1 → 9.3p1. 이 자산의 기록과 해당 없어졌던 쌍을 다시 판정" in lines
    assert world["requested"] == []
    body = _texts(slack.payloads)
    assert OPENSSH in body and "새 매칭 1" in slack.payloads[0]["text"]
    data = _state_json(tmp_path)
    assert data["entries"][OPENSSH]["ssh-01"]["status"] == "confirmed"
    assert "resolved" not in data["assets"]["ssh-01"]  # 다시 맞아 기록됐으니 목록에서 뺐다


def test_rematched_pair_whose_alert_fails_is_retried_without_another_version_change(tmp_path, world, slack):
    """되돌려서 다시 맞은 쌍의 알림 전송이 실패하면 pending으로 두고, 버전이 그대로인 다음 실행에서 다시 보낸다."""
    _alerted(tmp_path, world, slack)
    world["nvd"] = [r for r in world["nvd"] if r.cve_id != OPENSSH]
    world["requery"].append(_openssh())
    assert _run(tmp_path, NOW + timedelta(hours=6), NEW_BANNER) == 0  # 해당 없어짐

    slack.payloads.clear()
    slack.statuses = [400]  # 머리 메시지에서 멈춘다 → 알림도 못 보냄
    lines = []
    assert _run(tmp_path, NOW + timedelta(hours=9), OLD_BANNER, lines) == 1
    data = _state_json(tmp_path)
    assert OPENSSH not in data["entries"]
    assert data["assets"]["ssh-01"]["resolved"] == [OPENSSH] and data["assets"]["ssh-01"]["pending"] == [OPENSSH]

    # 버전은 그대로(9.3p1). pending이라 다시 판정해 보낸다
    slack.payloads.clear()
    world["requested"].clear()
    lines = []
    assert _run(tmp_path, NOW + timedelta(hours=12), OLD_BANNER, lines) == 0
    assert not any(line.startswith("[버전 변경]") for line in lines)
    assert any(line.startswith("[다시 평가]") and "다시 맞았지만 알림을 못 보낸 쌍 1쌍(CVE 1건)" in line for line in lines)
    assert world["requested"] == [] and OPENSSH in _texts(slack.payloads)
    data = _state_json(tmp_path)
    assert data["entries"][OPENSSH]["ssh-01"]["notified_at"] is not None
    assert "resolved" not in data["assets"]["ssh-01"] and "pending" not in data["assets"]["ssh-01"]


def test_version_bump_while_cve_is_in_window_keeps_its_record_for_going_back(tmp_path, world, slack):
    _alerted(tmp_path, world, slack)
    assert OPENSSH not in json.loads((tmp_path / "state" / "nvd_cache.json").read_text(encoding="utf-8"))["entries"]

    # 수정분에 아직 있을 때 버전을 올린다: 수정분 레코드로 제외되고, 되돌릴 때 쓰도록 레코드를 저장한다
    lines = []
    assert _run(tmp_path, NOW + timedelta(hours=6), NEW_BANNER, lines) == 0
    assert any(line.startswith("[해당 없어짐]") for line in lines)
    assert OPENSSH in json.loads((tmp_path / "state" / "nvd_cache.json").read_text(encoding="utf-8"))["entries"]

    world["nvd"] = [r for r in world["nvd"] if r.cve_id != OPENSSH]
    world["requested"].clear()
    slack.payloads.clear()
    assert _run(tmp_path, NOW + timedelta(hours=9), OLD_BANNER) == 0
    assert world["requested"] == [] and OPENSSH in _texts(slack.payloads)


def test_declared_version_edit_also_counts_as_a_change(tmp_path, world, slack, monkeypatch):
    """자동 확인이 없는 자산도 assets.yaml 버전을 바꾸면 같은 방식으로 다시 판정한다(비교 버전 기준)."""
    _alerted(tmp_path, world, slack)
    data = _state_json(tmp_path)
    data["assets"]["web-01"]["compared"] = "2.4.57"  # 지난 실행은 2.4.57로 비교했다고 친다
    (tmp_path / "state" / "state.json").write_text(json.dumps(data), encoding="utf-8")
    lines = []
    assert _run(tmp_path, NOW + timedelta(hours=6), OLD_BANNER, lines) == 0
    assert "[버전 변경] web-01 2.4.57 → 2.4.58. 이 자산의 기록과 해당 없어졌던 쌍을 다시 판정" in lines


def test_first_run_with_asset_records_is_not_a_change(tmp_path, world, slack):
    """기록에 자산 값이 없던 상태(배포 직후)는 바뀐 것으로 보지 않고 기록만 한다."""
    _alerted(tmp_path, world, slack)
    data = _state_json(tmp_path)
    del data["assets"]
    (tmp_path / "state" / "state.json").write_text(json.dumps(data), encoding="utf-8")
    lines = []
    assert _run(tmp_path, NOW + timedelta(hours=6), NEW_BANNER, lines) == 0
    assert not any(line.startswith(("[버전 변경]", "[해당 없어짐]")) for line in lines)
    assert _state_json(tmp_path)["assets"]["ssh-01"]["compared"] == "9.8p1"


# ------------------------------------------------------------------ 자동 확인 실패 → 마지막 성공값(7일)

def test_failed_discovery_uses_last_compared_value_within_seven_days(tmp_path, world, slack):
    assert _run(tmp_path, NOW, NEW_BANNER) == 0
    for offset in (timedelta(days=1), timedelta(days=7)):  # 7일 정각까지는 마지막 성공값
        lines = []
        assert _run(tmp_path, NOW + offset, ConnectionRefusedError(), lines) == 0
        assert ("[경고] ssh-01 자동 확인 실패(접속 불가: ConnectionRefusedError, ssh_banner 127.0.0.1:2222). "
                "마지막 자동 확인값 9.8p1(12/11 15:00 KST)로 계속") in lines
        assert not any(line.startswith("[버전 변경]") for line in lines)  # 선언값으로 흔들리지 않는다
        ssh = next(a for a in _board(tmp_path)["assets"] if a["id"] == "ssh-01")
        assert ssh["version"] == "9.8p1"
        assert ssh["discovery"]["fallback"] is True and ssh["discovery"]["status"] == "unreachable"
        assert ssh["discovery"]["last"] == {"banner_version": "9.8p1", "compared": "9.8p1",
                                            "checked_at": "2026-12-11T06:00:00Z", "status": "ok", "declared": "9.3p1"}
        # 실패한 실행은 마지막 성공값을 바꾸지 않는다
        assert _state_json(tmp_path)["assets"]["ssh-01"]["last_discovery"]["checked_at"] == "2026-12-11T06:00:00Z"


def test_failed_discovery_uses_declared_value_after_seven_days(tmp_path, world, slack):
    assert _run(tmp_path, NOW, NEW_BANNER) == 0
    lines = []
    assert _run(tmp_path, NOW + timedelta(days=7, minutes=1), socket.timeout(), lines) == 0
    assert ("[경고] ssh-01 자동 확인 실패(접속 불가: TimeoutError, ssh_banner 127.0.0.1:2222). "
            "마지막 자동 확인값 9.8p1(12/11 15:00 KST)은 7일이 지나 선언값 9.3p1로 계속") in lines
    assert "[버전 변경] ssh-01 9.8p1 → 9.3p1. 이 자산의 기록과 해당 없어졌던 쌍을 다시 판정" in lines
    ssh = next(a for a in _board(tmp_path)["assets"] if a["id"] == "ssh-01")
    assert ssh["version"] == "9.3p1" and ssh["discovery"]["fallback"] is False and ssh["discovery"]["last"]


ASSET = Asset(id="ssh-x", vendor="OpenBSD", product="OpenSSH", version="9.2p1",
              discover=DiscoverSpec(type=DISCOVER_SSH, host="127.0.0.1", port=2222))
LAST = LastDiscovery(banner_version="9.3", compared="9.3p1", checked_at=NOW, status="ok")


def test_fallback_uses_compared_value_not_banner_value():
    """배너 9.3을 더 자세한 선언값 9.3p1로 비교했던 기록: 실패하면 배너 값(9.3)이 아니라 비교값(9.3p1)으로 비교한다."""
    (updated,), (result,) = discover_assets([ASSET], NOW + timedelta(days=2), _probes(ssh=OSError())[0],
                                            last={"ssh-x": LAST})
    assert result.fallback and result.used_version == "9.3p1" and updated.version == "9.3p1"
    assert log_line("ssh-x", result).endswith("마지막 자동 확인값 9.3p1(12/11 15:00 KST, 배너 9.3)로 계속")
    assert discovered_suffix(updated) == " (마지막 자동 확인값 12/11 15:00 KST · 배너 9.3)"


def test_distro_last_value_still_lowers_confirmed():
    distro = LastDiscovery(banner_version="9.3p1", compared="9.3p1", checked_at=NOW, status="distro")
    (updated,), (result,) = discover_assets([ASSET], NOW + timedelta(days=1), _probes(ssh=OSError())[0],
                                            last={"ssh-x": distro})
    assert result.distro and discovered_suffix(updated) == " (마지막 자동 확인값 12/11 15:00 KST · 배포판 패키지)"


def test_declared_edit_after_last_success_uses_declared_value():
    """마지막 성공(선언 9.3p1) 뒤 assets.yaml을 9.2p1로 고쳤으면 저장한 비교값 대신 고친 선언값으로 비교한다."""
    last = LastDiscovery(banner_version="9.3", compared="9.3p1", checked_at=NOW, status="ok", declared="9.3p1")
    (updated,), (result,) = discover_assets([ASSET], NOW + timedelta(days=1), _probes(ssh=OSError())[0],
                                            last={"ssh-x": last})
    assert not result.fallback and result.last == last and updated.version == "9.2p1"
    assert log_line("ssh-x", result).endswith(
        "마지막 자동 확인값 9.3p1(12/11 15:00 KST) 뒤에 선언값이 9.3p1 → 9.2p1로 바뀌어 선언값 9.2p1로 계속")
    assert discovered_suffix(updated) == ""
    # 선언값이 그대로면 마지막 성공값
    same = LastDiscovery(banner_version="9.3", compared="9.3p1", checked_at=NOW, status="ok", declared="9.2p1")
    (updated,), (result,) = discover_assets([ASSET], NOW + timedelta(days=1), _probes(ssh=OSError())[0],
                                            last={"ssh-x": same})
    assert result.fallback and updated.version == "9.3p1"


def test_declared_edit_in_pipeline_switches_to_declared(tmp_path, world, slack):
    assert _run(tmp_path, NOW, NEW_BANNER) == 0
    data = _state_json(tmp_path)
    data["assets"]["ssh-01"]["last_discovery"]["declared"] = "9.2p1"  # 그때 선언값은 9.2p1이었다고 친다
    (tmp_path / "state" / "state.json").write_text(json.dumps(data), encoding="utf-8")
    lines = []
    assert _run(tmp_path, NOW + timedelta(days=1), ConnectionRefusedError(), lines) == 0
    assert any(line.endswith("뒤에 선언값이 9.2p1 → 9.3p1로 바뀌어 선언값 9.3p1로 계속") for line in lines)
    assert "[버전 변경] ssh-01 9.8p1 → 9.3p1. 이 자산의 기록과 해당 없어졌던 쌍을 다시 판정" in lines


def test_last_success_without_declared_field_still_falls_back():
    """declared가 생기기 전 기록(None)은 바뀌었는지 알 수 없어 비교값을 쓴다."""
    (updated,), (result,) = discover_assets([ASSET], NOW + timedelta(days=1), _probes(ssh=OSError())[0],
                                            last={"ssh-x": LAST})
    assert LAST.declared is None and result.fallback and updated.version == "9.3p1"


def test_last_value_from_the_future_is_not_used():
    (updated,), (result,) = discover_assets([ASSET], NOW - timedelta(hours=1), _probes(ssh=OSError())[0],
                                            last={"ssh-x": LAST})
    assert not result.fallback and updated.version == "9.2p1"


# ------------------------------------------------------------------ state.json assets 읽기·쓰기

def _base_state(**assets):
    when = datetime(2026, 12, 11, tzinfo=UTC)
    return st.AlertState(baseline_at=when, updated_at=when, entries={}, assets=assets)


def test_asset_records_round_trip(tmp_path):
    path = tmp_path / "state.json"
    last = LastDiscovery(banner_version="9.3", compared="9.3p1", checked_at=NOW, status="ok", declared="9.3p1")
    state = _base_state(**{"ssh-01": AssetRecord("9.3p1", last, ("CVE-2026-0601",), ("CVE-2026-0601",)),
                           "web-01": AssetRecord("2.4.58")})
    save_state(state, path)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["assets"]["web-01"] == {"compared": "2.4.58"}
    assert data["assets"]["ssh-01"]["resolved"] == data["assets"]["ssh-01"]["pending"] == ["CVE-2026-0601"]
    assert data["assets"]["ssh-01"]["last_discovery"]["declared"] == "9.3p1"
    assert load_state(path) == state
    save_state(_base_state(), path)  # 자산 값이 없으면 필드도 쓰지 않는다(예전 기록과 같은 모양)
    assert "assets" not in json.loads(path.read_text(encoding="utf-8")) and load_state(path).assets == {}


@pytest.mark.parametrize("assets", [
    [], {"ssh-01": {}}, {"ssh-01": {"compared": ""}}, {"ssh-01": {"compared": "1", "extra": 1}},
    {"ssh-01": {"compared": "1", "resolved": ["not-a-cve"]}},
    {"ssh-01": {"compared": "1", "pending": ["CVE-2026-0601"]}},  # pending은 resolved 안에만
    {"ssh-01": {"compared": "1", "last_discovery": {"banner_version": "9.3", "compared": "9.3p1",
                                                    "checked_at": "2026-12-11T00:00:00Z", "status": "ok", "declared": 3}}},
    {"ssh-01": {"compared": "1", "last_discovery": {"banner_version": "9.3", "compared": "9.3p1",
                                                    "checked_at": "2026-12-11T00:00:00Z", "status": "unreachable"}}},
    {"ssh-01": {"compared": "1", "last_discovery": {"banner_version": "9.3", "compared": "9.3p1",
                                                    "checked_at": 5, "status": "ok"}}},
])
def test_invalid_asset_records_are_rejected(tmp_path, assets):
    path = tmp_path / "state.json"
    save_state(_base_state(), path)
    data = json.loads(path.read_text(encoding="utf-8"))
    data["assets"] = assets
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(StateError):
        load_state(path)
