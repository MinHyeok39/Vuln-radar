"""자산 버전 자동 확인(discovery.py): 배너 파싱, 악성 배너, 실패 시 선언값으로 계속, 매칭·표시·기록. 네트워크 없음(가짜 probe)."""

import json
import re
import socket
from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml

from vuln_radar import discovery
from vuln_radar.collectors import nvd
from vuln_radar.discovery import (
    BANNER_MAX,
    clean_banner,
    discover_asset,
    discover_assets,
    parse_http_server,
    parse_ssh_banner,
)
from vuln_radar.matcher import load_assets, match_all
from vuln_radar.models import (
    DISCOVER_HTTP,
    DISCOVER_SSH,
    MATCH_CONFIRMED,
    MATCH_REVIEW,
    Alert,
    Asset,
    DiscoverSpec,
    Discovery,
    PriorityResult,
    VulnRecord,
)
from vuln_radar.notifier import SlackNotifier

from test_pipeline import NOW, _run, slack, world  # noqa: F401  (fixture 재사용)

ROOT = Path(__file__).resolve().parents[1]
ASSETS = {asset.id: asset for asset in load_assets(ROOT / "assets.yaml")}


def _probes(http=None, ssh=None):
    """가짜 probe. 값이 예외면 던지고, 아니면 배너로 돌려준다. 받은 시간 제한도 남긴다."""
    seen = []

    def make(value):
        def probe(spec, timeout):
            seen.append((spec.type, timeout))
            if isinstance(value, BaseException):
                raise value
            return value
        return probe

    return {DISCOVER_HTTP: make(http), DISCOVER_SSH: make(ssh)}, seen


# ------------------------------------------------------------------ 배너 파싱


@pytest.mark.parametrize("banner, product, version, distro", [
    ("Apache/2.4.58 (Unix)", "Apache", "2.4.58", False),
    ("Apache/2.4.58", "Apache", "2.4.58", False),
    ("Apache/2.4.58 (Unix) OpenSSL/3.0.13", "Apache", "2.4.58", False),
    ("Apache/2.4.58 (Ubuntu)", "Apache", "2.4.58", True),
    ("Apache/2.4.57 (Debian)", "Apache", "2.4.57", True),
    ("nginx/1.25.3", "nginx", "1.25.3", False),
])
def test_http_server_header(banner, product, version, distro):
    parsed = parse_http_server(banner)
    assert (parsed.product, parsed.version, parsed.distro) == (product, version, distro)


@pytest.mark.parametrize("banner, version, distro", [
    ("SSH-2.0-OpenSSH_9.3p1", "9.3p1", False),
    ("SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3.6", "9.3p1", True),
    ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "9.2p1", True),
    ("SSH-2.0-OpenSSH_9.3p1-hpn14v15", "9.3p1", True),  # 버전 뒤 접미사도 수정판으로 본다
    ("SSH-1.99-OpenSSH_9.3", "9.3", False),
])
def test_ssh_banner(banner, version, distro):
    parsed = parse_ssh_banner(banner)
    assert (parsed.product, parsed.version, parsed.distro) == ("OpenSSH", version, distro)


@pytest.mark.parametrize("banner", ["Apache", "Apache/2.4.58<script>", "Microsoft-IIS", "Apache/x.y", ""])
def test_unknown_http_formats_are_not_parsed(banner):
    assert parse_http_server(banner) is None  # ServerTokens Prod, 군더더기 붙은 버전 등


@pytest.mark.parametrize("banner", ["SSH-2.0-OpenSSH_9.3p1AAAA", "SSH-2.0-OpenSSH", "SSH-3.0-OpenSSH_9.3p1",
                                    "HTTP/1.1 400 Bad Request", ""])
def test_unknown_ssh_formats_are_not_parsed(banner):
    assert parse_ssh_banner(banner) is None


# ------------------------------------------------------------------ 악성 배너


def test_clean_banner_limits_length_and_strips_control_characters():
    assert len(clean_banner("A" * 100_000)) == BANNER_MAX
    assert clean_banner(b"SSH-2.0-OpenSSH_9.3p1\r\n") == "SSH-2.0-OpenSSH_9.3p1"
    dirty = "Apache/2.4.58\x00 (Unix)\x1b[31m‮​\x7f\r\nX-Injected: 1"
    cleaned = clean_banner(dirty)
    assert not re.search(r"[\x00-\x1f\x7f‮​]", cleaned)
    assert cleaned == "Apache/2.4.58 (Unix)[31m X-Injected: 1"
    assert clean_banner(b"\xff\xfeSSH") == "��SSH"
    assert clean_banner(None) == ""


def test_markup_in_banner_never_reaches_version_or_slack():
    asset = ASSETS["web-01"]
    banner = "Apache/2.4.58 (Unix) <!channel> *굵게* `코드` <https://evil.example|클릭>"
    probes, _ = _probes(http=banner)
    found = discover_asset(asset, NOW, probes)
    assert found.status == "ok" and found.version == "2.4.58"
    assert "<!channel>" in found.banner  # 기록에는 정리본 그대로(화면은 textContent·이스케이프)
    updated, = discover_assets([asset], NOW, probes)[0]
    record = VulnRecord("CVE-2026-0501", "nvd", cpe_matches=[nvd._cpe_match({
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "vulnerable": True,
        "versionEndExcluding": "2.4.59"})])
    match, = match_all([record], [updated]).matches
    message, = SlackNotifier(None).render_alerts([Alert(match, PriorityResult(match.cve_id, "high"), updated)])
    body = json.dumps(message.payload, ensure_ascii=False)
    assert "<!channel>" not in body and "evil.example" not in body and "굵게" not in body
    assert "Apache HTTP Server 2.4.58 (자동 확인)" in body


def test_very_long_ssh_banner_is_cut_and_unparsed():
    probes, _ = _probes(ssh=b"SSH-2.0-OpenSSH_9.3p1" + b"A" * 5000)
    found = discover_asset(ASSETS["ssh-01"], NOW, probes)
    assert found.status == "unparsed" and len(found.banner) == BANNER_MAX and found.version is None


# ------------------------------------------------------------------ 실패하면 선언값으로 계속


@pytest.mark.parametrize("error, status, detail", [
    (socket.timeout("timed out"), "unreachable", "TimeoutError"),
    (ConnectionRefusedError(111, "refused"), "unreachable", "ConnectionRefusedError"),
    (OSError("no route"), "unreachable", "OSError"),
    (RuntimeError("anything"), "unreachable", "RuntimeError"),
])
def test_probe_failures_keep_declared_version(error, status, detail):
    probes, seen = _probes(http=error, ssh=error)
    assets, results = discover_assets(list(ASSETS.values()), NOW, probes)
    assert [d.status for d in results] == [status, status]
    assert {d.detail for d in results} == {detail}
    by_id = {a.id: a for a in assets}
    assert by_id["web-01"].version == "2.4.58" and by_id["ssh-01"].version == "9.3p1"
    assert seen == [(DISCOVER_SSH, 5.0), (DISCOVER_HTTP, 5.0)]  # 시간 제한 5초
    assert all(by_id[a.id] is a for a in ASSETS.values() if a.discover is None)  # 나머지 12개는 손대지 않는다


def test_empty_wrong_product_and_parser_crash_keep_declared(monkeypatch):
    asset = ASSETS["web-01"]
    assert discover_asset(asset, NOW, _probes(http=None)[0]).status == "unparsed"
    wrong = discover_asset(asset, NOW, _probes(http="nginx/1.25.3")[0])
    assert (wrong.status, wrong.version, wrong.product) == ("mismatch", None, "nginx")
    monkeypatch.setitem(discovery._PARSERS, DISCOVER_HTTP, lambda banner: 1 / 0)
    (updated,), (result,) = discover_assets([asset], NOW, _probes(http="Apache/2.4.58 (Unix)")[0])
    assert (result.status, result.detail, updated.version) == ("unreachable", "ZeroDivisionError", "2.4.58")


def test_discovered_version_replaces_declared_for_matching():
    asset = ASSETS["web-01"]
    (updated,), (result,) = discover_assets([asset], NOW, _probes(http="Apache/2.4.60 (Unix)")[0])
    assert (updated.version, updated.match_version, result.declared) == ("2.4.60", None, "2.4.58")
    record = VulnRecord("CVE-2026-0502", "nvd", cpe_matches=[nvd._cpe_match({
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "vulnerable": True,
        "versionEndExcluding": "2.4.59"})])
    assert match_all([record], [asset]).matches[0].status == MATCH_CONFIRMED  # 선언값 2.4.58이면 범위 안
    assert match_all([record], [updated]).excluded[0].reason == "range"       # 확인된 2.4.60은 범위 밖


def test_distro_banner_lowers_confirmed_to_review():
    asset = ASSETS["ssh-01"]
    (updated,), (result,) = discover_assets([asset], NOW, _probes(ssh="SSH-2.0-OpenSSH_9.3p1 Ubuntu-1ubuntu3.6")[0])
    assert result.status == "distro" and updated.version == "9.3p1"
    record = VulnRecord("CVE-2026-0503", "nvd", cpe_matches=[nvd._cpe_match({
        "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "vulnerable": True,
        "versionEndExcluding": "9.8p1"})])
    match, = match_all([record], [updated]).matches
    assert (match.status, match.downgraded, match.basis) == (MATCH_REVIEW, "distro_package", "cpe_range")
    assert "배포판 패키지" in match.evidence
    message, = SlackNotifier(None).render_alerts([Alert(match, PriorityResult(match.cve_id, "high"), updated)])
    body = json.dumps(message.payload, ensure_ascii=False)
    assert "배포판 패키지(백포트 가능성)" in body and "이름만 일치했습니다" not in body
    assert "OpenBSD OpenSSH 9.3p1 (자동 확인 · 배포판 패키지)" in body
    plain, = match_all([record], [asset]).matches
    assert (plain.status, plain.downgraded) == (MATCH_CONFIRMED, None)


# ------------------------------------------------------------------ 실제 probe 함수(가짜 소켓·연결)


class _FakeSock:
    def __init__(self, chunks):
        self.chunks = list(chunks)
        self.timeouts = []

    def settimeout(self, value):
        self.timeouts.append(value)

    def recv(self, size):
        return self.chunks.pop(0)[:size] if self.chunks else b""

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_ssh_probe_reads_identification_line_only(monkeypatch):
    calls = []
    sock = _FakeSock([b"Hello pre-banner\r\nSSH-2.0-Open", b"SSH_9.3p1\r\nGARBAGE"])
    monkeypatch.setattr(discovery.socket, "create_connection",
                        lambda address, timeout: calls.append((address, timeout)) or sock)
    spec = DiscoverSpec(type=DISCOVER_SSH, host="127.0.0.1", port=2222)
    assert discovery._ssh_banner(spec, 5.0) == b"SSH-2.0-OpenSSH_9.3p1\r"
    assert calls == [(("127.0.0.1", 2222), 5.0)] and sock.timeouts == [5.0]


def test_http_probe_sends_head_and_reads_server_header(monkeypatch):
    made = []

    class FakeResponse:
        def getheader(self, name):
            return "Apache/2.4.58 (Unix)" if name == "Server" else None

        def close(self):
            pass

    class FakeConnection:
        def __init__(self, host, port, timeout):
            made.append(self)
            self.args, self.requests, self.closed = (host, port, timeout), [], False

        def request(self, method, path, headers):
            self.requests.append((method, path, headers["User-Agent"]))

        def getresponse(self):
            return FakeResponse()

        def close(self):
            self.closed = True

    monkeypatch.setattr(discovery.http.client, "HTTPConnection", FakeConnection)
    spec = DiscoverSpec(type=DISCOVER_HTTP, url="http://127.0.0.1:8080/")
    assert discovery._http_server(spec, 5.0) == "Apache/2.4.58 (Unix)"
    connection, = made
    assert connection.args == ("127.0.0.1", 8080, 5.0) and connection.closed
    assert connection.requests == [("HEAD", "/", "vuln-radar-discovery")]


# ------------------------------------------------------------------ 설정 검사


@pytest.mark.parametrize("spec", [
    {"type": "ftp_banner", "host": "h"},
    {"type": "http_server_header", "url": "ftp://127.0.0.1/"},
    {"type": "http_server_header", "url": "http://user:secret@127.0.0.1/"},  # 계정 정보는 받지 않는다
    {"type": "http_server_header", "url": "http://127.0.0.1/ a"},
    {"type": "http_server_header", "url": "http://127.0.0.1/", "port": 80},
    {"type": "ssh_banner", "host": "127.0.0.1", "port": 0},
    {"type": "ssh_banner", "host": "bad host", "port": 22},
    {"type": "ssh_banner", "host": "127.0.0.1", "port": True},
    {"type": "ssh_banner", "host": "127.0.0.1", "timeout": 60},
    "http://127.0.0.1/",
])
def test_invalid_discover_specs_fail_asset_check(spec):
    with pytest.raises(ValueError, match="discover"):
        Asset(id="x", vendor="V", product="P", version="1.0", discover=spec)


def test_discover_defaults_and_runtime_only_discovery(tmp_path):
    assert DiscoverSpec(type=DISCOVER_SSH, host="srv.example.internal").port == 22
    path = tmp_path / "assets.yaml"
    path.write_text(yaml.safe_dump({"assets": [{"id": "x", "vendor": "V", "product": "P", "version": "1.0",
                                                "discovery": {"status": "ok"}}]}), encoding="utf-8")
    with pytest.raises(ValueError, match="run time only"):
        load_assets(path)


def test_only_web_and_ssh_assets_are_discovered():
    discovered = {a.id: a.discover for a in ASSETS.values() if a.discover}
    assert discovered == {
        "web-01": DiscoverSpec(type=DISCOVER_HTTP, url="http://127.0.0.1:8080/"),
        "ssh-01": DiscoverSpec(type=DISCOVER_SSH, host="127.0.0.1", port=2222),
    }
    assert len(ASSETS) == 14


# ------------------------------------------------------------------ 파이프라인·대시보드


def _apache_record():
    return VulnRecord("CVE-2026-0510", "nvd", published=NOW, cvss_score=9.8, cpe_matches=[nvd._cpe_match({
        "criteria": "cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*", "vulnerable": True,
        "versionEndExcluding": "2.4.59"})])


def test_pipeline_uses_discovered_versions_and_records_them(tmp_path, world, slack):
    probes, _ = _probes(http="Apache/2.4.58 (Unix)", ssh=b"SSH-2.0-OpenSSH_9.3\r\n")  # 실제 컨테이너 배너(Actions #18)
    assert _run(tmp_path, [], discovery_probes=probes) == 0  # 기준선
    world["nvd"] = world["nvd"] + [_apache_record()]
    slack.payloads.clear()
    lines = []
    assert _run(tmp_path, lines, discovery_probes=probes) == 0
    assert any(line.startswith("[자동 확인] web-01: http_server_header http://127.0.0.1:8080/ → 2.4.58")
               and "선언값 2.4.58" in line for line in lines)
    assert ("[자동 확인] ssh-01: ssh_banner 127.0.0.1:2222 → 9.3p1 (배너 'SSH-2.0-OpenSSH_9.3', "
            "배너 버전 9.3과 맞는 더 자세한 선언값 9.3p1로 비교)") in lines
    assert not any("[경고]" in line for line in lines)
    body = json.dumps(slack.payloads, ensure_ascii=False)
    assert "Apache HTTP Server 2.4.58 (자동 확인)" in body
    board = json.loads((tmp_path / "state" / "dashboard.json").read_text(encoding="utf-8"))
    assets = {a["id"]: a for a in board["assets"]}
    assert assets["ssh-01"]["discovery"]["version"] == "9.3"  # 대시보드도 배너 값과 비교 값을 따로 가진다
    web = assets["web-01"]["discovery"]
    assert web == {"method": "http_server_header", "target": "http://127.0.0.1:8080/", "status": "ok",
                   "checked_at": "2026-12-11T06:00:00Z", "declared_version": "2.4.58", "version": "2.4.58",
                   "product": "Apache", "banner": "Apache/2.4.58 (Unix)", "detail": None,
                   "last": None, "fallback": False}
    ssh = assets["ssh-01"]
    assert ssh["discovery"]["banner"] == "SSH-2.0-OpenSSH_9.3" and ssh["discovery"]["version"] == "9.3"
    assert ssh["version"] == "9.3p1"  # 매칭·표시는 더 자세한 선언값
    assert sum(1 for a in assets.values() if a["discovery"] is None) == 12  # 나머지는 선언(가상)


def test_pipeline_continues_with_declared_versions_when_discovery_fails(tmp_path, world, slack):
    probes, _ = _probes(http=ConnectionRefusedError(), ssh=socket.timeout())
    lines = []
    assert _run(tmp_path, lines, discovery_probes=probes) == 0
    warnings = [line for line in lines if line.startswith("[경고]")]
    assert warnings == [
        "[경고] ssh-01 자동 확인 실패(접속 불가: TimeoutError, ssh_banner 127.0.0.1:2222). 선언값 9.3p1로 계속",
        "[경고] web-01 자동 확인 실패(접속 불가: ConnectionRefusedError, http_server_header http://127.0.0.1:8080/). "
        "선언값 2.4.58로 계속",
    ]
    board = json.loads((tmp_path / "state" / "dashboard.json").read_text(encoding="utf-8"))
    web = next(a for a in board["assets"] if a["id"] == "web-01")
    assert web["version"] == "2.4.58" and web["discovery"]["status"] == "unreachable"


ASSET_SSH = ASSETS["ssh-01"]


@pytest.mark.parametrize(("banner", "declared", "used", "refines"), [
    ("SSH-2.0-OpenSSH_9.3", "9.3p1", "9.3p1", True),     # 업스트림 portable 빌드: 이식판 번호가 배너에 없다
    ("SSH-2.0-OpenSSH_9.3p1", "9.3p1", "9.3p1", False),  # 같으면 그대로
    ("SSH-2.0-OpenSSH_9.6", "9.3p1", "9.6", False),      # 다른 버전이면 배너 버전
    ("SSH-2.0-OpenSSH_9.4", "9.3p1", "9.4", False),      # 9.4는 9.3p1의 앞부분이 아니다
    ("SSH-2.0-OpenSSH_9.3", "9.3.1", "9.3.1", True),     # 경계가 "."이어도 같다
    ("SSH-2.0-OpenSSH_9.3", "9.30", "9.3", False),       # 숫자가 이어지면 다른 버전
    ("SSH-2.0-OpenSSH_9.3p1", "9.3", "9.3p1", False),    # 배너가 더 자세하면 배너
])
def test_declared_version_that_refines_the_banner_is_used(banner, declared, used, refines):
    asset = Asset(**{**{k: getattr(ASSET_SSH, k) for k in ("id", "vendor", "product", "discover")}, "version": declared})
    (updated,), (result,) = discover_assets([asset], NOW, _probes(ssh=banner)[0])
    assert result.refines is refines and result.used_version == used and updated.version == used
    assert result.version == banner.split("_")[1]  # 기록에는 배너가 말한 버전 그대로


def test_diverging_banner_wins_and_log_and_slack_say_so():
    """배너 9.4 ↔ 선언 9.3p1: 배너 버전으로 비교하고 로그에 그렇다고 적는다."""
    asset = Asset(**{**{k: getattr(ASSET_SSH, k) for k in ("id", "vendor", "product", "discover")}, "version": "9.3p1"})
    (updated,), (result,) = discover_assets([asset], NOW, _probes(ssh="SSH-2.0-OpenSSH_9.4")[0])
    assert updated.version == "9.4" and not result.refines
    assert discovery.log_line("ssh-01", result) == (
        "[자동 확인] ssh-01: ssh_banner 127.0.0.1:2222 → 9.4 (배너 'SSH-2.0-OpenSSH_9.4', "
        "선언값 9.3p1과 다름, 배너 버전 9.4 사용)")
    from vuln_radar.notifier import discovered_suffix
    assert discovered_suffix(updated) == " (자동 확인)"  # 보이는 버전(9.4)이 배너 버전


def test_refined_asset_shows_banner_and_compared_versions():
    """배너 9.3 ↔ 선언 9.3p1: 슬랙 '자산' 칸에 두 값을 모두 적는다."""
    from vuln_radar.notifier import discovered_suffix
    (updated,), _ = discover_assets([ASSET_SSH], NOW, _probes(ssh="SSH-2.0-OpenSSH_9.3")[0])
    assert updated.version == "9.3p1"
    assert discovered_suffix(updated) == " (자동 확인: 배너 9.3 · 더 자세한 선언값 9.3p1로 비교)"
    (distro,), _ = discover_assets([ASSET_SSH], NOW, _probes(ssh="SSH-2.0-OpenSSH_9.3 Debian-1")[0])
    assert discovered_suffix(distro) == " (자동 확인: 배너 9.3 · 더 자세한 선언값 9.3p1로 비교 · 배포판 패키지)"


def test_http_banner_with_minor_only_keeps_declared_patch():
    asset = Asset(**{**{k: getattr(ASSETS["web-01"], k) for k in ("id", "vendor", "product", "discover")}, "version": "2.4.58"})
    (updated,), (result,) = discover_assets([asset], NOW, _probes(http="Apache/2.4")[0])
    assert result.refines and updated.version == "2.4.58"


def test_discovery_result_validation():
    with pytest.raises(ValueError):
        Discovery(DISCOVER_HTTP, "t", "ok", datetime(2026, 1, 1, tzinfo=UTC), "1.0")  # 찾았는데 버전 없음
    with pytest.raises(ValueError):
        Discovery(DISCOVER_HTTP, "t", "unreachable", datetime(2026, 1, 1, tzinfo=UTC), "1.0", version="1.0")


# ------------------------------------------------------------------ 화면·워크플로·컨테이너 정의


def test_dashboard_shows_version_source_with_text_only():
    js = (ROOT / "site" / "app.js").read_text(encoding="utf-8")
    body = js[js.index("function versionSource("):js.index("function renderAssets(")]
    assert "innerHTML" not in body and "textContent" not in body  # el()의 text·title만 쓴다
    for text in ("버전 출처: 선언(가상)", "자동 확인(배너)", "선언값 ", "자동 확인 실패", "배포판 패키지",
                 "· 배너 ${read", "비교 ${used}(배너와 맞는 더 자세한 선언값)", "비교 ${read}(배너)"):
        assert text in body
    assert "versionSource(asset)" in js


def test_llm_never_sees_assets_or_banners():
    source = (ROOT / "src" / "vuln_radar" / "llm.py").read_text(encoding="utf-8")
    assert "asset" not in source and "banner" not in source and "discovery" not in source


def test_compose_binds_loopback_and_pins_images():
    compose = yaml.safe_load((ROOT / "demo" / "compose.yaml").read_text(encoding="utf-8"))
    web, ssh = compose["services"]["web"], compose["services"]["ssh"]
    assert re.fullmatch(r"httpd:2\.4\.\d+@sha256:[0-9a-f]{64}", web["image"])
    assert web["ports"] == ["127.0.0.1:8080:80"] and ssh["ports"] == ["127.0.0.1:2222:22"]
    assert all("healthcheck" in service for service in (web, ssh))
    dockerfile = (ROOT / "demo" / "ssh" / "Dockerfile").read_text(encoding="utf-8")
    assert "openssh-9.3p1" in dockerfile or "OPENSSH_VERSION=9.3p1" in dockerfile
    assert "sha256sum -c" in dockerfile and re.search(r"OPENSSH_SHA256=[0-9a-f]{64}", dockerfile)
    assert re.search(r"debian:bookworm-slim@sha256:[0-9a-f]{64}", dockerfile)
    config = (ROOT / "demo" / "ssh" / "sshd_config").read_text(encoding="utf-8")
    for line in ("PasswordAuthentication no", "PubkeyAuthentication no", "KbdInteractiveAuthentication no",
                 "DenyUsers *", "PermitRootLogin no"):
        assert line in config


def test_workflow_starts_assets_before_scan_and_always_stops():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["scan"]["steps"]
    names = [step.get("name") for step in steps]
    up, scan, down = (names.index(n) for n in ("Start demo assets", "Scan and notify", "Stop demo assets"))
    assert up < scan < down
    assert "up -d --build --wait" in steps[up]["run"] and steps[up]["continue-on-error"] is True
    assert "--wait-timeout 120" in steps[up]["run"] and steps[up]["timeout-minutes"] <= 5  # 멈춰도 끊긴다
    # 실물 자산 시작 + 스캔 단계가 job 제한보다 먼저 끝나 기록 저장 단계가 돈다
    scan_limit, job_limit = steps[scan]["timeout-minutes"], workflow["jobs"]["scan"]["timeout-minutes"]
    assert "85 || 25" in scan_limit and "95 || 35" in job_limit and 25 + steps[up]["timeout-minutes"] < 35
    assert steps[down]["if"] == "${{ always() && env.DEMO_ASSETS == 'on' }}" and "down" in steps[down]["run"]
    assert steps[up]["if"] == "${{ env.DEMO_ASSETS == 'on' }}"
