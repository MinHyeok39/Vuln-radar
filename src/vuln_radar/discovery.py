"""자산 버전 자동 확인: 실제 서비스 배너에서 버전을 읽어 그 실행의 매칭에 쓴다. 파이썬 표준 라이브러리만 쓴다.

assets.yaml 자산의 선택 항목 ``discover``:

    discover: {type: http_server_header, url: http://127.0.0.1:8080/}   # HEAD 요청의 Server 헤더
    discover: {type: ssh_banner, host: 127.0.0.1, port: 2222}           # SSH 서버 식별 문자열 한 줄(로그인 안 함)

- 시간 제한 TIMEOUT(5초). 접속 불가·시간 초과·형식 불명·다른 제품이면 경고 한 줄만 남기고 계속한다. 어떤 예외도
  스캔을 멈추지 않는다. 비교 버전은 기록(state.json)의 마지막 성공값이 7일(LAST_DISCOVERY_MAX_AGE) 안이면 그 비교값,
  아니면 선언값(assets.yaml version)이다. 컨테이너가 한 번 안 떠서 버전이 선언값으로 바뀌었다 돌아오는 흔들림을 막는다.
- 배너는 외부 입력이다. 읽는 양(READ_MAX 바이트)과 남기는 길이(BANNER_MAX자)를 제한하고 제어 문자를 지운 뒤
  정규식으로 제품·버전만 뽑는다. 화면 표시는 기존 규칙(슬랙 이스케이프, 대시보드 textContent)을 따르고 LLM에는 보내지 않는다.
- 배포판 접미사("OpenSSH_9.3p1 Ubuntu-3ubuntu0.4", "Apache/2.4.58 (Ubuntu)")가 있으면 출처를 배포판 패키지(distro)로
  표시한다. 배포판은 보안 수정을 버전을 올리지 않고 백포트하므로 배너 버전이 실제 패치 수준과 다를 수 있다. 그래서 그
  자산의 확정은 확인 필요로 낮춘다(matcher).
"""

from __future__ import annotations

import dataclasses
import http.client
import re
import socket
import ssl
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

from .models import (
    DISCOVER_HTTP,
    DISCOVER_SSH,
    DISCOVERY_DISTRO,
    DISCOVERY_MISMATCH,
    DISCOVERY_OK,
    DISCOVERY_UNPARSED,
    DISCOVERY_UNREACHABLE,
    LAST_DISCOVERY_MAX_AGE,
    Asset,
    DiscoverSpec,
    Discovery,
    LastDiscovery,
)

_KST = timezone(timedelta(hours=9), "KST")

TIMEOUT = 5.0
READ_MAX = 1024  # SSH 배너를 읽는 최대 바이트(RFC 4253: 식별 문자열은 255자 이하, 앞에 다른 줄이 올 수 있다)
BANNER_MAX = 200  # 기록·표시에 남기는 정리본 최대 길이
USER_AGENT = "vuln-radar-discovery"

# HTTP Server 헤더 첫 토큰 "제품/버전" 뒤의 첫 괄호. Unix·Win32·Win64는 업스트림 기본 표기라 배포판으로 보지 않는다.
_HTTP = re.compile(r"([A-Za-z][A-Za-z0-9._-]{0,40})/(\d{1,5}(?:\.\d{1,9}){1,3})(?=$|[\s(])(?:\s*\(([^()]{1,60})\))?")
_UPSTREAM_COMMENTS = frozenset({"unix", "win32", "win64"})
# SSH 식별 문자열: SSH-protoversion-softwareversion SP comments. softwareversion은 "제품_버전"
_SSH = re.compile(r"SSH-(?:2\.0|1\.99)-([A-Za-z][A-Za-z0-9.-]{0,40})_(\d{1,5}(?:\.\d{1,9}){1,3}(?:p\d{1,3})?)"
                  r"([-+~][A-Za-z0-9.+~-]{1,40})?(?:\s+(.*))?")  # fullmatch: 버전 뒤에 붙은 군더더기는 형식 불명

Probe = Callable[[DiscoverSpec, float], bytes | str | None]


def clean_banner(raw: bytes | str | None) -> str:
    """외부 배너 정리: 바이트는 UTF-8(실패는 대체 문자)로 읽고, 제어·서식 문자를 지우고, 공백을 하나로, BANNER_MAX자로 자른다."""
    if raw is None:
        return ""
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    text = text[: READ_MAX * 2]
    text = "".join(" " if ch in "\t\r\n" else ch for ch in text if ch in "\t\r\n" or unicodedata.category(ch)[0] != "C")
    text = " ".join(text.split())
    return text if len(text) <= BANNER_MAX else text[: BANNER_MAX - 1] + "…"


@dataclasses.dataclass(frozen=True)
class Parsed:
    product: str
    version: str
    distro: bool


def parse_http_server(banner: str) -> Parsed | None:
    """Server 헤더에서 첫 "제품/버전". 예: "Apache/2.4.58 (Unix)" → Apache 2.4.58, "(Ubuntu)"면 배포판."""
    found = _HTTP.match(banner)
    if not found:
        return None
    comment = (found[3] or "").strip().lower()
    return Parsed(found[1], found[2], bool(comment) and comment not in _UPSTREAM_COMMENTS)


def parse_ssh_banner(banner: str) -> Parsed | None:
    """SSH 식별 문자열. 예: "SSH-2.0-OpenSSH_9.3p1" → OpenSSH 9.3p1. 버전 뒤 접미사나 주석이 있으면 배포판.

    업스트림 portable 빌드는 이식판 번호 없이 "SSH-2.0-OpenSSH_9.3"을 보낸다(Discovery.refines 참고).
    """
    found = _SSH.fullmatch(banner)
    if not found:
        return None
    return Parsed(found[1], found[2], bool(found[3] or (found[4] or "").strip()))


_PARSERS = {DISCOVER_HTTP: parse_http_server, DISCOVER_SSH: parse_ssh_banner}


def _http_server(spec: DiscoverSpec, timeout: float) -> str | None:
    parts = urlsplit(spec.url)
    host, port = parts.hostname, parts.port
    if not host:
        raise ValueError("discover url has no host")
    if parts.scheme == "https":
        connection: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=ssl.create_default_context())
    else:
        connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        path = parts.path or "/"
        connection.request("HEAD", path + (f"?{parts.query}" if parts.query else ""),
                           headers={"User-Agent": USER_AGENT})
        response = connection.getresponse()
        server = response.getheader("Server")
        response.close()
        return None if server is None else server[:READ_MAX]
    finally:
        connection.close()


def _ssh_banner(spec: DiscoverSpec, timeout: float) -> bytes:
    """서버가 먼저 보내는 식별 문자열 줄만 읽는다. 우리 쪽 식별 문자열은 보내지 않고 바로 끊는다(로그인 없음)."""
    data = b""
    with socket.create_connection((spec.host, spec.port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        while len(data) < READ_MAX:
            chunk = sock.recv(READ_MAX - len(data))
            if not chunk:
                break
            data += chunk
            lines = data.split(b"\n")
            for line in lines[:-1]:
                if line.startswith(b"SSH-"):
                    return line
    lines = [line for line in data.split(b"\n") if line.startswith(b"SSH-")]
    return lines[0] if lines else data


PROBES: dict[str, Probe] = {DISCOVER_HTTP: _http_server, DISCOVER_SSH: _ssh_banner}


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _same_product(asset: Asset, product: str) -> bool:
    """배너 제품 이름이 자산 표기(별칭 포함)의 벤더나 제품과 같은지. 다른 서비스를 가리키는 설정 실수를 막는다."""
    wanted = _norm(product)
    return any(wanted in (_norm(vendor), _norm(name)) for vendor, name in asset.names())


def discover_asset(asset: Asset, now: datetime, probes: Mapping[str, Probe] | None = None,
                   timeout: float = TIMEOUT) -> Discovery:
    spec = asset.discover
    if spec is None:
        raise ValueError(f"asset {asset.id} has no discover")
    base = {"method": spec.type, "target": spec.target(), "checked_at": now, "declared": asset.version}
    probe = (probes or PROBES)[spec.type]
    try:
        raw = probe(spec, timeout)
    except Exception as exc:  # 접속 불가, 시간 초과, TLS 오류 등 무엇이든 선언값으로 계속한다
        return Discovery(status=DISCOVERY_UNREACHABLE, detail=type(exc).__name__, **base)
    banner = clean_banner(raw)
    if not banner:
        return Discovery(status=DISCOVERY_UNPARSED, detail="배너 없음", **base)
    parsed = _PARSERS[spec.type](banner)
    if parsed is None:
        return Discovery(status=DISCOVERY_UNPARSED, banner=banner, detail="버전 형식을 모름", **base)
    if not _same_product(asset, parsed.product):
        return Discovery(status=DISCOVERY_MISMATCH, banner=banner, product=parsed.product,
                         detail="배너 제품이 자산 이름과 다름", **base)
    return Discovery(status=DISCOVERY_DISTRO if parsed.distro else DISCOVERY_OK, version=parsed.version,
                     product=parsed.product, banner=banner, **base)


def apply_discovery(asset: Asset, discovery: Discovery) -> Asset:
    """찾았으면 그 버전으로 매칭하도록 version을 바꾸고 비교용 match_version은 비운다. 못 찾았거나 선언값이 배너
    버전을 더 자세히 적은 것이면(Discovery.refines) 선언값 그대로."""
    if discovery.found and not discovery.refines:
        return dataclasses.replace(asset, version=discovery.version, match_version=None, discovery=discovery)
    if discovery.fallback and discovery.last.compared != compared_version(asset):
        return dataclasses.replace(asset, version=discovery.last.compared, match_version=None, discovery=discovery)
    return dataclasses.replace(asset, discovery=discovery)


def compared_version(asset: Asset) -> str:
    """매칭이 버전 범위 비교에 쓰는 값(matcher와 같다: match_version, 없으면 version)."""
    return asset.match_version or asset.version


def last_discovery(asset: Asset) -> LastDiscovery | None:
    """이번 실행에서 자동 확인이 성공했으면 기록할 마지막 성공값(배너 값과 비교값을 따로). 아니면 None."""
    discovery = asset.discovery
    if discovery is None or not discovery.found:
        return None
    return LastDiscovery(banner_version=discovery.version, compared=compared_version(asset),
                         checked_at=discovery.checked_at, status=discovery.status, declared=discovery.declared)


def _with_last(discovery: Discovery, last: LastDiscovery | None, now: datetime) -> Discovery:
    """실패한 확인에 기록의 마지막 성공값을 붙인다. 7일 안이고 그 뒤 선언값을 고치지 않았으면 그 값으로 비교(fallback)."""
    if discovery.found or last is None:
        return discovery
    fresh = timedelta(0) <= now - last.checked_at <= LAST_DISCOVERY_MAX_AGE
    return dataclasses.replace(discovery, last=last, fallback=fresh and not last.declared_changed(discovery.declared))


def discover_assets(assets: Iterable[Asset], now: datetime, probes: Mapping[str, Probe] | None = None,
                    timeout: float = TIMEOUT, last: Mapping[str, LastDiscovery] | None = None,
                    ) -> tuple[list[Asset], list[Discovery]]:
    """discover가 있는 자산만 확인한다. 순서는 그대로, 결과 목록은 확인한 자산 순서.

    last: 자산별 마지막 성공값(state.json). 실패하면 7일 안의 값으로 비교한다.
    """
    updated: list[Asset] = []
    results: list[Discovery] = []
    for asset in assets:
        if asset.discover is None:
            updated.append(asset)
            continue
        try:
            discovery = discover_asset(asset, now, probes, timeout)
        except Exception as exc:  # 파서 버그 등도 스캔을 멈추지 않는다
            discovery = Discovery(method=asset.discover.type, target=asset.discover.target(),
                                  status=DISCOVERY_UNREACHABLE, checked_at=now, declared=asset.version,
                                  detail=type(exc).__name__)
        discovery = _with_last(discovery, (last or {}).get(asset.id), now)
        results.append(discovery)
        updated.append(apply_discovery(asset, discovery))
    return updated, results


STATUS_TEXT = {
    DISCOVERY_OK: "자동 확인",
    DISCOVERY_DISTRO: "자동 확인(배포판 패키지)",
    DISCOVERY_UNREACHABLE: "접속 불가",
    DISCOVERY_UNPARSED: "형식 불명",
    DISCOVERY_MISMATCH: "다른 제품",
}


def log_line(asset_id: str, discovery: Discovery) -> str:
    """실행 로그 한 줄. 실패는 [경고]로 시작한다. 배너는 정리본만 쓴다."""
    if discovery.found:
        extra = ", 배포판 패키지라 이 자산의 확정은 확인 필요로 낮춤" if discovery.status == DISCOVERY_DISTRO else ""
        if discovery.refines:
            declared = f"배너 버전 {discovery.version}과 맞는 더 자세한 선언값 {discovery.declared}로 비교"
        elif discovery.version != discovery.declared:
            declared = f"선언값 {discovery.declared}과 다름, 배너 버전 {discovery.version} 사용"
        else:
            declared = f"선언값 {discovery.declared}"
        return (f"[자동 확인] {asset_id}: {discovery.method} {discovery.target} → {discovery.used_version} "
                f"(배너 {discovery.banner!r}, {declared}{extra})")
    reason = STATUS_TEXT[discovery.status] + (f": {discovery.detail}" if discovery.detail else "")
    head = f"[경고] {asset_id} 자동 확인 실패({reason}, {discovery.method} {discovery.target}). "
    last = discovery.last
    if last is not None:
        when = f"{last.checked_at.astimezone(_KST):%m/%d %H:%M} KST"
        banner = "" if last.banner_version == last.compared else f", 배너 {last.banner_version}"
        if discovery.fallback:
            return head + f"마지막 자동 확인값 {last.compared}({when}{banner})로 계속"
        if last.declared_changed(discovery.declared):
            return (head + f"마지막 자동 확인값 {last.compared}({when}) 뒤에 선언값이 {last.declared} → "
                    f"{discovery.declared}로 바뀌어 선언값 {discovery.declared}로 계속")
        return head + f"마지막 자동 확인값 {last.compared}({when})은 7일이 지나 선언값 {discovery.declared}로 계속"
    return head + f"선언값 {discovery.declared}로 계속"
