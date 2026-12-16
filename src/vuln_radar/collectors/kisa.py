"""KISA 보안공지(KNVD 보안취약점 정보포털) 수집기. 공식 RSS 한 곳만 읽는다.

- 주소: https://knvd.krcert.or.kr/rss/security/notice (RSS 2.0, 최근 공지 10건). 실행마다 GET 한 번이고,
  연결 오류·시간 초과·일시 오류 응답일 때만 한 번 더 시도한다.
  KNVD의 다른 주소(화면이 쓰는 내부 API 등)와 보호나라 게시판은 부르지 않는다. 지난 공지를 거슬러 모으지도 않는다.
- 표시 전용 자료다. 여기서 읽은 내용은 대시보드 카드와 링크에만 쓰고, 매칭·우선순위·알림 판단·LLM 입력에는 쓰지 않는다.
- 외부 입력이므로 믿지 않는다.
  - 응답은 2 MB까지만 읽고, 한 번의 시도는 10초 안에 끝나야 한다. 다른 주소로 넘기는 응답(3xx)은 따라가지 않는다.
  - <!DOCTYPE, <!ENTITY가 있으면 파싱하지 않는다(엔티티 확장·외부 참조 차단). 파서는 표준 라이브러리(expat)이고,
    트리를 만들지 않고 필요한 칸만 모은다(겹침 깊이·항목 수 상한).
  - 공지 id는 항목 link에서 꺼내 호스트·경로·형식(24자리 16진수)을 확인한 것만 쓴다. 링크는 id로 다시 만들고,
    피드의 link 문자열은 저장하지도 내보내지도 않는다.
  - 제목은 제어·방향 전환 문자를 지우고 공백을 모아 200자로 자른 글자다. 화면에는 textContent로만 넣는다.
  - 본문(description)은 CVE ID를 찾는 데만 쓰고 저장하지 않는다.
  - 오류 메시지는 여기서 정한 글자만 쓴다(응답 본문이나 예외 원문을 옮기지 않는다).
"""

from __future__ import annotations

import email.utils
import logging
import re
import time
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qs, urlsplit
from xml.etree.ElementTree import ParseError, XMLParser

import requests

from ..models import KISA_NOTICE_HOST as NOTICE_HOST
from ..models import KISA_NOTICE_PATH as NOTICE_PATH
from ..models import is_kisa_notice_id as is_notice_id
from ..models import kisa_notice_url as notice_url
from ._common import CollectorError, HttpSession, Sleep, new_session

logger = logging.getLogger(__name__)

SOURCE = "kisa"
FEED_URL = "https://knvd.krcert.or.kr/rss/security/notice"
USER_AGENT = "vuln-radar (+https://github.com/MinHyeok39/vuln-radar)"

TIMEOUT = 10.0               # 한 번의 시도(연결 + 본문 읽기)에 쓰는 시간 상한(초)
RETRIES = 1                  # 다시 시도하는 횟수
RETRY_WAIT = 1.0             # 다시 시도하기 전 대기(초)
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
MAX_BYTES = 2 * 1024 * 1024  # 응답 크기 상한
MAX_DEPTH = 32               # XML 요소가 겹치는 깊이 상한
MAX_ITEMS = 50               # 한 번에 읽는 공지 수 상한(피드는 10건)
MAX_CVES = 3000              # 공지 한 건에서 읽는 CVE ID 수 상한
TITLE_MAX = 200

# 앞뒤가 영문·숫자로 이어지지 않는 CVE-YYYY-NNNN(일련번호 4~7자리)만. ASCII 숫자·글자만 본다.
_CVE = re.compile(r"(?<![0-9A-Za-z])CVE-[0-9]{4}-[0-9]{4,7}(?![0-9A-Za-z])", re.ASCII | re.IGNORECASE)
_ITEM_PATH = ["rss", "channel", "item"]
_FIELDS = frozenset({"title", "link", "description", "pubDate"})
# 제목에서 지우는 글자 종류: 제어(Cc), 서식(Cf: 방향 전환·제로폭 포함), 대체 영역(Cs), 사설 영역(Co), 미지정(Cn), 줄·문단 구분(Zl, Zp)
_DROP = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})

Clock = Callable[[], float]


class _Transient(Exception):
    """한 번 더 시도해 볼 만한 실패(연결 오류, 시간 초과, 일시 오류 응답)."""


@dataclass(frozen=True, slots=True)
class Notice:
    """공지 한 건. id는 검증된 24자리 16진수, published는 게시 시각(UTC).

    first_seen은 누적 기록(kisa_notices.py)이 채운다. 수집 직후에는 None.
    """

    id: str
    title: str
    published: datetime
    cve_ids: tuple[str, ...] = ()
    first_seen: datetime | None = None

    def __post_init__(self) -> None:
        if not is_notice_id(self.id):
            raise ValueError("invalid KISA notice id")
        if self.published.utcoffset() is None:
            raise ValueError("published must be timezone-aware")

    @property
    def url(self) -> str:
        """확인된 id로 다시 만든 공지 상세 주소(피드의 link 문자열이 아니다)."""
        return notice_url(self.id)


@dataclass(frozen=True, slots=True)
class ParsedFeed:
    """피드 한 번 읽은 결과. skipped는 형식이 맞지 않아 버린 항목 수."""

    notices: list[Notice]
    skipped: int = 0


def notice_id_from_link(link: Any) -> str | None:
    """항목 link에서 공지 id를 꺼낸다. https, 호스트 knvd.krcert.or.kr, 상세 경로, 24자리 16진수 id가 아니면 None."""
    if not isinstance(link, str) or len(link) > 300:
        return None
    try:
        parts = urlsplit(link.strip())
        if parts.scheme != "https" or parts.hostname != NOTICE_HOST or parts.port not in (None, 443):
            return None
        if parts.username is not None or parts.password is not None or parts.path != NOTICE_PATH:
            return None
        values = parse_qs(parts.query, keep_blank_values=True).get("id", [])
    except ValueError:
        return None
    return values[0] if len(values) == 1 and is_notice_id(values[0]) else None


def clean_title(value: Any) -> str:
    """제어·방향 전환·제로폭 문자를 지우고 공백을 하나로 모은 뒤 200자로 자른다. 마크업은 해석하지 않고 글자 그대로 둔다."""
    if not isinstance(value, str):
        return ""
    text = "".join(" " if ch.isspace() else ch for ch in value if ch.isspace() or unicodedata.category(ch) not in _DROP)
    text = " ".join(text.split())
    return text if len(text) <= TITLE_MAX else text[: TITLE_MAX - 1] + "…"


def find_cve_ids(text: Any) -> tuple[str, ...]:
    """글에서 CVE ID를 찾아 대문자로 바꾸고 처음 나온 순서대로 중복 없이 돌려준다(최대 MAX_CVES개)."""
    if not isinstance(text, str):
        return ()
    found: dict[str, None] = {}
    for match in _CVE.finditer(text):
        found.setdefault(match.group(0).upper())
        if len(found) >= MAX_CVES:
            break
    return tuple(found)


def _published(value: Any) -> datetime | None:
    """pubDate(RFC 822) → UTC. 읽을 수 없거나 시간대가 없으면 None."""
    if not isinstance(value, str) or len(value) > 64:
        return None
    try:
        parsed = email.utils.parsedate_to_datetime(value.strip())
        if parsed.utcoffset() is None:
            return None
        return parsed.astimezone(UTC).replace(microsecond=0)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


class _FeedTarget:
    """expat 파서 대상. rss/channel/item 바로 아래의 title, link, description, pubDate 글자만 모은다."""

    def __init__(self) -> None:
        self.path: list[str] = []
        self.root: str | None = None
        self.items: list[dict[str, str]] = []
        self.extra = 0  # MAX_ITEMS를 넘어 읽지 않은 항목 수
        self._item: dict[str, str] | None = None
        self._field: str | None = None
        self._text: list[str] = []

    def start(self, tag: str, attrib: dict[str, str]) -> None:
        if len(self.path) >= MAX_DEPTH:
            raise CollectorError("KISA 피드: 요소가 너무 깊게 겹쳐 있음")
        self.path.append(tag)
        if self.root is None:
            self.root = tag
        depth = len(self.path)
        if depth == 3 and self.path == _ITEM_PATH:
            if len(self.items) < MAX_ITEMS:
                self._item = {}
            else:
                self.extra += 1
        elif depth == 4 and self._item is not None and tag in _FIELDS and tag not in self._item:
            self._field, self._text = tag, []

    def end(self, tag: str) -> None:
        depth = len(self.path)
        if depth == 4 and self._field is not None and self._item is not None:
            self._item[self._field] = "".join(self._text)
            self._field, self._text = None, []
        elif depth == 3 and self._item is not None:
            self.items.append(self._item)
            self._item = None
        self.path.pop()

    def data(self, data: str) -> None:
        if self._field is not None:
            self._text.append(data)

    def close(self) -> None:
        return None


def _notice(raw: dict[str, str]) -> Notice | None:
    notice_id = notice_id_from_link(raw.get("link"))
    published = _published(raw.get("pubDate"))
    if notice_id is None or published is None:
        return None
    return Notice(id=notice_id, title=clean_title(raw.get("title")), published=published,
                  cve_ids=find_cve_ids(raw.get("description")))


def parse(payload: bytes | str) -> ParsedFeed:
    """RSS 본문 → 공지 목록. 요청은 하지 않는다.

    형식이 틀렸거나(크기 초과, UTF-8 아님, DOCTYPE·ENTITY, XML 오류, RSS 아님) 쓸 수 있는 공지가 하나도 없으면
    CollectorError. 형식이 맞지 않는 항목(다른 호스트의 링크, 틀린 id, 읽을 수 없는 날짜)과 같은 id의 뒤 항목은 버리고 센다.
    """
    if isinstance(payload, str):
        payload = payload.encode("utf-8", "surrogatepass")
    if len(payload) > MAX_BYTES:
        raise CollectorError("KISA 피드: 응답이 2 MB를 넘음")
    try:
        text = payload.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise CollectorError("KISA 피드: UTF-8이 아님") from None
    lowered = text.lower()
    if "<!doctype" in lowered or "<!entity" in lowered:
        raise CollectorError("KISA 피드: DOCTYPE·ENTITY 선언이 있어 읽지 않음")
    target = _FeedTarget()
    parser = XMLParser(target=target)
    try:
        parser.feed(text)  # str로 넘기면 선언된 인코딩과 관계없이 UTF-8로 읽는다(위에서 확인한 글자 그대로)
        parser.close()
    except ParseError:
        raise CollectorError("KISA 피드: XML 형식 오류") from None
    if target.root != "rss":
        raise CollectorError("KISA 피드: RSS 문서가 아님")
    notices: dict[str, Notice] = {}
    skipped = target.extra
    for raw in target.items:
        notice = _notice(raw)
        if notice is None or notice.id in notices:
            skipped += 1
            continue
        notices[notice.id] = notice
    if not notices:
        raise CollectorError(f"KISA 피드: 쓸 수 있는 공지가 없음(항목 {len(target.items) + target.extra}건)")
    if skipped:
        logger.warning("KISA feed: skipped %d item(s)", skipped)
    return ParsedFeed(list(notices.values()), skipped)


def _fetch(session: HttpSession, clock: Clock) -> bytes:
    started = clock()
    try:
        response = session.get(FEED_URL, headers={"User-Agent": USER_AGENT, "Accept": "application/rss+xml, text/xml"},
                               timeout=TIMEOUT, stream=True, allow_redirects=False)
    except requests.RequestException as exc:
        raise _Transient(f"KISA 피드: 연결 실패({type(exc).__name__})") from None
    try:
        status = response.status_code
        if status in RETRY_STATUSES:
            raise _Transient(f"KISA 피드: HTTP {status}")
        if status != 200:
            raise CollectorError(f"KISA 피드: HTTP {status}")
        declared = str((response.headers or {}).get("Content-Length") or "")
        if declared.isdecimal() and int(declared) > MAX_BYTES:
            raise CollectorError("KISA 피드: 응답이 2 MB를 넘음")
        chunks, size = [], 0
        try:
            for chunk in response.iter_content(chunk_size=65536):
                size += len(chunk)
                if size > MAX_BYTES:
                    raise CollectorError("KISA 피드: 응답이 2 MB를 넘음")
                if clock() - started > TIMEOUT:
                    raise _Transient("KISA 피드: 시간 초과")
                chunks.append(chunk)
        except requests.RequestException as exc:
            raise _Transient(f"KISA 피드: 읽는 중 끊김({type(exc).__name__})") from None
        return b"".join(chunks)
    finally:
        close = getattr(response, "close", None)
        if callable(close):
            close()


def collect(*, session: HttpSession | None = None, sleep: Sleep = time.sleep,
            clock: Clock = time.monotonic) -> ParsedFeed:
    """피드를 읽어 공지 목록을 돌려준다. 실패하면 CollectorError(메시지에 응답 본문·예외 원문 없음).

    연결 오류·시간 초과·429·5xx는 RETRY_WAIT초 뒤 한 번만 다시 시도한다. 그 밖의 응답과 내용 오류는 다시 시도하지 않는다.
    """
    session = session or new_session()
    for attempt in range(RETRIES + 1):
        try:
            payload = _fetch(session, clock)
        except _Transient as exc:
            if attempt >= RETRIES:
                raise CollectorError(str(exc)) from None
            logger.warning("KISA feed fetch failed; retrying in %.1fs", RETRY_WAIT)
            sleep(RETRY_WAIT)
            continue
        return parse(payload)
    raise AssertionError("unreachable")  # pragma: no cover
