"""수집기 공통 도구: HTTP 호출과 재시도, 날짜·숫자 정규화."""

from __future__ import annotations

import email.utils
import logging
import time
from collections.abc import Callable, Mapping
from datetime import date, datetime, timezone
from typing import Any, Protocol

import requests

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 30.0
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})
MAX_RETRY_AFTER = 120.0

Sleep = Callable[[float], None]


class CollectorError(RuntimeError):
    """수집 실패. 메시지에는 URL과 상태만 넣고 비밀값은 넣지 않는다."""


class HttpResponse(Protocol):
    status_code: int
    headers: Mapping[str, str]

    def json(self) -> Any: ...


class HttpSession(Protocol):
    def get(
        self,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
    ) -> HttpResponse: ...


def new_session() -> requests.Session:
    return requests.Session()


def get_json(
    session: HttpSession,
    url: str,
    *,
    params: Mapping[str, Any] | None = None,
    headers: Mapping[str, str] | None = None,
    timeout: float = DEFAULT_TIMEOUT,
    retries: int = 3,
    backoff: float = 2.0,
    retry_statuses: frozenset[int] = RETRY_STATUSES,
    sleep: Sleep = time.sleep,
) -> Any:
    """GET 요청을 보내 JSON을 돌려준다.

    연결 오류와 ``retry_statuses`` 응답은 최대 ``retries``번 다시 시도한다. 대기 시간은
    Retry-After 헤더가 있으면 그 값(최대 MAX_RETRY_AFTER초), 없으면 backoff * 2**시도횟수다.
    재시도 후에도 실패하거나 4xx/5xx, JSON이 아닌 응답이면 CollectorError를 올린다.
    """
    for attempt in range(retries + 1):
        try:
            response = session.get(url, params=params, headers=headers, timeout=timeout)
        except requests.RequestException as exc:
            if attempt >= retries:
                raise CollectorError(f"GET {url} failed: {type(exc).__name__}: {exc}") from exc
            wait = backoff * 2**attempt
            logger.warning("GET %s failed (%s); retrying in %.1fs", url, type(exc).__name__, wait)
            sleep(wait)
            continue

        status = response.status_code
        if status in retry_statuses and attempt < retries:
            wait = _retry_after(response)
            if wait is None:
                wait = backoff * 2**attempt
            logger.warning("GET %s returned HTTP %s; retrying in %.1fs", url, status, wait)
            sleep(wait)
            continue
        if status >= 400:
            raise CollectorError(f"GET {url} returned HTTP {status}")
        try:
            return response.json()
        except ValueError as exc:
            raise CollectorError(f"GET {url} returned a non-JSON body") from exc

    raise AssertionError("unreachable")  # pragma: no cover


def _retry_after(response: HttpResponse) -> float | None:
    value = (response.headers or {}).get("Retry-After")
    if not value:
        return None
    try:
        seconds = float(value)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(value)
        except (TypeError, ValueError):
            return None
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        seconds = (when - datetime.now(timezone.utc)).total_seconds()
    return min(max(seconds, 0.0), MAX_RETRY_AFTER)


def parse_datetime(value: Any) -> datetime | None:
    """ISO 8601 문자열을 UTC aware datetime으로 바꾼다. 시간대가 없으면 UTC로 본다.

    NVD의 "2026-04-15T12:00:00.000", "Z"·"+00:00" 접미사, 날짜만 있는 값 모두 받는다.
    비어 있거나 읽을 수 없으면 None.
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, date):
        parsed = datetime(value.year, value.month, value.day)
    else:
        try:
            parsed = datetime.fromisoformat(str(value).strip())
        except ValueError:
            logger.debug("unparseable datetime: %r", value)
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def parse_date(value: Any) -> date | None:
    """"2026-12-11" 같은 날짜(또는 날짜가 앞에 오는 ISO 시각)를 date로 바꾼다. 실패하면 None."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    text = str(value).strip()
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        logger.debug("unparseable date: %r", value)
        return None


def to_float(value: Any) -> float | None:
    """숫자나 숫자 문자열("0.97")을 float로 바꾼다. 비었거나 숫자가 아니면 None."""
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        logger.debug("not a number: %r", value)
        return None
