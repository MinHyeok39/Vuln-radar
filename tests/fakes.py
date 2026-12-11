"""테스트용 가짜 HTTP 세션과 응답. 네트워크 없이 fixture 응답을 돌려준다."""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any


class FakeResponse:
    def __init__(
        self,
        payload: Any = None,
        *,
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        text: str | None = None,
    ) -> None:
        self._payload = payload
        self.status_code = status_code
        self.headers = dict(headers or {})
        self.text = text if text is not None else json.dumps(payload)

    def json(self) -> Any:
        if self._payload is not None:
            return self._payload
        return json.loads(self.text)  # 잘못된 본문이면 ValueError


class FakeSession:
    """준비한 응답을 순서대로 돌려주고, 받은 요청을 ``calls``에 기록한다.

    응답 항목으로 쓸 수 있는 것
    - dict/list: 상태 200, 그 JSON 본문
    - FakeResponse: 그대로 반환
    - 예외 인스턴스: 그 예외를 발생
    - callable(url, params, headers): 위 셋 중 하나를 돌려주는 함수
    준비한 응답보다 요청이 많으면 AssertionError.
    """

    def __init__(self, *responses: Any) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def get(
        self,
        url: str,
        *,
        params: Mapping[str, Any] | None = None,
        headers: Mapping[str, str] | None = None,
        timeout: float | None = None,
        **kwargs: Any,
    ) -> FakeResponse:
        call = {
            "url": url,
            "params": dict(params or {}),
            "headers": dict(headers or {}),
            "timeout": timeout,
        }
        self.calls.append(call)
        if not self._responses:
            raise AssertionError(f"unexpected request #{len(self.calls)}: {url} {call['params']}")
        item = self._responses.pop(0)
        if callable(item) and not isinstance(item, FakeResponse):
            item = item(url, call["params"], call["headers"])
        if isinstance(item, BaseException):
            raise item
        if isinstance(item, FakeResponse):
            return item
        return FakeResponse(item)

    @property
    def remaining(self) -> int:
        return len(self._responses)


class SleepRecorder:
    """time.sleep 대신 넣는 함수. 실제로 기다리지 않고 요청받은 초만 기록한다."""

    def __init__(self) -> None:
        self.calls: list[float] = []

    def __call__(self, seconds: float) -> None:
        self.calls.append(seconds)
