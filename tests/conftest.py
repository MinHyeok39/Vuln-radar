"""공통 pytest 설정.

- 모든 테스트에서 네트워크를 막는다(소켓 연결·DNS 조회 시 RuntimeError).
- NVD_API_KEY·GEMINI_API_KEY 등 환경변수를 지워서 실제 키에 기대지 않게 한다(LLM은 가짜 클라이언트로만).
- fixture 파일 읽기, 가짜 세션, 가짜 sleep을 pytest fixture로 제공한다.
"""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any

import pytest
from fakes import FakeResponse, FakeSession, SleepRecorder

FIXTURES_DIR = Path(__file__).parent / "fixtures"


def _blocked(*args: Any, **kwargs: Any) -> None:
    raise RuntimeError("network access is disabled in tests; use tests/fixtures")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket.socket, "connect", _blocked)
    monkeypatch.setattr(socket.socket, "connect_ex", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)
    monkeypatch.setattr(socket, "getaddrinfo", _blocked)


@pytest.fixture(autouse=True)
def _no_api_key(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("NVD_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "GEMINI_MODEL", "LLM_DEFENSE",
                 "LLM_MAX_CALLS", "LLM_INTERVAL_SEC"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def load_fixture():
    """``load_fixture("kev_catalog.json")`` → .json이면 파싱한 값, 아니면 문자열."""

    def _load(name: str) -> Any:
        path = FIXTURES_DIR / name
        text = path.read_text(encoding="utf-8")
        return json.loads(text) if path.suffix == ".json" else text

    return _load


@pytest.fixture
def fake_session():
    """``fake_session(resp1, resp2, ...)`` → FakeSession. 응답 형식은 tests/fakes.py 참고."""
    return FakeSession


@pytest.fixture
def fake_response():
    """FakeResponse 클래스. 예: ``fake_response(status_code=503, headers={"Retry-After": "1"})``"""
    return FakeResponse


@pytest.fixture
def sleep_recorder() -> SleepRecorder:
    return SleepRecorder()
