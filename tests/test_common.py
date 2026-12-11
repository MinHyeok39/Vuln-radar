import socket
from datetime import date, datetime, timezone

import pytest
import requests

from vuln_radar.collectors._common import (
    CollectorError,
    get_json,
    parse_date,
    parse_datetime,
    to_float,
)


def test_get_json_passes_params_headers_and_timeout(fake_session):
    session = fake_session({"ok": True})
    result = get_json(session, "https://api.example.invalid/x", params={"a": 1}, headers={"h": "v"}, timeout=5)
    assert result == {"ok": True}
    assert session.calls == [
        {"url": "https://api.example.invalid/x", "params": {"a": 1}, "headers": {"h": "v"}, "timeout": 5}
    ]


def test_get_json_retries_on_503_using_retry_after(fake_session, fake_response, sleep_recorder):
    session = fake_session(
        fake_response(status_code=503, headers={"Retry-After": "7"}),
        fake_response(status_code=429),
        {"ok": True},
    )
    assert get_json(session, "https://api.example.invalid/x", backoff=1.0, sleep=sleep_recorder) == {"ok": True}
    assert sleep_recorder.calls == [7.0, 2.0]


def test_get_json_retries_connection_errors_then_gives_up(fake_session, sleep_recorder):
    session = fake_session(*[requests.ConnectionError("boom")] * 3)
    with pytest.raises(CollectorError):
        get_json(session, "https://api.example.invalid/x", retries=2, sleep=sleep_recorder)
    assert len(session.calls) == 3
    assert sleep_recorder.calls == [2.0, 4.0]


def test_get_json_raises_on_client_error_without_retry(fake_session, fake_response, sleep_recorder):
    session = fake_session(fake_response(status_code=404))
    with pytest.raises(CollectorError, match="HTTP 404"):
        get_json(session, "https://api.example.invalid/x", sleep=sleep_recorder)
    assert sleep_recorder.calls == []


def test_get_json_raises_on_non_json(fake_session, fake_response):
    session = fake_session(fake_response(text="<html>maintenance</html>"))
    with pytest.raises(CollectorError, match="non-JSON"):
        get_json(session, "https://api.example.invalid/x")


def test_get_json_extra_retry_status(fake_session, fake_response, sleep_recorder):
    session = fake_session(fake_response(status_code=403), {"ok": True})
    result = get_json(
        session,
        "https://api.example.invalid/x",
        retry_statuses=frozenset({403}),
        sleep=sleep_recorder,
    )
    assert result == {"ok": True}


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2026-04-15T12:30:00.000", datetime(2026, 4, 15, 12, 30, tzinfo=timezone.utc)),
        ("2026-04-15T12:30:00Z", datetime(2026, 4, 15, 12, 30, tzinfo=timezone.utc)),
        ("2026-04-15T21:30:00+09:00", datetime(2026, 4, 15, 12, 30, tzinfo=timezone.utc)),
        ("2026-04-15", datetime(2026, 4, 15, tzinfo=timezone.utc)),
        ("", None),
        (None, None),
        ("not a date", None),
    ],
)
def test_parse_datetime(value, expected):
    assert parse_datetime(value) == expected


def test_parse_date_and_to_float():
    assert parse_date("2026-12-11") == date(2026, 12, 11)
    assert parse_date("2026-12-11T00:00:00Z") == date(2026, 12, 11)
    assert parse_date("bad") is None
    assert to_float("0.97123") == pytest.approx(0.97123)
    assert to_float(7) == 7.0
    assert to_float("") is None
    assert to_float("n/a") is None


def test_network_is_blocked():
    with pytest.raises(RuntimeError, match="network access is disabled"):
        socket.create_connection(("example.invalid", 443))
    with pytest.raises(RuntimeError, match="network access is disabled"):
        requests.get("https://example.invalid", timeout=1)
