"""KISA 보안공지(표시 전용): 수집기, 누적 기록, 대시보드 필드, 슬랙 맨 아래 줄 링크, 화면 정적 점검.

네트워크 없음: 피드는 손으로 쓴 작은 RSS(tests/fixtures/kisa_feed.xml, 실제 공지 글 없음)와 가짜 세션으로만 넣는다.
"""

import json
import re
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from xml.sax.saxutils import escape

import pytest
import requests

from vuln_radar.collectors import kisa
from vuln_radar.collectors._common import CollectorError
from vuln_radar.dashboard import DashboardInput, build_dashboard
from vuln_radar.kisa_notices import (
    BULK_CVES,
    CARD_NOTICES,
    KISA_FILE,
    MAX_NOTICES,
    KisaSettings,
    KisaStoreError,
    NoticeIndex,
    dashboard_field,
    item_links,
    load_index,
    load_settings,
    mark_failed,
    merge,
    newest_notice,
    notices_by_cve,
    save_index,
)
from vuln_radar.models import (
    BASIS_NAME_ONLY,
    Alert,
    Asset,
    KisaLink,
    MatchResult,
    PriorityResult,
    RunInfo,
    is_kisa_notice_id,
    kisa_notice_url,
)
from vuln_radar.notifier import SlackNotifier, alert_context, escape_slack
from vuln_radar.state import AlertState, Level, StateEntry

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "kisa_feed.xml"
SITE = ROOT / "site"
NOW = datetime(2026, 12, 11, 6, tzinfo=UTC)
DETAIL = "https://knvd.krcert.or.kr/info/vuln/notice/detail?id="
BODY_MARK = "본문표식"  # fixture 본문에만 있는 글자. 어디에도 저장·출력되면 안 된다
A, B, C, D = (f"aaaaaaaaaaaaaaaaaaaa000{n}" for n in range(1, 5))  # fixture의 공지 id


def nid(number: int) -> str:
    return f"{number:024x}"


def _item(notice_id=None, *, title="가상 공지", link=None, description="", pub="Thu, 10 Dec 2026 05:00:00 GMT"):
    link = DETAIL + notice_id if link is None else link
    parts = [f"<title>{escape(title)}</title>", f"<link>{escape(link)}</link>",
             f"<description>{escape(description)}</description>"]
    if pub is not None:
        parts.append(f"<pubDate>{escape(pub)}</pubDate>")
    return "<item>" + "".join(parts) + "</item>"


def _feed(*items, head='<?xml version="1.0" encoding="UTF-8"?>\n'):
    return (head + '<rss version="2.0"><channel><title>가상 포털</title>' + "".join(items)
            + "</channel></rss>").encode("utf-8")


class FeedResponse:
    """requests 응답 흉내: 상태, 헤더, 조각으로 읽는 본문."""

    def __init__(self, body=b"", *, status_code=200, headers=None, chunk=65536, fail_after=None):
        self.body, self.status_code, self.headers = body, status_code, dict(headers or {})
        self.chunk, self.fail_after = chunk, fail_after
        self.chunks_read, self.closed = 0, False

    def iter_content(self, chunk_size=None):
        for start in range(0, len(self.body), self.chunk):
            if self.fail_after is not None and self.chunks_read >= self.fail_after:
                raise requests.exceptions.ChunkedEncodingError("connection broken: https://internal.invalid/?token=abc")
            self.chunks_read += 1
            yield self.body[start:start + self.chunk]

    def close(self):
        self.closed = True


class FeedSession:
    """준비한 응답(또는 예외)을 순서대로 돌려주고 받은 요청을 calls에 남긴다."""

    def __init__(self, *responses):
        self.responses, self.calls = list(responses), []

    def get(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        assert self.responses, f"예상하지 않은 요청: {url}"
        item = self.responses.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def _notice(number, *, hours=0, cves=(), title="가상 공지"):
    return kisa.Notice(id=nid(number), title=title, published=NOW - timedelta(hours=hours), cve_ids=tuple(cves))


# ---------------------------------------------------------------- 파싱(정상)


def test_parse_reads_id_title_date_and_cves_without_body():
    feed = kisa.parse(FIXTURE.read_bytes())
    assert [n.id for n in feed.notices] == [A, B, C, D] and feed.skipped == 0
    first, second, bulk, plain = feed.notices
    assert first.title == "가상 방화벽 제품 보안 업데이트 권고"
    assert first.published == datetime(2026, 12, 10, 5, tzinfo=UTC)
    assert first.cve_ids == ("CVE-2026-0003", "CVE-2026-55555")  # 대문자, 중복 없음, 처음 나온 순서
    assert second.cve_ids == ("CVE-2026-0001",)
    assert len(bulk.cve_ids) == 25 and bulk.cve_ids[:3] == ("CVE-2026-0004", "CVE-2026-0001", "CVE-2026-70001")
    assert plain.cve_ids == () and plain.published == datetime(2026, 12, 6, 16, 30, tzinfo=UTC)  # +0900 → UTC
    assert all(n.first_seen is None for n in feed.notices)
    assert BODY_MARK in FIXTURE.read_text(encoding="utf-8") and BODY_MARK not in repr(feed)  # 본문은 남기지 않는다


def test_link_is_rebuilt_from_the_id_and_the_feed_link_is_dropped():
    feed = kisa.parse(FIXTURE.read_bytes())
    assert feed.notices[0].url == DETAIL + A  # 피드의 link에는 &utm_source=rss#top이 붙어 있다
    assert "utm_source" not in repr(feed) and "#top" not in repr(feed)
    assert kisa.notice_url(A) == kisa_notice_url(A) == DETAIL + A
    for bad in ("", "abc", A.upper(), A + "0", A[:-1], A[:-1] + "g", f"{A}|x>", None, 123):
        assert not is_kisa_notice_id(bad)
        with pytest.raises(ValueError):
            kisa_notice_url(bad)


# ---------------------------------------------------------------- 파싱(적대적 입력)


@pytest.mark.parametrize("payload", [
    b'<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><rss version="2.0"><channel>'
    b"<item><title>&b;</title></item></channel></rss>",
    b'<?xml version="1.0"?><!DOCTYPE rss SYSTEM "http://example.invalid/x.dtd"><rss version="2.0"><channel/></rss>',
    b'<?xml version="1.0"?><!doctype rss><rss version="2.0"><channel/></rss>',
    b'<rss version="2.0"><channel><title><!ENTITY x SYSTEM "file:///etc/passwd"></title></channel></rss>',
])
def test_doctype_or_entity_is_rejected_before_parsing(payload, monkeypatch):
    def never(*args, **kwargs):
        raise AssertionError("파서를 만들면 안 된다")

    monkeypatch.setattr(kisa, "XMLParser", never)
    with pytest.raises(CollectorError, match="DOCTYPE"):
        kisa.parse(payload)


def test_oversized_payload_is_rejected():
    big = _feed(_item(nid(1), description="x" * kisa.MAX_BYTES))
    assert len(big) > kisa.MAX_BYTES
    with pytest.raises(CollectorError, match="2 MB"):
        kisa.parse(big)


@pytest.mark.parametrize("payload, message", [
    (b"<html><body>blocked</body></html>", "RSS 문서가 아님"),
    (b'<rss version="2.0"><channel><item>', "XML 형식 오류"),
    (b"", "XML 형식 오류"),
    ('<rss version="2.0"><channel/></rss>'.encode("utf-16"), "UTF-8이 아님"),
    (b'<rss version="2.0"><channel><title>\xff\xfe</title></channel></rss>', "UTF-8이 아님"),
    (b'<rss version="2.0">' + b"<a>" * 40 + b"</a>" * 40 + b"</rss>", "너무 깊게"),
    (b'<rss version="2.0"><channel><title>empty</title></channel></rss>', "쓸 수 있는 공지가 없음"),
])
def test_malformed_documents_raise_collector_error(payload, message):
    with pytest.raises(CollectorError, match=message):
        kisa.parse(payload)


def test_item_with_bad_date_is_skipped():
    good = _item(nid(1), description="CVE-2026-1111")
    bad = [_item(nid(2), pub="어제"), _item(nid(3), pub=""), _item(nid(4), pub=None),
           _item(nid(5), pub="Thu, 10 Dec 2026 05:00:00"),  # 시간대 없음
           _item(nid(6), pub="Thu, 99 Dec 2026 05:00:00 GMT"), _item(nid(7), pub="2026-12-10T05:00:00Z" * 9)]
    feed = kisa.parse(_feed(good, *bad))
    assert [n.id for n in feed.notices] == [nid(1)] and feed.skipped == len(bad)


@pytest.mark.parametrize("link", [
    "https://evil.example/info/vuln/notice/detail?id=" + nid(2),
    "https://knvd.krcert.or.kr.evil.example/info/vuln/notice/detail?id=" + nid(2),
    "https://knvd.krcert.or.kr@evil.example/info/vuln/notice/detail?id=" + nid(2),
    "https://user:pw@knvd.krcert.or.kr/info/vuln/notice/detail?id=" + nid(2),
    "https://evil.example/?next=knvd.krcert.or.kr&id=" + nid(2),
    "http://knvd.krcert.or.kr/info/vuln/notice/detail?id=" + nid(2),
    "https://knvd.krcert.or.kr:8443/info/vuln/notice/detail?id=" + nid(2),
    "https://knvd.krcert.or.kr/other/path?id=" + nid(2),
    "//knvd.krcert.or.kr/info/vuln/notice/detail?id=" + nid(2),
    "javascript:alert(1)//knvd.krcert.or.kr/info/vuln/notice/detail?id=" + nid(2),
    "https://[knvd.krcert.or.kr/info/vuln/notice/detail?id=" + nid(2),
    "",
])
def test_item_linking_to_another_host_or_path_is_skipped(link):
    feed = kisa.parse(_feed(_item(nid(1)), _item(link=link)))
    assert [n.id for n in feed.notices] == [nid(1)] and feed.skipped == 1
    assert kisa.notice_id_from_link(link) is None


@pytest.mark.parametrize("query", [
    "id=" + nid(2)[:-1],                 # 23자리
    "id=" + nid(2) + "0",                # 25자리
    "id=" + nid(2).replace("2", "G"),    # 16진수 아님
    "id=" + "ABCDEF0123456789ABCDEF01",  # 대문자
    "id=" + nid(2) + "&id=" + nid(3),    # 두 개
    "id=" + nid(2) + "%0a",              # 줄바꿈이 붙음
    "id=" + nid(2) + "|<!channel>",      # 슬랙 제어 문법
    "id=../../etc/passwd", "id=", "ID=" + nid(2), "notice=" + nid(2),
])
def test_item_with_bad_id_is_skipped(query):
    link = "https://knvd.krcert.or.kr/info/vuln/notice/detail?" + query
    feed = kisa.parse(_feed(_item(nid(1)), _item(link=link)))
    assert [n.id for n in feed.notices] == [nid(1)] and feed.skipped == 1


def test_duplicate_ids_keep_the_first_item_and_extra_items_are_not_read():
    feed = kisa.parse(_feed(_item(nid(1), title="먼저"), _item(nid(1), title="나중")))
    assert [(n.id, n.title) for n in feed.notices] == [(nid(1), "먼저")] and feed.skipped == 1
    many = kisa.parse(_feed(*(_item(nid(n)) for n in range(1, kisa.MAX_ITEMS + 11))))
    assert len(many.notices) == kisa.MAX_ITEMS and many.skipped == 10


def test_markup_in_title_stays_plain_text():
    title = '<img src=x onerror=alert(1)> <b>굵게</b> <!channel> <https://evil.example|눌러> & "따옴표"'
    feed = kisa.parse(_feed(_item(nid(1), title=title)))
    assert feed.notices[0].title == title  # 해석하지 않고 글자 그대로. 화면은 textContent로만 넣는다
    nested = ('<rss version="2.0"><channel><item><title>앞 <b>가운데</b> 뒤</title>'
              f"<link>{DETAIL}{nid(2)}</link><pubDate>Thu, 10 Dec 2026 05:00:00 GMT</pubDate></item></channel></rss>")
    assert kisa.parse(nested).notices[0].title == "앞 가운데 뒤"  # 실제 요소가 섞여 와도 글자만 모은다


def test_title_drops_control_and_bidi_characters_and_is_capped():
    assert kisa.clean_title("공지‮ gnp.exe​ \x00\x07제목\r\n\t  끝⁦⁩﻿") == "공지 gnp.exe 제목 끝"
    assert kisa.clean_title("  여러   칸   공백 줄 ") == "여러 칸 공백 줄"
    assert kisa.clean_title("가" * 500) == "가" * 199 + "…" and len(kisa.clean_title("가" * 500)) == kisa.TITLE_MAX
    assert kisa.clean_title("가" * 200) == "가" * 200
    assert kisa.clean_title(None) == "" and kisa.clean_title(123) == "" and kisa.clean_title("​‮") == ""
    feed = kisa.parse(_feed(_item(nid(1), title="방향‮전환​ 문자\n\n포함 " + "긴제목" * 100)))
    title = feed.notices[0].title
    assert title.startswith("방향전환 문자 포함 긴제목") and len(title) == 200 and "‮" not in title and "\n" not in title


def test_only_strict_cve_ids_are_taken():
    text = (
        "CVE-2026-1234, cve-2026-1234(반복), Cve-2025-0001234, CVE-2026-99999는 "  # 맞는 것 3건(대문자로, 중복 없이)
        "CVE-2026-123 CVE-2026-12345678 CVE-20261234 CVE-26-1234 CVE-2026_1234 XCVE-2026-5555 1CVE-2026-5555 "
        "CVE-2026-5555a CVE-2026-5555X ＣＶＥ-2026-7777 CVE‑2026‑7777 CVE-２０２６-7777 CVE-2026-７７７７ "
        "CVE-2026-<b>8888</b> CVE - 2026 - 8888 "
        "(CVE-2024-4321)<br>CVE-2023-00001."  # 문장 부호·태그에 붙은 것은 맞는 것
    )
    assert kisa.find_cve_ids(text) == ("CVE-2026-1234", "CVE-2025-0001234", "CVE-2026-99999", "CVE-2024-4321",
                                       "CVE-2023-00001")
    assert kisa.find_cve_ids(None) == () and kisa.find_cve_ids("") == ()
    many = " ".join(f"CVE-2026-{n:05d}" for n in range(kisa.MAX_CVES + 50))
    assert len(kisa.find_cve_ids(many)) == kisa.MAX_CVES
    feed = kisa.parse(_feed(_item(nid(1), title="CVE-2026-4444 제목의 번호는 세지 않는다", description=text)))
    assert feed.notices[0].cve_ids == kisa.find_cve_ids(text)  # 본문(description)에서만 찾는다


# ---------------------------------------------------------------- 요청(collect)


def test_collect_sends_one_get_with_limits(sleep_recorder):
    response = FeedResponse(FIXTURE.read_bytes())
    session = FeedSession(response)
    feed = kisa.collect(session=session, sleep=sleep_recorder)
    assert len(feed.notices) == 4 and sleep_recorder.calls == [] and response.closed
    assert session.calls == [{
        "url": "https://knvd.krcert.or.kr/rss/security/notice",
        "headers": {"User-Agent": "vuln-radar (+https://github.com/MinHyeok39/Vuln-radar)",
                    "Accept": "application/rss+xml, text/xml"},
        "timeout": 10.0, "stream": True, "allow_redirects": False,
    }]
    assert kisa.TIMEOUT == 10.0 and kisa.RETRIES == 1 and kisa.MAX_BYTES == 2 * 1024 * 1024


def test_collect_retries_once_on_transient_failure(sleep_recorder):
    session = FeedSession(FeedResponse(status_code=503), FeedResponse(FIXTURE.read_bytes()))
    assert len(kisa.collect(session=session, sleep=sleep_recorder).notices) == 4
    assert len(session.calls) == 2 and sleep_recorder.calls == [kisa.RETRY_WAIT]

    session = FeedSession(requests.ConnectionError("https://internal.invalid/?token=abc"), requests.Timeout("slow"))
    with pytest.raises(CollectorError) as error:
        kisa.collect(session=session, sleep=sleep_recorder)
    assert len(session.calls) == 2  # 한 번만 다시 시도한다
    assert str(error.value) == "KISA 피드: 연결 실패(Timeout)"  # 예외 원문(주소·토큰)은 옮기지 않는다
    assert error.value.__cause__ is None and "token" not in repr(error.value)

    session = FeedSession(FeedResponse(b"x" * 10, chunk=2, fail_after=1), FeedResponse(status_code=429))
    with pytest.raises(CollectorError, match="HTTP 429") as error:
        kisa.collect(session=session, sleep=sleep_recorder)
    assert len(session.calls) == 2 and "token" not in str(error.value)


@pytest.mark.parametrize("response, message", [
    (FeedResponse(status_code=404), "HTTP 404"),
    (FeedResponse(status_code=302, headers={"Location": "https://evil.example/feed"}), "HTTP 302"),
    (FeedResponse(b"<!DOCTYPE html><html></html>"), "DOCTYPE"),
    (FeedResponse(b"<html>captcha</html>"), "RSS 문서가 아님"),
])
def test_collect_does_not_retry_on_content_or_client_errors(response, message, sleep_recorder):
    session = FeedSession(response)
    with pytest.raises(CollectorError, match=message):
        kisa.collect(session=session, sleep=sleep_recorder)
    assert len(session.calls) == 1 and sleep_recorder.calls == [] and response.closed


def test_collect_stops_reading_past_the_size_cap(sleep_recorder):
    body = b"<rss>" + b"x" * (3 * kisa.MAX_BYTES)
    response = FeedResponse(body, chunk=65536)
    with pytest.raises(CollectorError, match="2 MB"):
        kisa.collect(session=FeedSession(response), sleep=sleep_recorder)
    assert response.chunks_read == kisa.MAX_BYTES // 65536 + 1 and response.closed  # 상한을 넘는 순간 그만 읽는다

    declared = FeedResponse(body, headers={"Content-Length": str(len(body))})
    with pytest.raises(CollectorError, match="2 MB"):
        kisa.collect(session=FeedSession(declared), sleep=sleep_recorder)
    assert declared.chunks_read == 0 and sleep_recorder.calls == []  # 헤더만 보고 끊는다. 다시 시도하지 않는다


def test_collect_gives_up_when_one_attempt_takes_longer_than_the_timeout(sleep_recorder):
    ticks = iter([0.0, 5.0, 10.5, 100.0, 111.0])  # 시도 1: 시작 0, 조각마다 5 → 10.5(초과) / 시도 2: 시작 100 → 111(초과)
    session = FeedSession(FeedResponse(FIXTURE.read_bytes(), chunk=512), FeedResponse(FIXTURE.read_bytes(), chunk=512))
    with pytest.raises(CollectorError, match="시간 초과"):
        kisa.collect(session=session, sleep=sleep_recorder, clock=lambda: next(ticks))
    assert len(session.calls) == 2 and sleep_recorder.calls == [kisa.RETRY_WAIT]


# ---------------------------------------------------------------- 설정(config.yaml kisa)


def _config(tmp_path, text):
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_settings_default_to_enabled_with_180_days(tmp_path):
    assert load_settings(ROOT / "config.yaml") == KisaSettings(enabled=True, retention_days=180)
    assert load_settings(_config(tmp_path, "priority: {}\n")) == KisaSettings(True, 180)  # 절이 없으면 기본값
    assert load_settings(_config(tmp_path, "kisa:\n  enabled: false\n")) == KisaSettings(False, 180)
    assert load_settings(_config(tmp_path, "kisa:\n  retention_days: 30\n")) == KisaSettings(True, 30)


@pytest.mark.parametrize("section", [
    "kisa: yes\n", "kisa:\n  enabled: maybe\n", "kisa:\n  enabled: 1\n", "kisa:\n  retention_days: 0\n",
    "kisa:\n  retention_days: true\n", "kisa:\n  retention_days: 99999\n", "kisa:\n  retention_days: '180'\n",
    "kisa:\n  enabled: true\n  url: https://example.invalid/feed\n",  # 주소는 설정으로 바꿀 수 없다
])
def test_settings_reject_bad_values(tmp_path, section):
    with pytest.raises(ValueError, match="kisa"):
        load_settings(_config(tmp_path, section))


# ---------------------------------------------------------------- 누적 기록(kisa_notices.json)


def test_merge_accumulates_and_keeps_first_seen():
    index, added = merge(NoticeIndex(), [_notice(1, hours=5, cves=["CVE-2026-1111"]), _notice(2, hours=30)], now=NOW)
    assert added == 2 and index.status == "ok" and index.fetched_at == index.last_ok_at == index.since == NOW
    assert all(n.first_seen == NOW for n in index.notices.values())

    later = NOW + timedelta(hours=3)
    changed = _notice(1, hours=4, cves=["CVE-2026-1111", "CVE-2026-2222"], title="가상 공지(수정)")
    index, added = merge(index, [changed, _notice(3, hours=1)], now=later)
    assert added == 1 and set(index.notices) == {nid(1), nid(2), nid(3)}  # 피드에서 빠진 공지도 남는다
    assert index.notices[nid(1)].title == "가상 공지(수정)" and index.notices[nid(1)].first_seen == NOW
    assert index.notices[nid(1)].cve_ids == ("CVE-2026-1111", "CVE-2026-2222")
    assert index.notices[nid(3)].first_seen == later and index.since == NOW and index.last_ok_at == later
    assert [n.id for n in index.newest_first()] == [nid(3), nid(1), nid(2)]


def test_retention_drops_notices_by_published_date():
    old = [_notice(1, hours=24 * 179), _notice(2, hours=24 * 181), _notice(3, hours=24 * 400)]
    index, added = merge(NoticeIndex(), old, now=NOW, retention_days=180)
    assert set(index.notices) == {nid(1)} and added == 1
    index, _ = merge(index, [_notice(4)], now=NOW + timedelta(days=2), retention_days=180)
    assert set(index.notices) == {nid(4)}  # 다음 실행에서 기한을 넘긴 공지는 지운다(처음 본 시각이 아니라 게시 시각 기준)
    index, _ = merge(index, [_notice(5, hours=24 * 20)], now=NOW + timedelta(days=2), retention_days=7)
    assert set(index.notices) == {nid(4)}


def test_future_dated_and_excess_notices_are_not_kept():
    future = kisa.Notice(id=nid(9), title="먼 미래", published=NOW + timedelta(days=3650), cve_ids=())
    soon = kisa.Notice(id=nid(8), title="시계 차이", published=NOW + timedelta(hours=2), cve_ids=())
    index, added = merge(NoticeIndex(), [future, soon], now=NOW)
    assert set(index.notices) == {nid(8)} and added == 1
    many = [_notice(n, hours=n) for n in range(1, MAX_NOTICES + 21)]
    index, _ = merge(NoticeIndex(), many, now=NOW, retention_days=3650)
    assert len(index.notices) == MAX_NOTICES and nid(1) in index.notices and nid(MAX_NOTICES + 1) not in index.notices


def test_failure_keeps_notices_and_last_success():
    index, _ = merge(NoticeIndex(), [_notice(1)], now=NOW)
    failed = mark_failed(index, NOW + timedelta(hours=3))
    assert failed.notices == index.notices and failed.status == "failed"
    assert failed.fetched_at == NOW + timedelta(hours=3) and failed.last_ok_at == NOW and failed.since == NOW
    never = mark_failed(NoticeIndex(), NOW)
    assert never.notices == {} and never.last_ok_at is None and never.since is None


def test_index_file_round_trip_and_layout(tmp_path):
    feed = kisa.parse(FIXTURE.read_bytes())
    index, _ = merge(NoticeIndex(), feed.notices, now=NOW)
    path = tmp_path / "state" / KISA_FILE
    save_index(index, path)
    assert load_index(path) == index and load_index(tmp_path / "none.json") == NoticeIndex()
    text = path.read_text(encoding="utf-8")
    data = json.loads(text)
    assert set(data) == {"version", "fetch", "notices"} and data["version"] == 1
    assert data["fetch"] == {"status": "ok", "fetched_at": "2026-12-11T06:00:00+00:00",
                             "last_ok_at": "2026-12-11T06:00:00+00:00", "since": "2026-12-11T06:00:00+00:00"}
    assert set(data["notices"]) == {A, B, C, D}
    assert all(set(item) == {"title", "published", "cve_ids", "first_seen"} for item in data["notices"].values())
    assert data["notices"][A] == {"title": "가상 방화벽 제품 보안 업데이트 권고", "published": "2026-12-10T05:00:00+00:00",
                                  "cve_ids": ["CVE-2026-0003", "CVE-2026-55555"], "first_seen": "2026-12-11T06:00:00+00:00"}
    assert BODY_MARK not in text and "utm_source" not in text and "detail?id=" not in text  # 본문·피드 링크 없음
    assert b"\r" not in path.read_bytes() and len(text.splitlines()) == 6 + 4  # 공지 하나가 한 줄
    assert list(tmp_path.joinpath("state").iterdir()) == [path]  # 임시 파일을 남기지 않는다
    save_index(NoticeIndex(), path)
    assert load_index(path) == NoticeIndex() and json.loads(path.read_text(encoding="utf-8"))["notices"] == {}


def test_load_drops_invalid_entries_and_rejects_broken_files(tmp_path):
    path = tmp_path / KISA_FILE
    good = {"title": "정상‮ 공지\n", "published": "2026-12-10T05:00:00+00:00",
            "cve_ids": ["CVE-2026-1111", "cve-2026-2222", "CVE-2026-1111", "<script>", 7, "CVE-2026-12"],
            "first_seen": "2026-12-11T06:00:00+00:00"}
    notices = {
        nid(1): good,
        "../../etc/passwd": good, "ABCDEF0123456789ABCDEF01": good, nid(3) + "|<!channel>": good,  # id 형식이 틀림
        nid(4): {**good, "published": "어제"}, nid(5): {**good, "published": "2026-12-10T05:00:00"}, nid(6): "글자",
    }
    path.write_text(json.dumps({"version": 1, "fetch": {"status": "이상한 값", "since": 5}, "notices": notices}),
                    encoding="utf-8")
    index = load_index(path)
    assert set(index.notices) == {nid(1)} and index.status is None and index.since is None
    kept = index.notices[nid(1)]
    assert kept.title == "정상 공지" and kept.cve_ids == ("CVE-2026-1111", "CVE-2026-2222")  # 읽을 때도 다시 거른다
    for broken in ("{", "[]", '{"version": 2, "fetch": {}, "notices": {}}', '{"version": 1, "notices": {}}',
                   '{"version": 1, "fetch": {}, "notices": []}'):
        path.write_text(broken, encoding="utf-8")
        with pytest.raises(KisaStoreError):
            load_index(path)


# ---------------------------------------------------------------- 기록 연결·대시보드 필드


def _linked_index():
    notices = [
        _notice(1, hours=1, cves=["CVE-2026-1111"], title="가장 최근"),
        _notice(2, hours=2, cves=["CVE-2026-1111", "CVE-2026-2222"], title="둘째"),
        _notice(3, hours=3, cves=["CVE-2026-1111"] + [f"CVE-2026-{60000 + n}" for n in range(BULK_CVES)], title="정기"),
        _notice(4, hours=4, cves=["CVE-2026-1111"] + [f"CVE-2026-{61000 + n}" for n in range(BULK_CVES - 1)], title="20개"),
        _notice(5, hours=5, title="번호 없는 공지"),
    ]
    return merge(NoticeIndex(), notices, now=NOW)[0]


def test_record_gets_three_newest_notices_and_total():
    by_cve = notices_by_cve(_linked_index())
    links = item_links(by_cve, "CVE-2026-1111")
    assert links["total"] == 4 and [n["id"] for n in links["notices"]] == [nid(1), nid(2), nid(3)]
    assert links["notices"][0] == {"id": nid(1), "published": "2026-12-11T05:00:00+00:00", "title": "가장 최근",
                                   "cve_count": 1, "bulk": False}
    assert links["notices"][2]["cve_count"] == BULK_CVES + 1 and links["notices"][2]["bulk"] is True
    assert item_links(by_cve, "CVE-2026-2222") == {"total": 1, "notices": [
        {"id": nid(2), "published": "2026-12-11T04:00:00+00:00", "title": "둘째", "cve_count": 2, "bulk": False}]}
    assert item_links(by_cve, "CVE-2026-9999") is None and item_links(notices_by_cve(None), "CVE-2026-1111") is None
    assert newest_notice(by_cve, "CVE-2026-1111").id == nid(1) and newest_notice(by_cve, "CVE-2026-9999") is None
    exactly_20 = item_links(by_cve, "CVE-2026-61000")["notices"][0]
    assert exactly_20["cve_count"] == BULK_CVES and exactly_20["bulk"] is False  # 20개까지는 정기 공지가 아니다


def test_dashboard_field_lists_latest_notices_with_match_counts():
    pairs = [("CVE-2026-1111", "os-01"), ("CVE-2026-1111", "os-02"), ("CVE-2026-2222", "os-01"), ("CVE-2026-3333", "web-01")]
    field = dashboard_field(_linked_index(), pairs)
    assert {k: field[k] for k in ("status", "fetched_at", "last_ok_at", "since", "total")} == {
        "status": "ok", "fetched_at": "2026-12-11T06:00:00+00:00", "last_ok_at": "2026-12-11T06:00:00+00:00",
        "since": "2026-12-11T06:00:00+00:00", "total": 5}
    rows = field["notices"]
    assert [row["id"] for row in rows] == [nid(n) for n in (1, 2, 3, 4, 5)]
    assert all(set(row) == {"id", "title", "published", "cve_count", "matched_records", "matched_assets", "kind"}
               for row in rows)
    assert [(row["matched_records"], row["matched_assets"], row["kind"]) for row in rows] == [
        (2, 2, "cve"), (3, 2, "cve"), (2, 2, "cve"), (2, 2, "cve"), (0, 0, "no_cve")]
    many, _ = merge(NoticeIndex(), [_notice(n, hours=n) for n in range(1, CARD_NOTICES + 6)], now=NOW)
    field = dashboard_field(many, [])
    assert len(field["notices"]) == CARD_NOTICES == 30 and field["total"] == CARD_NOTICES + 5
    assert field["notices"][0]["id"] == nid(1) and field["notices"][-1]["id"] == nid(CARD_NOTICES)
    empty = dashboard_field(mark_failed(NoticeIndex(), NOW), [])
    assert empty == {"status": "failed", "fetched_at": "2026-12-11T06:00:00+00:00", "last_ok_at": None, "since": None,
                     "total": 0, "notices": []}


def _board(**kwargs):
    state = AlertState(baseline_at=NOW, updated_at=NOW, entries={})
    return build_dashboard(DashboardInput(now=NOW, assets=[], rules={}, unscored_max_age_days=30, titles={},
                                          state=state, **kwargs))


def _pair(cve, asset="os-01"):
    return MatchResult(cve, asset, BASIS_NAME_ONLY, "근거"), PriorityResult(cve, "urgent", ["이유"])


def test_dashboard_json_gets_kisa_field_and_item_links():
    pairs = [_pair("CVE-2026-1111"), _pair("CVE-2026-1111", "os-02"), _pair("CVE-2026-3333")]
    board = _board(pairs=pairs, kisa=_linked_index())
    assert board["version"] == 3 and board["kisa"]["status"] == "ok" and len(board["kisa"]["notices"]) == 5
    assert board["kisa"]["notices"][0]["matched_records"] == 2 and board["kisa"]["notices"][0]["matched_assets"] == 2
    by_key = {(i["cve_id"], i["asset"]["id"]): i for i in board["items"]}
    assert by_key[("CVE-2026-1111", "os-01")]["kisa"]["total"] == 4
    assert by_key[("CVE-2026-1111", "os-02")]["kisa"] == by_key[("CVE-2026-1111", "os-01")]["kisa"]
    assert "kisa" not in by_key[("CVE-2026-3333", "os-01")]
    text = json.dumps(board, ensure_ascii=False)
    assert "knvd.krcert.or.kr" not in text and "detail?id=" not in text  # 주소는 싣지 않는다(화면이 id로 만든다)


def test_dashboard_without_kisa_has_no_field_and_drops_stale_item_links():
    stale = {"cve_id": "CVE-2026-1111", "asset": {"id": "os-01"}, "priority": "urgent", "status": "confirmed",
             "kisa": {"total": 9, "notices": [{"id": nid(77), "title": "지난 값"}]}}
    entry = StateEntry(Level("urgent", "confirmed"), NOW, NOW, None)  # 기록에만 남은 항목(직전 dashboard.json을 이어 쓴다)
    state = AlertState(baseline_at=NOW, updated_at=NOW, entries={("CVE-2026-1111", "os-01"): entry})

    def board(kisa_index):
        return build_dashboard(DashboardInput(now=NOW, assets=[], rules={}, unscored_max_age_days=30, pairs=[],
                                              titles={}, state=state, previous_items=[stale], kisa=kisa_index))

    off = board(None)
    assert "kisa" not in off and off["items"][0]["current"] is False and "kisa" not in off["items"][0]
    on = board(_linked_index())
    assert on["items"][0]["kisa"]["total"] == 4 and nid(77) not in json.dumps(on)  # 지난 값은 버리고 다시 계산
    unrelated = board(merge(NoticeIndex(), [_notice(1, cves=["CVE-2026-9999"])], now=NOW)[0])
    assert "kisa" not in unrelated["items"][0] and unrelated["kisa"]["notices"][0]["matched_records"] == 0
    assert stale["kisa"]["total"] == 9  # 넘겨받은 직전 항목은 고치지 않는다


# ---------------------------------------------------------------- 슬랙 알림 맨 아래 줄


def _alert(kisa_link=None):
    cve = "CVE-2026-1234"
    return Alert(MatchResult(cve, "os-01", BASIS_NAME_ONLY, "비교 근거"), PriorityResult(cve, "urgent", ["판정 이유"]),
                 Asset("os-01", "Vendor", "Product", "1.2"), published=date(2026, 12, 10),
                 kev_date_added=date(2026, 12, 12), kisa=kisa_link)


RUN = RunInfo(started_at=NOW, trigger="schedule", number=17)
LINK = KisaLink(A, datetime(2026, 12, 9, 15, tzinfo=UTC))  # KST로는 12-10 00:00


def test_alert_footer_gets_kisa_link_with_fixed_text():
    plain = alert_context(_alert(LINK), RUN)
    assert plain == "NVD 공개 2026-12-10 · KEV 등록 2026-12-12 · KISA 보안공지 12-10 · 스캔 12/11 15:00 KST · #17"
    marked = alert_context(_alert(LINK), RUN, mrkdwn=True)
    assert marked == ("NVD 공개 2026-12-10 · KEV 등록 2026-12-12 · "
                      f"<{DETAIL}{A}|KISA 보안공지 12-10> · 스캔 12/11 15:00 KST · #17")
    assert alert_context(_alert(), RUN, mrkdwn=True) == alert_context(_alert(), RUN) == \
        "NVD 공개 2026-12-10 · KEV 등록 2026-12-12 · 스캔 12/11 15:00 KST · #17"  # 공지가 없으면 이전과 같다
    only = Alert(MatchResult("CVE-2026-1000", "a", BASIS_NAME_ONLY, "근거"), PriorityResult("CVE-2026-1000", "high", ["이유"]),
                 Asset("a", "V", "P", "1"), kisa=LINK)
    assert alert_context(only, None, mrkdwn=True) == f"<{DETAIL}{A}|KISA 보안공지 12-10>"


def test_slack_payload_footer_keeps_escaping_and_has_one_link():
    notifier = SlackNotifier("https://example.invalid/services/T000/B000/SECRETTOKEN", session=object(), sleep=lambda s: None)
    with_link = notifier.render_alerts([_alert(LINK)], RUN)[0].payload
    without = notifier.render_alerts([_alert()], RUN)[0].payload
    footer = with_link["blocks"][-1]
    assert footer == {"type": "context", "elements": [{
        "type": "mrkdwn", "verbatim": True,
        "text": f"NVD 공개 2026-12-10 · KEV 등록 2026-12-12 · <{DETAIL}{A}|KISA 보안공지 12-10> · 스캔 12/11 15:00 KST · #17"}]}
    assert with_link["blocks"][:-1] == without["blocks"][:-1]  # 맨 아래 줄 말고는 같다
    text = footer["elements"][0]["text"]
    assert re.findall(r"<[^>]*>", text) == [f"<{DETAIL}{A}|KISA 보안공지 12-10>"]
    rest = text.replace(f"<{DETAIL}{A}|KISA 보안공지 12-10> · ", "")
    assert rest == escape_slack(alert_context(_alert(), RUN)) == without["blocks"][-1]["elements"][0]["text"]
    assert with_link["unfurl_links"] is False and with_link["unfurl_media"] is False


@pytest.mark.parametrize("bad", [A + "|x", A.upper(), "aaaa", f"{A}>\n<!channel", "", None])
def test_kisa_link_rejects_unverified_ids(bad):
    with pytest.raises(ValueError):
        KisaLink(bad, NOW)
    with pytest.raises(ValueError):
        KisaLink(A, datetime(2026, 12, 9, 15))  # 시간대 없는 시각


# ---------------------------------------------------------------- 정해진 주소만 쓴다


def test_code_only_knows_the_feed_and_the_notice_detail_address():
    urls = set()
    for path in (ROOT / "src").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        assert "/api/core" not in text and "boho.or.kr" not in text, path.name  # 내부 API·보호나라는 부르지 않는다
        urls |= {u for u in re.findall(r"https?://[^\s\"'`)>|]+", text) if "krcert" in u}
    assert urls == {"https://knvd.krcert.or.kr/rss/security/notice", "https://knvd.krcert.or.kr"} or \
        urls == {"https://knvd.krcert.or.kr/rss/security/notice"}
    assert kisa.FEED_URL == "https://knvd.krcert.or.kr/rss/security/notice"
    assert kisa.USER_AGENT == "vuln-radar (+https://github.com/MinHyeok39/Vuln-radar)"


def test_workflow_saves_the_index_but_deploy_copies_only_two_files():
    workflow = (ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8")
    assert "for f in state.json nvd_cache.json dashboard.json runs.json llm_cache.json kisa_notices.json; do" in workflow
    assemble = (ROOT / "scripts" / "assemble_site.sh").read_text(encoding="utf-8")
    assert "for f in dashboard.json runs.json; do" in assemble and "kisa" not in assemble


# ---------------------------------------------------------------- 화면(site/) 정적 점검


def _site(name):
    return (SITE / name).read_text(encoding="utf-8")


def test_page_builds_kisa_links_only_from_checked_ids():
    js = _site("app.js")
    assert "const KISA_ID_RE = /^[0-9a-f]{24}$/;" in js
    assert 'const KISA_NOTICE = "https://knvd.krcert.or.kr/info/vuln/notice/detail?id=";' in js
    body = js[js.index("function kisaLink(notice)"):js.index("function kisaOf(item)")]
    assert body.index("if (!KISA_ID_RE.test(id)) return") < body.index("link.href = KISA_NOTICE + id;")
    assert 'link.target = "_blank";' in body and 'link.rel = "noopener noreferrer";' in body
    assert js.count("KISA_NOTICE + ") == 1 and js.count(".href = ") == 2  # NVD 링크와 공지 링크뿐
    assert "kisaTitle(notice.title)" in body and "aiText(value, KISA_TITLE_MAX)" in js  # 제목은 걸러서 textContent로


def test_page_has_card_detail_line_badge_and_filter_texts():
    html, js, css = _site("index.html"), _site("app.js"), _site("style.css")
    card = html[html.index('id="kisa-row"'):html.index("</section>", html.index('id="kisa-row"'))]
    assert '<div class="row row-e" id="kisa-row" hidden>' in html  # kisa가 없으면(꺼짐·이전 형식) 보이지 않는다
    assert '<h2 data-icon="notice">KISA 보안공지</h2>' in card and 'id="kisa-sub"' in card and 'id="kisa-body"' in card
    assert '<label class="check" id="f-kisa-wrap" hidden><input type="checkbox" id="f-kisa"> KISA 공지에 나온 것만</label>' in html
    for text in ("`자산 관련 ${fmt(records)}건`", '"관련 없음"', '"CVE 없음 · 직접 확인"', "`공식 RSS 수집 · ${since}부터 누적`",
                 '"수집 실패 · 이전 기록 표시"', "`정기 공지(CVE ", 'badge("KISA", "b-kisa"', '"KISA 보안공지"'):
        assert text in js, text
    assert '$("kisa-row").hidden = !info;' in js and '$("f-kisa-wrap").hidden = !kisaBoard();' in js
    assert "(!f.kisa || kisaOf(item) !== null)" in js and "renderKisa();" in js
    assert 'notice.kind === "no_cve"' in js and "notice.bulk === true" in js
    for rule in (".row-e {", ".b-kisa {", ".kisa-list {", ".kisa-item {", ".kisa-link:hover {"):
        assert rule in css, rule
