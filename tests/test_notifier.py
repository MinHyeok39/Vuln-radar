import json
import logging
from dataclasses import dataclass, field

import pytest
import requests

from vuln_radar.models import (
    BASIS_NAME_ONLY,
    MATCH_CONFIRMED,
    PRIORITY_HIGH,
    PRIORITY_ORDER,
    Alert,
    Asset,
    BaselineNotice,
    MatchResult,
    PriorityResult,
)
from vuln_radar.notifier import NotifierError, SlackNotifier, create_notifier, escape_slack

URL = "https://example.invalid/services/T000/B000/SECRETTOKEN"


@dataclass
class Response:
    status_code: int
    text: str = ""
    headers: dict[str, str] = field(default_factory=dict)


class FakeSession:
    def __init__(self, *responses):
        self.responses = iter(responses)
        self.posts = []

    def post(self, url, *, json, timeout):
        logging.getLogger("urllib3.connectionpool").debug("POST %s", url)
        self.posts.append((url, json, timeout))
        result = next(self.responses)
        if isinstance(result, Exception):
            raise result
        return result


def make_alert(level="urgent", *, number=1234, asset_id="os-01", evidence="비교 근거", **kwargs):
    cve = f"CVE-2026-{number}"
    return Alert(
        MatchResult(cve, asset_id, BASIS_NAME_ONLY, evidence),
        PriorityResult(cve, level, ["판정 이유"], **kwargs),
        Asset(asset_id, "Vendor", "Product", "1.2", eol=True),
    )


@pytest.fixture
def transport():
    def build(*responses, **kwargs):
        session = FakeSession(*responses)
        sleeps = []
        notifier = SlackNotifier(URL, session=session, sleep=sleeps.append, **kwargs)
        return notifier, session.posts, sleeps

    return build


@pytest.mark.parametrize("level,emoji,label", tuple(zip(
    PRIORITY_ORDER,
    (":rotating_light:", ":red_circle:", ":large_orange_circle:", ":white_circle:", ":large_blue_circle:"),
    ("긴급", "높음", "보통", "평가 전", "낮음"),
)))
def test_headers(level, emoji, label):
    alert = make_alert(level)
    message, = SlackNotifier(None).render_alerts([alert])
    header = message.payload["blocks"][0]
    assert header == {
        "type": "header",
        "text": {"type": "plain_text", "emoji": True, "text": f"{emoji} {label} | CVE-2026-1234 | os-01"},
    }
    assert message.preview == message.payload["text"] == f"[{label}] CVE-2026-1234 os-01 (확인 필요)"
    assert message.alert_keys == (alert.key,)


def test_alert_content():
    alert = make_alert(ransomware=True, in_kev=True, epss_score=0.12356, cvss_score=9.76)
    alert.summary = "피드 설명"
    alert.previous_priority = PRIORITY_HIGH
    alert.previous_status = MATCH_CONFIRMED
    message, = SlackNotifier(None).render_alerts([alert])
    payload = message.payload
    _, flags, summary, fields, evidence, actions = payload["blocks"]
    for expected in (
        ":warning: *확인 필요*", ":no_entry: *지원 종료 버전*",
        ":skull: 랜섬웨어 캠페인 사용 Known", "재알림: 이전 높음/확정 → 지금 긴급/확인 필요",
    ):
        assert expected in flags["text"]["text"]
    assert summary["text"]["text"] == "피드 설명"
    assert [field["text"] for field in fields["fields"]] == [
        "*자산*\nos-01\nVendor Product 1.2 (지원 종료)", "*매칭*\n확인 필요 / 이름만 일치",
        "*KEV*\n포함", "*EPSS*\n0.124", "*CVSS*\n9.8", "*우선순위 이유*\n판정 이유",
    ]
    assert evidence["text"]["text"] == "비교 근거"
    assert actions["elements"][0]["url"] == "https://nvd.nist.gov/vuln/detail/CVE-2026-1234"
    assert actions["elements"][0]["text"]["text"] == "NVD에서 보기"
    assert payload["unfurl_links"] is payload["unfurl_media"] is False

    message, = SlackNotifier(None).render_alerts([make_alert()])
    fields = next(block["fields"] for block in message.payload["blocks"] if "fields" in block)
    assert {"*KEV*\n미포함", "*EPSS*\n없음", "*CVSS*\n없음"} <= {field["text"] for field in fields}


def test_escaping():
    untrusted = "& <> <!channel> <!here> <!everyone> <@U123> <https://evil|click>"
    alert = make_alert(asset_id=untrusted, evidence=untrusted)
    alert.summary = untrusted
    alert.asset.vendor = untrusted
    alert.priority.reasons = [untrusted]
    message, = SlackNotifier(None).render_alerts([alert])
    serialized = json.dumps(message.payload)
    for markup in ("<!channel>", "<!here>", "<!everyone>", "<@", "<http"):
        assert markup not in serialized
    assert serialized.count(escape_slack(untrusted)) >= 6
    assert escape_slack("&<>") == "&amp;&lt;&gt;"


def test_long_evidence_preserves_entities():
    evidence = "a" * 2998 + "&<>" + "b" * 4000
    message, = SlackNotifier(None).render_alerts([make_alert(evidence=evidence)])
    sections = message.payload["blocks"][3:-1]
    assert len(sections) == 3
    chunks = [block["text"]["text"] for block in sections]
    assert chunks[0] == "a" * 2998
    assert all(len(chunk) <= 3000 for chunk in chunks)
    assert "".join(chunks) == escape_slack(evidence)


def test_block_limits_pack_complete_alerts():
    alerts = [make_alert(number=number) for number in range(1234, 1264)]
    messages = SlackNotifier(None).render_alerts(alerts)
    assert len(messages) > 1
    assert tuple(key for message in messages for key in message.alert_keys) == tuple(
        alert.key for alert in alerts
    )
    for message in messages:
        blocks = message.payload["blocks"]
        assert len(blocks) <= 50
        assert blocks[0]["type"] == "header"
        assert blocks[-1]["type"] == "actions"
        assert sum(block["type"] == "divider" for block in blocks) == len(message.alert_keys) - 1


def test_character_budget_and_long_field():
    alert = make_alert(asset_id="<" * 300, evidence="e" * 700)
    messages = SlackNotifier(None, max_message_chars=250, max_blocks=3).render_alerts([alert])
    assert len(messages) > 1
    sections = []
    for message in messages:
        assert message.alert_keys == (alert.key,)
        blocks = message.payload["blocks"]
        assert len(blocks) <= 3
        size = len(message.payload["text"])
        for block in blocks:
            if block["type"] == "header":
                header = block["text"]["text"]
                assert len(header) <= 150
                assert header.endswith("…")
                size += len(header)
            if "text" in block and block["type"] == "section":
                section = block["text"]["text"]
                sections.append(section)
                size += len(section)
            size += sum(len(field["text"]) for field in block.get("fields", []))
            size += sum(len(item["text"]["text"]) for item in block.get("elements", []))
        assert size <= 250
    assert escape_slack(alert.asset.id) in "".join(sections)


def test_message_spacing_and_partial_success(transport):
    alerts = [make_alert(number=n) for n in (1234, 1235, 1236)]
    notifier, posts, sleeps = transport(Response(200), Response(400, "invalid_blocks"), max_blocks=5)
    messages = notifier.render_alerts(alerts)
    assert len(messages) == 3
    report = notifier.deliver(messages)
    assert report.sent_messages == 1
    assert report.delivered_keys == {alerts[0].key}
    assert report.error == "Slack HTTP 400: invalid_blocks"
    assert sleeps == [1.0]
    assert posts == [(URL, message.payload, 30.0) for message in messages[:2]]


@pytest.mark.parametrize("retry_after,wait", [("2.5", 2.5), (None, 1), ("invalid", 1), ("nan", 1)])
def test_rate_limit_retry(transport, retry_after, wait):
    headers = {} if retry_after is None else {"Retry-After": retry_after}
    notifier, posts, sleeps = transport(Response(429, headers=headers), Response(200))
    alert = make_alert()
    report = notifier.send_alerts([alert])
    assert report.delivered_keys == {alert.key}
    assert report.sent_messages == 1
    assert report.error is None
    assert posts[0] == posts[1]
    assert sleeps == [wait]


def test_rate_limit_exhaustion(transport):
    notifier, posts, sleeps = transport(Response(429), Response(429), Response(429), max_retries=2)
    report = notifier.send_alerts([make_alert()])
    assert report.sent_messages == 0
    assert report.delivered_keys == set()
    assert "429" in report.error
    assert len(posts) == 3
    assert sleeps == [1, 1]


def test_server_error_and_connection_error_backoff(transport):
    notifier, posts, sleeps = transport(Response(503), requests.ConnectionError(URL), Response(200))
    alert = make_alert()
    assert notifier.send_alerts([alert]).delivered_keys == {alert.key}
    assert len(posts) == 3
    assert sleeps == [1, 2]


def test_split_alert_requires_every_message(transport):
    alert = make_alert()
    notifier, posts, sleeps = transport(Response(200), Response(400), max_blocks=3)
    messages = notifier.render_alerts([alert])
    assert len(messages) == 2
    assert all(message.alert_keys == (alert.key,) for message in messages)
    report = notifier.deliver(messages)
    assert report.sent_messages == 1
    assert report.delivered_keys == set()
    assert sleeps == [1.0]


def test_webhook_secret_redaction(transport, caplog):
    caplog.set_level(logging.DEBUG, logger="urllib3.connectionpool")
    notifier, _, _ = transport(requests.ConnectionError(URL), max_retries=0)
    report = notifier.send_alerts([make_alert()])
    assert report.error == "Slack request failed: ConnectionError"

    notifier, _, _ = transport(Response(403, f"{URL} SECRETTOKEN " + "x" * 250))
    response_report = notifier.send_alerts([make_alert()])
    assert response_report.error.startswith("Slack HTTP 403: [redacted] [redacted]")
    assert "POST [redacted]" in caplog.text
    assert len(response_report.error.removeprefix("Slack HTTP 403: ")) == 200
    with pytest.raises(NotifierError) as error:
        SlackNotifier.from_env({"SLACK_WEBHOOK_URL": URL.replace("https://", "http://")})
    for value in (repr(notifier), str(notifier), str(error.value), repr(report), repr(response_report), caplog.text):
        assert "SECRETTOKEN" not in value


def test_configuration_and_render_only():
    for env in ({}, {"SLACK_WEBHOOK_URL": "  "}):
        with pytest.raises(NotifierError, match="SLACK_WEBHOOK_URL"):
            SlackNotifier.from_env(env)
    notifier = SlackNotifier(None)
    messages = notifier.render_alerts([make_alert()])
    assert messages
    with pytest.raises(NotifierError, match="SLACK_WEBHOOK_URL"):
        notifier.deliver(messages)
    assert isinstance(create_notifier("slack", environ={"SLACK_WEBHOOK_URL": URL}), SlackNotifier)
    with pytest.raises(ValueError):
        create_notifier("discord")


def test_baseline(transport):
    notifier, posts, sleeps = transport(Response(200))
    notice = BaselineNotice(3, {"urgent": 2, "medium": 1})
    message, = notifier.render_baseline(notice)
    header, section = message.payload["blocks"]
    assert header["text"]["text"] == ":card_index_dividers: vuln-radar 기준선 기록"
    assert "기준선 3건 기록 (긴급 2, 높음 0, 보통 1, 평가 전 0, 낮음 0)" in section["text"]["text"]
    assert "다음 실행부터 새 매칭과 등급 상승만 알립니다." in section["text"]["text"]
    assert message.alert_keys == ()
    report = notifier.send_baseline(notice)
    assert report.sent_messages == 1
    assert report.delivered_keys == set()
    assert report.error is None
    assert posts == [(URL, message.payload, 30.0)]
    assert sleeps == []


def _blocks_of(alert):
    message, = SlackNotifier(None).render_alerts([alert])
    return message.payload["blocks"]


def test_cpe_and_version_range_are_inline_code():
    evidence = "NVD CPE cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:* (v >= 2.4.0, v < 2.4.60)"
    blocks = _blocks_of(make_alert(evidence=evidence))
    texts = [b["text"]["text"] for b in blocks if b["type"] == "section" and "text" in b]
    assert "NVD CPE `cpe:2.3:a:apache:http_server:*:*:*:*:*:*:*:*` (`v &gt;= 2.4.0, v &lt; 2.4.60`)" in texts
    # 코드 밖에는 :a: 나 * 가 남지 않는다
    rendered = next(t for t in texts if t.startswith("NVD CPE"))
    outside = "".join(rendered.split("`")[0::2])
    assert ":a:" not in outside and "*" not in outside


def test_external_names_with_mrkdwn_characters_are_code_and_escaped():
    blocks = _blocks_of(make_alert(evidence="CNA *bold* :fire: <!channel> & co (status=affected)"))
    texts = [b["text"]["text"] for b in blocks if b["type"] == "section" and "text" in b]
    assert "`CNA *bold* :fire: &lt;!channel&gt; &amp; co` (`status=affected`)" in texts
    assert all("<!channel>" not in json.dumps(b) for b in blocks)


def test_description_is_plain_text_without_emoji_conversion():
    alert = make_alert()
    alert = Alert(alert.match, alert.priority, alert.asset,
                  summary="Use *after* free :a: in _x_ <!here> <https://evil.example|click> & more")
    blocks = _blocks_of(alert)
    summary = [b for b in blocks if b["type"] == "section" and b.get("text", {}).get("type") == "plain_text"]
    assert summary == [{"type": "section", "text": {
        "type": "plain_text", "emoji": False,
        "text": "Use *after* free :a: in _x_ &lt;!here&gt; &lt;https://evil.example|click&gt; &amp; more"}}]


def test_evidence_without_special_characters_stays_plain():
    from vuln_radar.notifier import evidence_mrkdwn
    assert evidence_mrkdwn("KEV 이름 일치 (Microsoft / Windows), 버전 정보 없음") == \
        "KEV 이름 일치 (`Microsoft / Windows`), 버전 정보 없음"
    assert evidence_mrkdwn("a `b` c ()") == "`a 'b' c` ()"
