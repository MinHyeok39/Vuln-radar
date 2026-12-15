"""슬랙 실행 머리 메시지, 알림 맨 아래 날짜·시각 줄, 미리보기 앞 시각. 네트워크 없이 가짜 수집기·가짜 슬랙으로만 돈다."""

import json
from datetime import UTC, date, datetime, timedelta, timezone

import pytest
import yaml

from vuln_radar.models import RunHeader, RunInfo, VulnRecord
from vuln_radar.notifier import (
    KST,
    NotifierError,
    SlackNotifier,
    _block_chars,
    alert_context,
    preview_stamp,
    run_summary,
    run_title,
)
from vuln_radar.policy import load_policy

from test_notifier import make_alert
from test_pipeline import CHROME, NOW, _kev, _run, slack, world  # noqa: F401  (fixture 재사용)

SCAN = datetime(2026, 12, 15, 0, 21, tzinfo=UTC)  # KST 2026-12-15(화) 09:21
DASHBOARD = "https://minhyeok39.github.io/vuln-radar/"


def _info(**kwargs):
    values = {"started_at": SCAN, "trigger": "external", "slot": datetime(2026, 12, 15, 0, 17, tzinfo=UTC),
              "number": 17, "dashboard_url": DASHBOARD}
    values.update(kwargs)
    return RunInfo(**values)


def _dated_alert(**kwargs):
    alert = make_alert(**kwargs)
    alert.published = date(2026, 12, 10)
    alert.kev_date_added = date(2026, 12, 12)
    return alert


# ------------------------------------------------------------------ 시각 표시(KST)


def test_kst_is_fixed_offset_without_tzdata():
    assert KST.utcoffset(None) == timedelta(hours=9) and KST.tzname(None) == "KST"


def test_title_and_stamp_use_kst():
    info = _info()
    assert run_title(info) == "vuln-radar 스캔 · 2026-12-15(화) 09:21 KST"
    assert preview_stamp(info) == "[12/15 09:21]"


def test_kst_rolls_over_to_next_day():
    info = _info(started_at=datetime(2026, 12, 15, 15, 21, tzinfo=UTC), slot=datetime(2026, 12, 15, 15, 17, tzinfo=UTC))
    assert run_title(info) == "vuln-radar 스캔 · 2026-12-16(수) 00:21 KST"
    assert preview_stamp(info) == "[12/16 00:21]"
    assert run_summary(RunHeader(info)).startswith("외부 예약 00:17 슬롯 · ")


def test_same_instant_in_other_offset_shows_same_kst():
    other = datetime(2026, 12, 14, 19, 21, tzinfo=timezone(timedelta(hours=-5)))  # = 00:21Z
    assert run_title(_info(started_at=other)) == run_title(_info())


# ------------------------------------------------------------------ 머리 메시지 본문


def test_summary_line_external_with_counts():
    header = RunHeader(_info(), alerts={"urgent": 1, "high": 2, "medium": 1}, new_matches=3)
    assert run_summary(header) == "외부 예약 09:17 슬롯 · 실행 #17 · 알림 4건(긴급 1·높음 2·보통 1) · 새 매칭 3"


def test_summary_line_kinds_and_omissions():
    manual = RunHeader(_info(trigger="manual", slot=None, number=None), alerts={"high": 1}, new_matches=0)
    assert run_summary(manual) == "수동 · 알림 1건(높음 1) · 새 매칭 0"
    # 예약 실행: 예정 시각이 실행 날짜(KST)와 다르면 날짜도 적는다
    late = RunHeader(_info(trigger="schedule", slot=datetime(2026, 12, 14, 14, 17, tzinfo=UTC)), alerts={"urgent": 2},
                     new_matches=2)
    assert run_summary(late) == "예약 12/14 23:17 슬롯 · 실행 #17 · 알림 2건(긴급 2) · 새 매칭 2"
    # 외부 예약인데 예정 시각이 검사에 어긋나 없으면 슬롯을 뺀다
    assert run_summary(RunHeader(_info(slot=None))).startswith("외부 예약 · 실행 #17 · ")
    # 수동 실행에 슬롯이 들어와도 쓰지 않는다
    assert "슬롯" not in run_summary(RunHeader(_info(trigger="manual")))
    baseline = RunHeader(_info(), baseline=233)
    assert run_summary(baseline) == "외부 예약 09:17 슬롯 · 실행 #17 · 기준선 233건 기록"
    rules = RunHeader(_info(), rules_change=True)
    assert run_summary(rules).endswith("알림 0건 · 새 매칭 0 · 매칭 규칙 변경 요약")


def test_run_info_validation():
    with pytest.raises(ValueError):
        _info(started_at=datetime(2026, 12, 15, 0, 21))  # 시간대 없음
    with pytest.raises(ValueError):
        _info(number=0)
    with pytest.raises(ValueError):
        _info(dashboard_url="http://example.invalid/")
    with pytest.raises(ValueError):
        RunHeader(_info(), alerts={"critical": 1})


# ------------------------------------------------------------------ 머리 메시지 블록


def test_header_message_blocks_and_button():
    header = RunHeader(_info(), alerts={"urgent": 1}, new_matches=1)
    message, = SlackNotifier(None).render_run_header(header)
    blocks = message.payload["blocks"]
    assert [b["type"] for b in blocks] == ["header", "section", "actions"]
    assert blocks[0]["text"] == {"type": "plain_text", "emoji": True,
                                 "text": ":satellite_antenna: vuln-radar 스캔 · 2026-12-15(화) 09:21 KST"}
    assert blocks[1]["text"]["text"] == "외부 예약 09:17 슬롯 · 실행 #17 · 알림 1건(긴급 1) · 새 매칭 1"
    button = blocks[2]["elements"][0]
    assert button["text"]["text"] == "대시보드 열기" and button["url"] == DASHBOARD
    assert message.payload["text"].startswith("[12/15 09:21] vuln-radar 스캔 · 외부 예약 09:17 슬롯")
    assert message.alert_keys == ()


def test_header_without_dashboard_url_has_no_button():
    message, = SlackNotifier(None).render_run_header(RunHeader(_info(dashboard_url=None)))
    assert [b["type"] for b in message.payload["blocks"]] == ["header", "section"]


def test_header_counts_toward_limits():
    with pytest.raises(NotifierError):
        SlackNotifier(None, max_blocks=2).render_run_header(RunHeader(_info()))
    message, = SlackNotifier(None, max_message_chars=400).render_run_header(RunHeader(_info()))
    blocks = message.payload["blocks"]
    assert sum(map(_block_chars, blocks)) + len(message.payload["text"]) <= 400


# ------------------------------------------------------------------ 알림 맨 아래 줄과 미리보기


def test_alert_context_line_is_last_block():
    message, = SlackNotifier(None).render_alerts([_dated_alert()], _info())
    blocks = message.payload["blocks"]
    assert blocks[-1] == {"type": "context", "elements": [{
        "type": "mrkdwn", "verbatim": True,
        "text": "NVD 공개 2026-12-10 · KEV 등록 2026-12-12 · 스캔 12/15 09:21 KST · #17"}]}
    assert blocks[-2]["type"] == "actions"
    assert message.payload["text"].startswith("[12/15 09:21] [긴급] CVE-2026-1234 os-01")


def test_alert_context_omits_missing_values():
    alert = make_alert()
    assert alert_context(alert, None) == ""
    assert alert_context(alert, _info(number=None)) == "스캔 12/15 09:21 KST"
    alert.kev_date_added = date(2026, 12, 12)
    assert alert_context(alert, _info()) == "KEV 등록 2026-12-12 · 스캔 12/15 09:21 KST · #17"
    alert.kev_date_added, alert.published = None, date(2026, 12, 10)
    assert alert_context(alert, None) == "NVD 공개 2026-12-10"
    # 날짜도 실행 정보도 없으면 줄을 넣지 않는다(지금까지와 같은 모양)
    message, = SlackNotifier(None).render_alerts([make_alert()])
    assert message.payload["blocks"][-1]["type"] == "actions"
    assert message.payload["text"].startswith("[긴급]")


def test_alert_dates_normalize_to_utc_date():
    late = make_alert()
    late.published = datetime(2026, 12, 10, 20, 0, tzinfo=UTC)  # KST로는 12/11이지만 NVD 표기(UTC) 날짜를 쓴다
    late.__post_init__()
    assert late.published == date(2026, 12, 10)
    naive = make_alert()
    naive.published = datetime(2026, 12, 10, 20, 0)
    with pytest.raises(ValueError):
        naive.__post_init__()


def test_context_and_stamp_survive_message_splitting():
    alerts = [_dated_alert(number=n, evidence="근거 " * 120) for n in range(1000, 1006)]
    limit, max_blocks = 1500, 6
    messages = SlackNotifier(None, max_message_chars=limit, max_blocks=max_blocks).render_alerts(alerts, _info())
    assert len(messages) > 1
    contexts = []
    for message in messages:
        blocks = message.payload["blocks"]
        assert len(blocks) <= max_blocks
        assert sum(map(_block_chars, blocks)) + len(message.payload["text"]) <= limit
        assert message.payload["text"].startswith("[12/15 09:21] ")
        contexts += [b for b in blocks if b["type"] == "context"]
    assert len(contexts) == len(alerts)
    assert {key for message in messages for key in message.alert_keys} == {alert.key for alert in alerts}


def test_ai_summary_does_not_touch_context_line():
    from vuln_radar.models import AiSummary

    alert = _dated_alert()
    alert.ai_summary = AiSummary("스캔 01/01 00:00 KST · #999", "조치", "model")
    message, = SlackNotifier(None).render_alerts([alert], _info())
    assert message.payload["blocks"][-1]["elements"][0]["text"] == \
        "NVD 공개 2026-12-10 · KEV 등록 2026-12-12 · 스캔 12/15 09:21 KST · #17"


def test_baseline_and_rules_previews_get_stamp():
    from vuln_radar.models import BaselineNotice, RulesChangeNotice

    notifier = SlackNotifier(None)
    baseline, = notifier.render_baseline(BaselineNotice(3, {"urgent": 3}), _info())
    rules, = notifier.render_rules_change(RulesChangeNotice(1, 2), _info())
    assert baseline.payload["text"].startswith("[12/15 09:21] ")
    assert rules.payload["text"].startswith("[12/15 09:21] ")


# ------------------------------------------------------------------ 설정


def test_dashboard_url_config(tmp_path):
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    assert load_policy(root / "config.yaml").dashboard_url == DASHBOARD
    data = yaml.safe_load((root / "config.yaml").read_text(encoding="utf-8"))
    del data["notify"]["dashboard_url"]
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    assert load_policy(path).dashboard_url is None
    for bad in ("http://example.invalid/", "https://a b/", 3, "https://" + "a" * 600):
        data["notify"]["dashboard_url"] = bad
        path.write_text(yaml.safe_dump(data), encoding="utf-8")
        with pytest.raises(ValueError, match="notify.dashboard_url"):
            load_policy(path)


# ------------------------------------------------------------------ 파이프라인


def _bodies(payloads):
    return [json.dumps(p, ensure_ascii=False) for p in payloads]


def test_pipeline_header_goes_first_and_alerts_carry_dates(tmp_path, world, slack):
    kwargs = {"trigger": "external", "scheduled_for": "2026-12-11T03:17:00Z", "run_number": 17}
    assert _run(tmp_path, [], **kwargs) == 0  # 기준선
    header, baseline = _bodies(slack.payloads)
    # NOW = 2026-12-11 06:00Z = 15:00 KST(금), 슬롯 03:17Z = 12:17 KST
    assert ":satellite_antenna: vuln-radar 스캔 · 2026-12-11(금) 15:00 KST" in header
    assert "외부 예약 12:17 슬롯 · 실행 #17 · 기준선 4건 기록" in header
    assert '"url": "https://minhyeok39.github.io/vuln-radar/"' in header
    assert "기준선 4건 기록" in baseline
    assert all(p["text"].startswith("[12/11 15:00] ") for p in slack.payloads)

    # 알림이 없는 실행은 머리 메시지도 보내지 않는다
    slack.payloads.clear()
    assert _run(tmp_path, [], **kwargs) == 0
    assert slack.payloads == []

    world["kev"] = _kev() + [VulnRecord(CHROME, "kev", vendor="Google", product="Chromium", in_kev=True,
                                        kev_date_added=date(2026, 12, 10))]
    assert _run(tmp_path, [], **kwargs) == 0
    header, alert = _bodies(slack.payloads)
    assert "외부 예약 12:17 슬롯 · 실행 #17 · 알림 1건(긴급 1) · 새 매칭 0" in header
    assert "NVD 공개 2026-12-10 · KEV 등록 2026-12-10 · 스캔 12/11 15:00 KST · #17" in alert
    assert slack.payloads[1]["text"].startswith(f"[12/11 15:00] [긴급] {CHROME} brw-01")


def test_pipeline_header_failure_keeps_alert_unrecorded(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0
    new = "CVE-2026-0009"  # KEV에만 있는 새 매칭(머리 메시지에서 전송이 끊기면 기록하지 않고 다음 실행에 다시 알린다)
    world["kev"] = _kev() + [VulnRecord(new, "kev", vendor="Google", product="Chrome", in_kev=True,
                                        kev_date_added=date(2026, 12, 9))]
    slack.payloads.clear()
    slack.statuses = [400]
    assert _run(tmp_path, []) == 1
    assert len(slack.payloads) == 1 and "vuln-radar 스캔" in _bodies(slack.payloads)[0]
    slack.statuses = []
    slack.payloads.clear()
    assert _run(tmp_path, []) == 0
    header, alert = _bodies(slack.payloads)
    assert "알림 1건(긴급 1) · 새 매칭 1" in header and new in alert
    # NVD 레코드가 없는 CVE라 NVD 공개일은 빼고 KEV 등록일만 적는다
    assert "KEV 등록 2026-12-09 · 스캔 12/11 15:00 KST" in alert and "NVD 공개" not in alert


def test_dry_run_prints_header_and_times(tmp_path, world, slack):
    lines = []
    assert _run(tmp_path, lines, dry_run=True, trigger="manual", run_number=17) == 0
    text = "\n".join(lines)
    first = text.index("--- 메시지 1/2 ---")
    assert text.index("# :satellite_antenna: vuln-radar 스캔 · 2026-12-11(금) 15:00 KST") > first
    assert "(미리보기) [12/11 15:00] vuln-radar 스캔 · 수동 · 실행 #17 · 기준선 4건 기록" in text
    assert "[버튼] 대시보드 열기 -> https://minhyeok39.github.io/vuln-radar/" in text
    assert text.index("--- 메시지 2/2 ---") > text.index("수동 · 실행 #17")
    # 기준선이 아니었다면 보냈을 예시 알림에도 맨 아래 줄이 붙는다
    assert "스캔 12/11 15:00 KST · #17" in text[text.index("--- 예시 메시지 1 ---"):]
    assert slack.payloads == []
