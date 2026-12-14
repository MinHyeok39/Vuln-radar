"""웹 대시보드 데이터(dashboard.json, runs.json)와 정적 화면(site/) 점검. 네트워크 없음."""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from vuln_radar import dashboard, pipeline
from vuln_radar.dashboard import Cron, RunRecord, append_run, schedule_delay, schedule_summary
from vuln_radar.models import VulnRecord

from test_pipeline import CHROME, FORTI, NOW, WINDOWS, _kev, slack, world  # noqa: F401  (fixture 재사용)

SITE = Path(__file__).resolve().parents[1] / "site"


def _read(tmp_path, name):
    return json.loads((tmp_path / "state" / name).read_text(encoding="utf-8"))


def _run(tmp_path, when=NOW, **kwargs):
    lines = []
    code = pipeline.run(state_path=tmp_path / "state" / "state.json", now=when, environ={},
                        out=lines.append, **kwargs)
    return code, lines


# ---------------------------------------------------------------- 지연 계산


def test_cron_previous_and_delay_for_every_three_hours():
    cron = Cron.parse("17 */3 * * *")
    assert cron.previous(datetime(2026, 12, 14, 3, 17, tzinfo=UTC)) == datetime(2026, 12, 14, 3, 17, tzinfo=UTC)
    assert cron.previous(datetime(2026, 12, 14, 3, 16, 59, tzinfo=UTC)) == datetime(2026, 12, 14, 0, 17, tzinfo=UTC)
    assert cron.previous(datetime(2026, 12, 14, 0, 5, tzinfo=UTC)) == datetime(2026, 12, 13, 21, 17, tzinfo=UTC)
    slot, delay = schedule_delay("17 */3 * * *", datetime(2026, 12, 14, 4, 2, 30, tzinfo=UTC))
    assert slot == datetime(2026, 12, 14, 3, 17, tzinfo=UTC) and delay == 45 * 60 + 30


@pytest.mark.parametrize("expression,at,expected", [
    ("0 0,6,12,18 * * *", datetime(2026, 12, 12, 4, 44, tzinfo=UTC), datetime(2026, 12, 12, 0, 0, tzinfo=UTC)),
    ("30 9 * * 1-5", datetime(2026, 12, 13, 12, 0, tzinfo=UTC), datetime(2026, 12, 11, 9, 30, tzinfo=UTC)),  # 일요일 → 금요일
    ("0 0 1 * *", datetime(2026, 12, 14, tzinfo=UTC), datetime(2026, 12, 1, tzinfo=UTC)),
    ("15-45/15 2 * * 0", datetime(2026, 12, 13, 2, 40, tzinfo=UTC), datetime(2026, 12, 13, 2, 30, tzinfo=UTC)),
])
def test_cron_forms(expression, at, expected):
    assert Cron.parse(expression).previous(at) == expected


@pytest.mark.parametrize("bad", [None, "", "* * *", "61 * * * *", "*/0 * * * *", "a * * * *"])
def test_delay_unknown_for_missing_or_invalid_schedule(bad):
    assert schedule_delay(bad, NOW) == (None, None)


def test_schedule_summary_counts_missed_slots_and_average_delay():
    def run(slot_hour, delay_minutes):
        started = datetime(2026, 12, 14, slot_hour, 17, tzinfo=UTC) + timedelta(minutes=delay_minutes)
        return RunRecord(started_at=started, trigger="schedule", schedule="17 */3 * * *").to_dict()

    runs = [run(0, 10), run(6, 50), RunRecord(started_at=NOW, trigger="manual").to_dict(), run(12, 0)]
    summary = schedule_summary(runs, datetime(2026, 12, 14, 13, 0, tzinfo=UTC))
    assert summary["expected"] == 5  # 0:17, 3:17, 6:17, 9:17, 12:17
    assert summary["observed"] == 3 and summary["missed"] == 2
    assert summary["missed_slots"] == ["2026-12-14T03:17:00+00:00", "2026-12-14T09:17:00+00:00"]
    assert summary["average_delay_seconds"] == 20 * 60 and summary["max_delay_seconds"] == 50 * 60
    assert schedule_summary([runs[2]], NOW) is None


def test_runs_json_keeps_latest_200(tmp_path):
    path = tmp_path / "runs.json"
    for number in range(205):
        append_run(path, RunRecord(started_at=NOW, number=number, trigger="manual"), now=NOW)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert [run["number"] for run in data["runs"]] == list(range(5, 205))
    assert data["runs"][0]["schedule"] is None and data["runs"][0]["delay_seconds"] is None


def test_corrupt_runs_json_is_replaced(tmp_path):
    path = tmp_path / "runs.json"
    path.write_text("{broken", encoding="utf-8")
    append_run(path, RunRecord(started_at=NOW), now=NOW)
    assert len(json.loads(path.read_text(encoding="utf-8"))["runs"]) == 1


# ---------------------------------------------------------------- 진입점과 두 JSON


def test_run_writes_dashboard_and_runs(tmp_path, world, slack):
    started = NOW - timedelta(minutes=40)
    code, lines = _run(tmp_path, trigger="schedule", run_number=7, schedule="17 */3 * * *", started_at=started)
    assert code == 0

    board = _read(tmp_path, "dashboard.json")
    assert board["generated_at"] == NOW.isoformat() and board["baseline_at"] == NOW.isoformat()
    assert len(board["assets"]) >= 10 and {"id", "product", "version", "eol"} <= set(board["assets"][0])
    assert board["rules"]["medium"] == ["confirmed"] and board["unscored_max_age_days"] == 14
    items = {(item["cve_id"], item["asset"]["id"]): item for item in board["items"]}
    assert len(items) == 4
    forti = items[(FORTI, "fw-01")]
    assert forti["priority"] == "urgent" and forti["status"] == "confirmed" and forti["basis"] == "cna_range"
    assert forti["in_kev"] is True and forti["ransomware"] is True and forti["cvss"] == 9.8
    assert forti["title"] == "Fortinet FortiOS Out-of-Bound Write"
    assert forti["first_seen"] == forti["last_seen"] == NOW.isoformat() and forti["notified_at"] is None
    windows = items[(WINDOWS, "os-01")]
    assert windows["asset"]["eol"] is True and windows["status"] == "review" and windows["basis"] == "name_only"
    assert "evidence" in windows and windows["current"] is True

    runs = _read(tmp_path, "runs.json")
    run = runs["runs"][-1]
    assert run["number"] == 7 and run["trigger"] == "schedule" and run["result"] == "success"
    # 시작 05:20 직전의 예정 시각은 03:17, 지연 2시간 3분
    assert run["scheduled_for"] == "2026-12-11T03:17:00+00:00" and run["delay_seconds"] == 2 * 3600 + 3 * 60
    assert run["started_at"] == started.isoformat() and run["finished_at"] >= NOW.isoformat()
    assert run["collected"] == {"kev": 2, "nvd": 2, "requeried": 2}
    assert run["baseline"] is True and run["matches"] == 4 and run["alerts"] == 0
    assert any("[대시보드] dashboard.json 항목 4건" in line for line in lines)


def test_later_run_counts_new_matches_alerts_and_keeps_unmatched_records(tmp_path, world, slack):
    assert _run(tmp_path)[0] == 0
    world["nvd"] = []  # CHROME, EXCHANGE는 이번 수정분에 없다 → 기록에는 남고 current=false
    world["kev"] = _kev() + [VulnRecord("CVE-2026-0009", "kev", vendor="Google", product="Chrome", in_kev=True,
                                        title="<script>alert(1)</script><img src=x onerror=alert(2)>")]
    later = NOW + timedelta(hours=3)
    assert _run(tmp_path, later, trigger="manual", run_number=8)[0] == 0

    run = _read(tmp_path, "runs.json")["runs"][-1]
    assert run["trigger"] == "manual" and run["scheduled_for"] is None and run["delay_seconds"] is None
    assert run["new_matches"] == 1 and run["alerts"] == 1 and run["alerts_sent"] == 1 and run["messages_sent"] == 1
    assert run["realerts"] == 0 and run["baseline"] is False

    items = {(i["cve_id"], i["asset"]["id"]): i for i in _read(tmp_path, "dashboard.json")["items"]}
    chrome = items[(CHROME, "brw-01")]
    assert chrome["current"] is False and chrome["cvss"] == 9.6 and chrome["priority"] == "high"  # 직전 내용 이어 씀
    assert chrome["last_seen"] == NOW.isoformat()
    new = items[("CVE-2026-0009", "brw-01")]
    # 피드 텍스트는 원문 그대로(화면이 textContent로만 넣는다)
    assert new["title"] == "<script>alert(1)</script><img src=x onerror=alert(2)>"
    assert new["notified_at"] == later.isoformat() and new["first_seen"] == later.isoformat()


def test_dry_run_writes_neither_file(tmp_path, world, slack):
    assert _run(tmp_path, dry_run=True)[0] == 0
    assert not (tmp_path / "state").exists()
    assert _run(tmp_path)[0] == 0
    before = {name: (tmp_path / "state" / name).read_bytes() for name in ("dashboard.json", "runs.json")}
    assert _run(tmp_path, NOW + timedelta(hours=3), dry_run=True)[0] == 0
    assert {name: (tmp_path / "state" / name).read_bytes() for name in before} == before


def test_failed_run_is_recorded_without_exception_text(tmp_path, world, slack):
    world["fail"] = "kev"
    assert _run(tmp_path, trigger="schedule", schedule="17 */3 * * *")[0] == 1
    run = _read(tmp_path, "runs.json")["runs"][-1]
    assert run["result"] == "failure" and run["error"] == "수집 실패"
    assert "GET" not in json.dumps(run, ensure_ascii=False)
    assert not (tmp_path / "state" / "dashboard.json").exists()


def test_missing_webhook_is_recorded_and_raised(tmp_path, world, monkeypatch):
    monkeypatch.delenv("SLACK_WEBHOOK_URL", raising=False)
    assert pipeline.main(["--state", str(tmp_path / "state" / "state.json"), "--trigger", "manual"]) == 1
    run = _read(tmp_path, "runs.json")["runs"][-1]
    assert run["error"] == "알림 설정 오류" and run["trigger"] == "manual"


def test_cli_started_at_and_schedule(tmp_path, world, slack):
    code = pipeline.main(["--state", str(tmp_path / "state" / "state.json"), "--trigger", "schedule",
                          "--schedule", "17 */3 * * *", "--run-number", "12",
                          "--started-at", "2026-12-11T05:20:00Z"])
    assert code == 0
    run = _read(tmp_path, "runs.json")["runs"][-1]
    assert run["number"] == 12 and run["started_at"] == "2026-12-11T05:20:00+00:00"
    assert run["scheduled_for"] == "2026-12-11T03:17:00+00:00" and run["delay_seconds"] == 2 * 3600 + 3 * 60


# ---------------------------------------------------------------- 정적 화면(site/) 보안 점검


def _site_text(suffix):
    return {path.name: path.read_text(encoding="utf-8") for path in SITE.rglob(f"*{suffix}")}


def test_site_files_exist():
    assert {"index.html", "app.js", "style.css"} <= {path.name for path in SITE.iterdir()}


def test_scripts_never_parse_html():
    for name, text in _site_text(".js").items():
        for forbidden in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                          "new Function", "setTimeout(\"", "createContextualFragment", "DOMParser"):
            assert forbidden not in text, (name, forbidden)
        assert "textContent" in text


def test_csp_blocks_external_and_inline_scripts():
    html = _site_text(".html")["index.html"]
    csp = re.search(r'<meta http-equiv="Content-Security-Policy" content="([^"]+)"', html)
    assert csp, "CSP 메타 태그가 없다"
    policy = dict(part.strip().split(" ", 1) for part in csp.group(1).split(";") if part.strip())
    assert policy == {
        "default-src": "'self'", "script-src": "'self'", "style-src": "'self'", "font-src": "'self'",
        "img-src": "'self' data:", "connect-src": "'self'", "base-uri": "'none'", "form-action": "'none'",
    }
    assert "unsafe" not in csp.group(1)
    assert re.findall(r"<script[^>]*>", html) == ['<script src="app.js" defer>']
    assert '<script src="app.js" defer></script>' in html  # 인라인 스크립트 본문 없음
    assert " on" not in re.sub(r"<script.*", "", html).lower().replace("one", "")  # 인라인 이벤트 처리기 없음


def test_only_nvd_links_and_no_external_resources():
    for name, text in {**_site_text(".html"), **_site_text(".js"), **_site_text(".css")}.items():
        hosts = set(re.findall(r"https?://([^/\"'`\s)]+)", text))
        assert hosts <= {"nvd.nist.gov"}, (name, hosts)
    js = _site_text(".js")["app.js"]
    assert "https://nvd.nist.gov/vuln/detail/" in js
    assert "@import" not in _site_text(".css")["style.css"]


def test_cli_accepts_empty_schedule_and_start_from_manual_runs(tmp_path, world, slack):
    code = pipeline.main(["--state", str(tmp_path / "state" / "state.json"), "--trigger", "manual",
                          "--run-number", "5", "--schedule", "", "--started-at", ""])
    assert code == 0
    run = _read(tmp_path, "runs.json")["runs"][-1]
    assert run["number"] == 5 and run["schedule"] is None and run["delay_seconds"] is None
    assert run["started_at"] is not None


def test_site_folder_is_not_gitignored():
    """표준 Python .gitignore의 '/site'(mkdocs) 줄이 있으면 site/가 커밋되지 않아 빈 사이트가 배포된다."""
    lines = [line.strip() for line in (SITE.parent / ".gitignore").read_text(encoding="utf-8").splitlines()]
    assert not {"/site", "site", "site/", "/site/"} & set(lines)


def test_site_assets_are_local_and_sample_data_has_no_secrets():
    fonts = sorted(path.name for path in (SITE / "fonts").glob("*.woff2"))
    assert fonts and all(name.startswith("manrope-") for name in fonts)
    css = _site_text(".css")["style.css"]
    assert "@import" not in css and all(url.startswith(("fonts/", "data:"))
                                        for url in re.findall(r"url\(['\"]?([^'\")]+)", css))
    for path in (SITE / "data" / "sample").glob("*.json"):
        text = path.read_text(encoding="utf-8")
        json.loads(text)
        assert not re.search(r"hooks\.slack\.com|AIza[0-9A-Za-z_-]{20,}|xox[abprs]-|ghp_[0-9A-Za-z]{20,}", text), path.name
