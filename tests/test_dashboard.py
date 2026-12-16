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
    # 실행이 없는 3:17은 9시간 43분 지나 누락, 9:17은 3시간 43분이라 아직 대기(유예 6시간)
    assert summary["observed"] == 3 and summary["missed"] == 1 and summary["pending"] == 1
    assert summary["missed_slots"] == ["2026-12-14T03:17:00+00:00"]
    assert summary["pending_slots"] == ["2026-12-14T09:17:00+00:00"] and summary["grace_hours"] == 6
    strict = schedule_summary(runs, datetime(2026, 12, 14, 13, 0, tzinfo=UTC), grace_hours=0)
    assert strict["missed_slots"] == ["2026-12-14T03:17:00+00:00", "2026-12-14T09:17:00+00:00"]
    assert strict["pending"] == 0 and strict["pending_slots"] == []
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
    assert run["new_matches"] == 1 and run["alerts"] == 1 and run["alerts_sent"] == 1 and run["messages_sent"] == 2  # 머리 메시지 + 알림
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


SVG_NS_LINE = 'const SVG_NS = "http://www.w3.org/2000/svg";'  # 요청하지 않는 이름공간 식별자. 허용하는 단 하나의 예외


def test_only_nvd_links_and_no_external_resources():
    files = {**_site_text(".html"), **_site_text(".js"), **_site_text(".css")}
    assert files["app.js"].count(SVG_NS_LINE) == 1
    files["app.js"] = files["app.js"].replace(SVG_NS_LINE, "")
    for name, text in files.items():
        hosts = set(re.findall(r"https?://([^/\"'`\s)]+)", text))
        # 링크로만 쓰는 주소 둘: NVD 상세, KISA 보안공지(KNVD) 상세. 화면이 요청하는 외부 주소는 없다(CSP connect-src 'self')
        assert hosts <= ({"nvd.nist.gov", "knvd.krcert.or.kr"} if name == "app.js" else set()), (name, hosts)
    js = _site_text(".js")["app.js"]
    assert "https://nvd.nist.gov/vuln/detail/" in js
    assert re.findall(r"https://knvd\.krcert\.or\.kr[^\"\s]*", js) == ["https://knvd.krcert.or.kr/info/vuln/notice/detail?id="]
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


# ---------------------------------------------------------------- 사이드바·메뉴·아이콘

MENU = ["대시보드", "취약점", "자산", "알림 규칙", "LLM 보안"]


def _nav_buttons(html):
    return re.findall(r'<button type="button" class="nav-item" id="nav-(\w+)" data-route="\1" data-icon="(\w+)" '
                      r'aria-label="([^"]+)"><span class="nav-label">([^<]+)</span></button>', html)


def test_menu_names_use_dashboard_instead_of_overview():
    html = _site_text(".html")["index.html"]
    js = _site_text(".js")["app.js"]
    buttons = _nav_buttons(html)
    assert [label for _, _, label, _ in buttons] == MENU
    assert all(label == text for _, _, label, text in buttons)  # 아이콘만 보일 때 읽을 이름 = 펼쳤을 때 글자
    assert '<h1 id="view-title">대시보드</h1>' in html
    routes = re.search(r"const ROUTES = \{([^}]+)\}", js).group(1)
    assert re.findall(r'(\w+): "([^"]+)"', routes) == [(route, name) for (route, _, _, _), name in zip(buttons, MENU)]
    readme = (SITE.parent / "README.md").read_text(encoding="utf-8")
    assert "메뉴는 대시보드 / 취약점 / 자산 / 알림 규칙 /" in readme
    for name, text in {**_site_text(".html"), **_site_text(".js")}.items():
        assert "개요" not in text, name


def test_icons_are_local_svg_paths_and_decorative():
    html = _site_text(".html")["index.html"]
    js = _site_text(".js")["app.js"]
    defined = set(re.findall(r"^    (\w+): \[", re.search(r"const ICONS = \{(.+?)\n  \};", js, re.S).group(1), re.M))
    used = set(re.findall(r'data-icon="(\w+)"', html)) | set(re.findall(r'icon\("(\w+)"', js))
    used |= set(re.findall(r'"(\w+)"', re.search(r"const KPI_ICON = \{([^}]+)\}", js).group(1))) - {"전체", "긴급"}
    assert used <= defined, used - defined
    body = re.search(r"function icon\(name, cls\) \{(.+?)\n  \}", js, re.S).group(1)
    for expected in ('"stroke-width": 1.8', 'stroke: "currentColor"', '"aria-hidden": "true"', 'fill: "none"'):
        assert expected in body
    # 선 아이콘은 파일·스프라이트를 읽지 않는다. .svg 파일은 brand/에서 온 파비콘·로고 두 개뿐
    assert ".svg" not in js and "<use" not in html
    assert re.findall(r'"([^"]+\.svg)"', html) == ["favicon.svg", "icon.svg"]
    css = _site_text(".css")["style.css"]
    assert re.search(r"\.ico-nav \{\s+width: 20px;\s+height: 20px;", css)
    assert re.search(r"\.ico-danger \{\s+color: var\(--urgent\);", css)


def test_every_card_title_has_an_icon():
    html = _site_text(".html")["index.html"]
    titles = re.findall(r'<header class="card-head">\s*(?:<div class="card-title">\s*)?<h2([^>]*)>([^<]+)</h2>', html)
    assert len(titles) == 12  # 대시보드 9개(KISA 보안공지 포함) + 취약점(제외된 매칭)·자산·알림 규칙 화면 1개씩
    assert all('data-icon="' in attrs for attrs, _ in titles), titles
    js = _site_text(".js")["app.js"]
    assert 'el("h2", {}, icon("llm", "ico-head"), "LLM 보안 테스트")' in js
    assert 'icon(KPI_ICON[label], "ico-head" + (urgent ? " ico-danger" : ""))' in js
    kpis = set(re.findall(r'kpiCard\("([^"]+)"', js))
    assert kpis == {"전체 매칭", "긴급", "확인 필요", "슬랙 알림"}
    assert all(f'"{label}"' in re.search(r"const KPI_ICON = \{([^}]+)\}", js).group(1) for label in kpis)


def test_sidebar_collapses_with_accessible_controls():
    html = _site_text(".html")["index.html"]
    js = _site_text(".js")["app.js"]
    css = _site_text(".css")["style.css"]
    assert '<aside class="side" id="side" aria-label="사이드바">' in html
    toggle = re.search(r'<button type="button" class="side-toggle icon-btn" id="side-toggle"[^>]+>', html).group(0)
    for attr in ('aria-label="사이드바 펼치기"', 'aria-expanded="false"', 'aria-controls="side"', 'data-icon="menu"'):
        assert attr in toggle
    assert 'id="side-search-btn" data-icon="search" aria-label="빠른 검색"' in html
    # 상태는 메뉴 버튼의 aria-expanded로 알리고, 포커스·Esc·마우스·터치 규칙을 모두 둔다
    for snippet in ('toggle.setAttribute("aria-expanded", String(open))', 'side.matches(":focus-within")',
                    'event.key === "Escape"', '"mouseenter"', '"mouseleave"', "CLOSE_DELAY_MS = 200",
                    '"(hover: none), (max-width: 767.98px)"'):
        assert snippet in js, snippet
    assert "--rail: 72px;" in css and "--side-open: 260px;" in css
    assert "transition: width 0.2s ease" in css
    assert re.search(r"@media \(prefers-reduced-motion: reduce\) \{\s+\.side \{\s+transition: none;", css)
    # 펼친 사이드바는 고정 위치로 겹쳐 그리고, 본문은 막대 폭만큼만 비운다
    assert re.search(r"\.app \{\s+min-height: 100vh;\s+padding-left: var\(--rail\);", css)
    assert re.search(r"\.side \{\s+position: fixed;", css)


def test_narrow_screen_hides_rail_and_keeps_menu_button():
    css = _site_text(".css")["style.css"]
    block = re.search(r"@media \(max-width: 767\.98px\) \{(.+?)\n\}\n", css, re.S).group(1)
    assert re.search(r"\.app \{\s+padding-left: 0;", block)  # 본문 전체 폭
    assert re.search(r"\.side:not\(\.is-open\) > :not\(\.brand\) \{\s+display: none;", block)  # 메뉴 버튼만
    assert ".side.is-open" not in block  # 연 상태(고정 서랍·가림막)는 넓은 화면과 같은 규칙


def test_timeline_splits_pending_and_missed():
    html = _site_text(".html")["index.html"]
    js = _site_text(".js")["app.js"]
    labels = re.findall(r'stat\("([^"]+)"', js)
    assert labels[:4] == ["예정", "실행", "대기", "누락"]
    assert '<span class="key k-pending">대기</span>' in html
    assert 'svg("circle", { class: "slot-pending"' in js and "s.pending_slots" in js
    # 대기 슬롯을 실행 기록 이후라는 이유로 누락으로 그리지 않는다(대기 검사가 먼저)
    assert js.index("pending.has(slot)") < js.index("missed.has(slot)")
