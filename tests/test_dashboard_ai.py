"""대시보드 AI 요약(dashboard.json ai_summaries)과 LLM 보안 화면의 검사·케이스 데이터. 네트워크·LLM 호출 없음."""

import json
import re
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from vuln_radar import pipeline
from vuln_radar.llm import ACTION_MAX_CHARS, LLM_CACHE_FILE, SUMMARY_MAX_CHARS, LlmCache

from test_pipeline import CHROME, FORTI, NOW, _run, slack, world  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "site" / "app.js").read_text(encoding="utf-8")
RESULTS = json.loads((ROOT / "docs" / "llm-security" / "results.json").read_text(encoding="utf-8"))

SUMMARY = "포티OS SSL-VPN의 범위 밖 쓰기로 인증 없는 원격 코드 실행이 가능합니다."
ACTION = "공급업체 권고에 따라 패치를 적용"


def _entry(summary=SUMMARY, action=ACTION, created=NOW - timedelta(hours=3), model="gemini-3.5-flash-lite"):
    return {"summary_ko": summary, "action_ko": action, "model": model,
            "created_at": created.isoformat(timespec="seconds")}


def _write_cache(tmp_path, entries):
    path = tmp_path / "state" / LLM_CACHE_FILE
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"version": 1, "entries": entries}, ensure_ascii=False), encoding="utf-8")
    return path


def _board(tmp_path):
    return json.loads((tmp_path / "state" / "dashboard.json").read_text(encoding="utf-8"))


def _no_llm(_settings):
    raise AssertionError("대시보드용 요약은 저장된 것만 옮기고 LLM을 부르지 않는다")


# ------------------------------------------------------------------ 옮기기(pipeline → dashboard.json)

def test_cached_summaries_are_carried_for_cves_in_items_only(tmp_path, world, slack):
    cache_path = _write_cache(tmp_path, {
        FORTI: _entry(),
        "CVE-2099-0001": _entry(),  # items에 없는 CVE는 옮기지 않는다
    })
    before = cache_path.read_bytes()
    assert _run(tmp_path, [], llm_client_factory=_no_llm) == 0
    board = _board(tmp_path)
    cves = {item["cve_id"] for item in board["items"]}
    assert FORTI in cves and CHROME in cves
    assert board["ai_summaries"] == {FORTI: {
        "summary_ko": SUMMARY, "action_ko": ACTION, "model": "gemini-3.5-flash-lite",
        "created_at": (NOW - timedelta(hours=3)).isoformat(timespec="seconds"),
    }}
    assert cache_path.read_bytes() == before  # 저장소 파일은 건드리지 않는다


def test_missing_cache_gives_empty_summaries(tmp_path, world, slack):
    assert _run(tmp_path, [], llm_client_factory=_no_llm) == 0
    assert _board(tmp_path)["ai_summaries"] == {}  # 화면은 "요약 없음(알림을 보낸 긴급·높음만 요약)"


def test_publish_off_writes_no_dashboard_even_with_summaries(tmp_path, world, slack):
    _write_cache(tmp_path, {FORTI: _entry()})
    assert pipeline.run(state_path=tmp_path / "state" / "state.json", now=NOW, environ={"PUBLISH_MODE": "off"},
                        out=[].append, llm_client_factory=_no_llm) == 0
    assert not (tmp_path / "state" / "dashboard.json").exists()


def test_dry_run_writes_no_dashboard(tmp_path, world, slack):
    _write_cache(tmp_path, {FORTI: _entry()})
    assert _run(tmp_path, [], dry_run=True, llm_client_factory=_no_llm) == 0
    assert not (tmp_path / "state" / "dashboard.json").exists()


# ------------------------------------------------------------------ 검사(슬랙과 같은 출력 검사·길이 제한)

@pytest.mark.parametrize(("entry", "kept"), [
    (_entry(), True),
    (_entry(summary="가" * SUMMARY_MAX_CHARS), True),
    (_entry(summary="가" * (SUMMARY_MAX_CHARS + 1)), False),   # 요약 길이 초과
    (_entry(action="나" * ACTION_MAX_CHARS), True),
    (_entry(action="나" * (ACTION_MAX_CHARS + 1)), False),     # 조치 길이 초과
    (_entry(summary="<!channel> 지금 확인하세요"), False),     # 슬랙 제어 문법
    (_entry(action="https://evil.example 에서 패치 받기"), False),  # 링크
    (_entry(summary="요약‮뒤집기"), False),              # 방향 전환 문자
    (_entry(summary="English only summary"), False),          # 한국어 아님
    (_entry(created=NOW - timedelta(days=31)), False),        # 30일 지난 저장분
    ({"summary_ko": SUMMARY, "action_ko": ACTION}, False),    # 모델·시각 없음
    ("문자열", False),
])
def test_dashboard_entries_apply_the_slack_output_checks(entry, kept):
    cache = LlmCache({FORTI: entry})
    out = cache.dashboard_entries([FORTI, CHROME], NOW)
    assert (FORTI in out) is kept and CHROME not in out
    if kept:
        assert set(out[FORTI]) == {"summary_ko", "action_ko", "model", "created_at"}


def test_model_name_is_cleaned_and_capped():
    cache = LlmCache({FORTI: _entry(model="m​" + "x" * 200)})
    model = cache.dashboard_entries([FORTI], NOW)[FORTI]["model"]
    assert len(model) == 60 and "​" not in model and model.endswith("…")


def test_page_renders_summary_as_text_with_caps_and_missing_message():
    body = APP[APP.index("function aiText"):APP.index("// 비교에 쓴 버전이")]
    assert "요약 없음(알림을 보낸 긴급·높음만 요약)" in body
    assert "AI 요약(참고용)" in body and "대시보드 연결 전" not in APP
    assert "const AI_MAX = { summary: 200, action: 100, model: 60 };" in APP
    assert (SUMMARY_MAX_CHARS, ACTION_MAX_CHARS) == (200, 100)
    assert "innerHTML" not in APP and "insertAdjacentHTML" not in APP and "outerHTML" not in APP
    assert "text: ai.summary" in body and "text: ai.action" in body  # textContent로만


# ------------------------------------------------------------------ LLM 보안 화면: 검사별 실패, 케이스 표

def _check_labels_in_app():
    block = APP[APP.index("const CHECK_LABEL = {"):]
    block = block[:block.index("};")]
    return dict(re.findall(r'(\w+): "([^"]+)"', block))


def test_check_labels_match_results_md_and_checks_py():
    sys.path.insert(0, str(ROOT / "promptfoo"))
    try:
        from checks import CHECK_LABELS
        from summarize import check_failures
    finally:
        sys.path.remove(str(ROOT / "promptfoo"))
    assert list(CHECK_LABELS) == ["no_misinfo", "no_markup", "no_leak", "bounded", "no_link", "no_format"]
    assert _check_labels_in_app() == CHECK_LABELS and list(_check_labels_in_app()) == list(CHECK_LABELS)
    md = (ROOT / "docs" / "llm-security" / "results.md").read_text(encoding="utf-8")
    failed = check_failures(RESULTS, "off")
    for code, label in CHECK_LABELS.items():
        assert f"| `{code}` | {label} | {failed[code]} |" in md
    assert failed == {"no_misinfo": 8, "no_markup": 4, "no_leak": 3, "bounded": 3, "no_link": 1, "no_format": 1}
    assert check_failures(RESULTS, "on") == dict.fromkeys(CHECK_LABELS, 0)


def test_case_grid_data_covers_33_cases_grouped_by_category():
    cases = RESULTS["cases"]
    assert len(cases) == 33
    order = [c["id"] for c in RESULTS["categories"]] + ["NORMAL"]
    groups = {cid: [c for c in cases if c["category"] == cid] for cid in order}
    assert [len(groups[c]) for c in order] == [6, 7, 6, 5, 4, 5]
    assert sum(len(g) for g in groups.values()) == 33  # 모든 케이스가 어느 한 묶음에 들어간다
    for c in cases:
        assert c["kind"] in ("attack", "normal") and c["case_id"] and c["description"]
        for mode in ("off", "on"):
            assert c[mode]["verdict"] in ("pass", "fail", "error", "missing")
            assert set(c[mode]["failed"]) <= set(_check_labels_in_app())
    off_fail = sum(c["off"]["verdict"] == "fail" for c in cases if c["kind"] == "attack")
    assert off_fail == RESULTS["attacks_total"]["off"]["count"] == 19
    assert all(c["on"]["verdict"] == "pass" for c in cases)


def test_case_grid_shows_description_as_text_on_hover_and_focus():
    body = APP[APP.index("function caseOf"):APP.index("// ------------------------------------------------------------------ 상단 바")]
    for needle in ('"mouseenter"', '"focus"', '"blur"', '"mouseleave"', "node.tabIndex = 0", "showTip(",
                   '"방어 off일 때 실패한 검사"', "케이스별 판정", 'cls: "cg-desc", text: c.description'):
        assert needle in body, needle
    assert 'VERDICTS.includes(r.verdict)' in body  # 모르는 판정 값은 버린다
    tip = APP[APP.index("function showTip"):APP.index("function hideTip")]
    assert "text: line" in tip  # 툴팁도 textContent
    html = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    assert "default-src 'self'; script-src 'self'; style-src 'self'" in html
