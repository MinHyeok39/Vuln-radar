"""AI 요약 보충: 요약 없이 나간 긴급·높음 알림의 CVE를 다음 실행부터 다시 요약해 대시보드에 보인다(슬랙 재전송 없음).

네트워크·실제 LLM 호출 없음: 가짜 수집기·슬랙(test_pipeline), 가짜 LLM 클라이언트(test_llm)만 쓴다.
"""

import json
import shutil
from datetime import timedelta
from pathlib import Path

import pytest

from vuln_radar import pipeline
from vuln_radar.collectors import nvd
from vuln_radar.collectors._common import CollectorError
from vuln_radar.dashboard import DashboardInput, build_dashboard
from vuln_radar.llm import (
    BACKFILL_MAX_ATTEMPTS,
    LLM_CACHE_FILE,
    LlmCache,
    LlmError,
    RateLimited,
    backfill_queue,
    load_llm_cache,
    save_llm_cache,
)
from vuln_radar.models import PRIORITY_HIGH, PRIORITY_URGENT, AiSummary, VulnRecord
from vuln_radar.notifier import SlackNotifier
from vuln_radar.nvd_cache import NvdCache

from test_discovery import _probes
from test_llm import GOOD, KEY, Clock, FakeGemini, _ai_blocks, _facts, _summarizer, assert_public_fields_only
from test_pipeline import (  # noqa: F401  (slack, world는 fixture)
    CHROME, EXCHANGE, FORTI, NOW, WEBHOOK, WINDOWS, slack, world,
)

ROOT = Path(__file__).resolve().parents[1]
APP = (ROOT / "site" / "app.js").read_text(encoding="utf-8")
WAITING_TEXT = "요약 대기(호출 한도·오류로 생략, 다음 실행에서 보충)"
GAVE_UP_TEXT = "요약 없음(출력 검증 3회 실패)"
DEFAULT_TEXT = "요약 없음(알림을 보낸 긴급·높음만 요약)"


def _run(tmp_path, lines, client=None, env=None, hours=0, **kwargs):
    """client가 있으면 키를 넣고(호출 간격 0초), 없으면 키 없이 돌린다."""
    environ = {"GEMINI_API_KEY": KEY, "LLM_INTERVAL_SEC": "0", **(env or {})} if client is not None else dict(env or {})
    return pipeline.run(state_path=tmp_path / "state" / "state.json", now=NOW + timedelta(hours=hours),
                        environ=environ, out=lines.append,
                        llm_client_factory=(lambda s: client) if client is not None else None, **kwargs)


def _alerted_without_summary(tmp_path, world, slack):
    """빈 기준선 → 키 없는 실행에서 FORTI(긴급)·WINDOWS(긴급)·CHROME(높음) 알림이 요약 없이 나간 상태."""
    kev, nvd_window = world["kev"], world["nvd"]
    world["kev"], world["nvd"] = [], []
    assert _run(tmp_path, []) == 0
    world["kev"], world["nvd"] = kev, nvd_window
    assert _run(tmp_path, [], hours=3) == 0
    assert slack.payloads and not _ai_blocks(slack.payloads)
    assert not (tmp_path / "state" / LLM_CACHE_FILE).exists()
    slack.payloads.clear()
    world["requested"].clear()


def _chrome_leaves_window(world):
    """CHROME만 이번 NVD 수정분에서 뺀다(NVD에만 있던 CVE가 다음 실행 수정분에 없는 평소 상황). 본문은 따로 구해야 한다."""
    world["nvd"] = [record for record in world["nvd"] if record.cve_id != CHROME]


def _chrome_raw(description="Use after free in Chrome lets a remote attacker run code via a crafted page.",
                end="159.0.8154.58", cve_id=CHROME, score=9.6):
    """CVE ID 조회 응답(NVD 원본). end를 자산 버전보다 낮게 주면 '매칭이 이 레코드를 봤다면 빠졌을' 레코드가 된다."""
    return VulnRecord(cve_id, "nvd", raw={
        "id": cve_id, "vulnStatus": "Analyzed", "published": "2026-12-10T06:00:00.000",
        "lastModified": "2026-12-11T00:00:00.000",
        "descriptions": [{"lang": "en", "value": description}],
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-416"}]}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
            "baseScore": score, "baseSeverity": "CRITICAL", "version": "3.1",
            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:H"}}]},
        "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [{
            "vulnerable": True, "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
            "versionEndExcluding": end, "matchCriteriaId": "00000000-0000-0000-0000-000000000002"}]}]}],
    })


def _in_window(cve_id=CHROME, score=9.6):
    """NVD 수정분에 들어오는 레코드(원본 포함). KEV에도 있는 CVE는 수정분 원본이 nvd_cache.json에 저장되므로 원본이 필요하다."""
    return nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": _chrome_raw(cve_id=cve_id, score=score).raw}]})[0]


class Picky:
    """bad에 든 CVE에는 검증에 걸리는 응답을, 나머지에는 정상 응답을 준다. 부른 CVE를 차례로 남긴다."""

    def __init__(self, *bad, response="not json"):
        self.bad, self.response, self.calls, self.prompts = set(bad), response, [], []

    def generate(self, *, model, system, prompt):
        cve = prompt.split("CVE ID: ")[1].split()[0]
        self.calls.append(cve)
        self.prompts.append({"system": system, "prompt": prompt})
        return self.response if cve in self.bad else GOOD


class Down:
    """모델 쪽 장애: 모든 호출에 make()가 만든 오류를 던진다. 호출 수만 센다."""

    def __init__(self, make):
        self.make, self.calls = make, 0

    def generate(self, *, model, system, prompt):
        self.calls += 1
        raise self.make()


def _cves(client):
    return [c["prompt"].split("CVE ID: ")[1].split()[0] for c in client.calls]


def _json_file(tmp_path, name):
    return json.loads((tmp_path / "state" / name).read_text(encoding="utf-8"))


def _board(tmp_path):
    return _json_file(tmp_path, "dashboard.json")


def _fill_line(lines):
    return next((l for l in lines if l.startswith("[LLM 보충] 대상")), None)


def _files(tmp_path):
    return {p.name: p.read_bytes() for p in sorted((tmp_path / "state").iterdir())}


# ------------------------------------------------------------------ 대상 고르기와 순서

def test_queue_orders_urgent_first_then_newest_alert_then_cve_id():
    t = [NOW + timedelta(hours=h) for h in range(4)]
    entry = {"summary_ko": "크롬의 해제 후 사용으로 원격 코드 실행이 가능합니다.", "action_ko": "패치를 적용",
             "model": "m", "created_at": NOW.isoformat(timespec="seconds")}
    cache = LlmCache({"CVE-2026-0105": entry, "CVE-2026-0107": {**entry, "created_at": (NOW - timedelta(days=40)).isoformat()}},
                     {"CVE-2026-0106": {"count": BACKFILL_MAX_ATTEMPTS, "last_at": NOW.isoformat()},
                      "CVE-2026-0101": {"count": BACKFILL_MAX_ATTEMPTS - 1, "last_at": NOW.isoformat()}})
    candidates = {
        "CVE-2026-0101": (PRIORITY_HIGH, t[3]),    # 높음은 긴급 뒤(가장 최근이어도). 2회 실패는 아직 대기
        "CVE-2026-0102": (PRIORITY_URGENT, t[1]),
        "CVE-2026-0104": (PRIORITY_URGENT, t[2]),  # 같은 등급이면 최근에 알린 것 먼저
        "CVE-2026-0103": (PRIORITY_URGENT, t[2]),  # 시각도 같으면 CVE ID순
        "CVE-2026-0105": (PRIORITY_URGENT, t[3]),  # 유효한 요약이 있으면 대상 아님
        "CVE-2026-0106": (PRIORITY_URGENT, t[3]),  # 3회 실패: 그만둠
        "CVE-2026-0107": (PRIORITY_HIGH, t[0]),    # 30일 지난 요약은 없는 것과 같다
    }
    waiting, gave_up = backfill_queue(candidates, cache, NOW + timedelta(hours=4))
    assert waiting == ["CVE-2026-0103", "CVE-2026-0104", "CVE-2026-0102", "CVE-2026-0101", "CVE-2026-0107"]
    assert gave_up == ["CVE-2026-0106"]


def test_candidates_are_notified_urgent_or_high_entries_only(tmp_path, world, slack):
    _alerted_without_summary(tmp_path, world, slack)
    state = pipeline.load_state(tmp_path / "state" / "state.json")
    found = pipeline._summary_candidates(state)
    assert set(found) == {FORTI, WINDOWS, CHROME}  # EXCHANGE(보통·확인 필요)는 알리지 않아 후보가 아니다
    assert found[FORTI][0] == found[WINDOWS][0] == PRIORITY_URGENT and found[CHROME][0] == PRIORITY_HIGH
    assert all(when == NOW + timedelta(hours=3) for _, when in found.values())


# ------------------------------------------------------------------ 알림이 없는 실행, 대시보드

def test_zero_alert_run_backfills_in_order_and_never_resends_slack(tmp_path, world, slack):
    _alerted_without_summary(tmp_path, world, slack)
    client, lines = FakeGemini(), []
    assert _run(tmp_path, lines, client=client, hours=6) == 0

    assert _cves(client) == [FORTI, WINDOWS, CHROME]  # 긴급 둘(CVE ID순) 다음에 높음
    assert slack.payloads == []  # 알림도 머리 메시지도 다시 나가지 않는다
    assert any(l.startswith("[알림] 대상 0건") for l in lines) and not any(l.startswith("[LLM] 요약 대상") for l in lines)
    assert _fill_line(lines) == "[LLM 보충] 대상 3건(대기 0건): 새로 만듦 3, 버림 0, 건너뜀 0. 호출 3/10회"
    assert lines.index(_fill_line(lines)) > next(i for i, l in enumerate(lines) if l.startswith("[전송]"))
    assert lines.index(_fill_line(lines)) < next(i for i, l in enumerate(lines) if l.startswith("[대시보드]"))

    stored = _json_file(tmp_path, LLM_CACHE_FILE)
    assert set(stored["entries"]) == {FORTI, WINDOWS, CHROME} and stored["backfill_attempts"] == {}
    board = _board(tmp_path)
    assert set(board["ai_summaries"]) == {FORTI, WINDOWS, CHROME}
    assert board["ai_backfill"] == {"waiting": [], "gave_up": []}
    assert world["requested"] == []  # 이번 실행 레코드에 있으면 NVD를 따로 조회하지 않는다

    # 다 채운 뒤에는 부르지 않고 줄도 남기지 않는다
    again, lines = FakeGemini(), []
    assert _run(tmp_path, lines, client=again, hours=9) == 0
    assert again.calls == [] and _fill_line(lines) is None and slack.payloads == []


def test_dashboard_lists_waiting_and_gave_up_for_item_cves_only():
    board = build_dashboard(DashboardInput(
        now=NOW, assets=[], rules={}, unscored_max_age_days=30, pairs=[], titles={}, state=None,
        ai_backfill={"waiting": ["CVE-2099-0001"], "gave_up": ["CVE-2099-0002"]}))
    assert board["ai_backfill"] == {"waiting": [], "gave_up": []}  # items에 없는 CVE는 싣지 않는다
    assert build_dashboard(DashboardInput(now=NOW, assets=[], rules={}, unscored_max_age_days=30, pairs=[],
                                          titles={}, state=None))["ai_backfill"] == {"waiting": [], "gave_up": []}


def test_page_has_three_texts_for_a_missing_summary():
    body = APP[APP.index("function aiMissingText"):APP.index("// 비교에 쓴 버전이")]
    for text in (WAITING_TEXT, GAVE_UP_TEXT, DEFAULT_TEXT):
        assert APP.count(f'"{text}"') == 1 and f'return "{text}";' in body, text
    assert body.index("info.waiting") < body.index("info.gave_up") < body.index(DEFAULT_TEXT)
    assert "Array.isArray(list) && list.includes(cveId)" in body  # 목록이 아니면 기본 문구
    assert "state.board.ai_backfill" in body
    assert 'el("span", { text: aiMissingText(cveId) })' in body  # textContent로만
    assert "innerHTML" not in APP and "insertAdjacentHTML" not in APP and "outerHTML" not in APP
    assert f"출력 검증 {BACKFILL_MAX_ATTEMPTS}회 실패" in GAVE_UP_TEXT


# ------------------------------------------------------------------ 호출 수: 알림이 먼저, 남은 만큼만

def test_backfill_spends_only_the_calls_alerts_left(tmp_path, world, slack):
    kev, nvd_window = world["kev"], world["nvd"]
    world["kev"], world["nvd"] = [], []
    assert _run(tmp_path, []) == 0
    world["kev"] = kev
    assert _run(tmp_path, [], hours=3) == 0  # 키 없음: FORTI·WINDOWS(긴급)가 요약 없이 나감
    slack.payloads.clear()

    world["nvd"] = nvd_window  # 이번 실행의 새 알림: CHROME(높음)
    client, lines = FakeGemini(), []
    assert _run(tmp_path, lines, client=client, env={"LLM_MAX_CALLS": "2"}, hours=6) == 0
    assert _cves(client) == [CHROME, FORTI]  # 알림 요약이 먼저 1회, 남은 1회로 대기열 맨 앞 하나만
    assert len(_ai_blocks(slack.payloads)) == 1  # 슬랙에는 이번 알림(CHROME)의 요약만
    assert any(l.startswith("[LLM] 요약 대상 CVE 1건") and "호출 1/2회" in l for l in lines)
    assert _fill_line(lines) == "[LLM 보충] 대상 1건(대기 1건): 새로 만듦 1, 버림 0, 건너뜀 0. 호출 2/2회"
    board = _board(tmp_path)
    assert set(board["ai_summaries"]) == {CHROME, FORTI}
    assert board["ai_backfill"] == {"waiting": [WINDOWS], "gave_up": []}

    # 다음 실행(알림 없음)에서 남은 하나를 채운다
    client, lines = FakeGemini(), []
    assert _run(tmp_path, lines, client=client, env={"LLM_MAX_CALLS": "2"}, hours=9) == 0
    assert _cves(client) == [WINDOWS] and _board(tmp_path)["ai_backfill"] == {"waiting": [], "gave_up": []}


def test_no_calls_left_after_alerts_means_no_backfill(tmp_path, world, slack):
    kev, nvd_window = world["kev"], world["nvd"]
    world["kev"], world["nvd"] = [], []
    assert _run(tmp_path, []) == 0
    world["kev"] = kev
    assert _run(tmp_path, [], hours=3) == 0
    world["nvd"] = nvd_window
    client, lines = FakeGemini(), []
    assert _run(tmp_path, lines, client=client, env={"LLM_MAX_CALLS": "1"}, hours=6) == 0
    assert _cves(client) == [CHROME]
    assert _fill_line(lines) == "[LLM 보충] 대상 0건(대기 2건): 새로 만듦 0, 버림 0, 건너뜀 0"
    assert world["requested"][-1:] != [[FORTI]]  # 대상이 없으면 NVD도 조회하지 않는다
    assert _board(tmp_path)["ai_backfill"] == {"waiting": [FORTI, WINDOWS], "gave_up": []}


def test_this_runs_alert_cves_wait_for_the_next_run(tmp_path, world, slack):
    kev, nvd_window = world["kev"], world["nvd"]
    world["kev"], world["nvd"] = [], []
    assert _run(tmp_path, []) == 0
    world["kev"], world["nvd"] = kev, nvd_window
    client, lines = FakeGemini(LlmError("ReadTimeout"), LlmError("ReadTimeout"), LlmError("ReadTimeout")), []
    assert _run(tmp_path, lines, client=client, hours=3) == 0
    assert len(client.calls) == 3  # 알림 요약이 실패한 CVE를 같은 실행에서 다시 부르지 않는다
    assert _fill_line(lines) == "[LLM 보충] 대상 0건(대기 3건): 새로 만듦 0, 버림 0, 건너뜀 0"
    assert _board(tmp_path)["ai_backfill"] == {"waiting": sorted([CHROME, FORTI, WINDOWS]), "gave_up": []}
    assert not (tmp_path / "state" / LLM_CACHE_FILE).exists()  # 알림 쪽 실패는 보충 실패 횟수에 세지 않는다

    client, lines = FakeGemini(), []
    assert _run(tmp_path, lines, client=client, hours=6) == 0
    assert _cves(client) == [FORTI, WINDOWS, CHROME] and set(_board(tmp_path)["ai_summaries"]) == {CHROME, FORTI, WINDOWS}


# ------------------------------------------------------------------ 실패 횟수 상한

def test_gives_up_after_three_dropped_outputs(tmp_path, world, slack):
    _alerted_without_summary(tmp_path, world, slack)
    for attempt in range(1, BACKFILL_MAX_ATTEMPTS + 1):
        client, lines = Picky(FORTI), []
        assert _run(tmp_path, lines, client=client, hours=3 + 3 * attempt) == 0
        assert FORTI in client.calls
        assert "dropped:schema 1" in _fill_line(lines)
        assert _json_file(tmp_path, LLM_CACHE_FILE)["backfill_attempts"][FORTI]["count"] == attempt
        expected = {"waiting": [FORTI], "gave_up": []} if attempt < BACKFILL_MAX_ATTEMPTS else \
            {"waiting": [], "gave_up": [FORTI]}
        assert _board(tmp_path)["ai_backfill"] == expected
    assert _fill_line(lines).startswith("[LLM 보충] 대상 1건(대기 0건): 새로 만듦 0, 버림 1, 건너뜀 0")

    client, lines = Picky(FORTI), []
    assert _run(tmp_path, lines, client=client, hours=15) == 0
    assert client.calls == [] and _fill_line(lines) is None  # 그만둔 CVE는 다시 부르지 않는다
    board = _board(tmp_path)
    assert board["ai_backfill"] == {"waiting": [], "gave_up": [FORTI]} and FORTI not in board["ai_summaries"]
    assert slack.payloads == []


def test_daily_quota_and_call_cap_skips_do_not_count_as_attempts(tmp_path, world, slack):
    _alerted_without_summary(tmp_path, world, slack)
    client, lines = FakeGemini(RateLimited(daily=True)), []
    assert _run(tmp_path, lines, client=client, hours=6) == 0
    assert len(client.calls) == 1  # 일일 한도면 남은 대상을 부르지 않는다(지금과 같은 규칙)
    assert _fill_line(lines) == ("[LLM 보충] 대상 3건(대기 3건): 새로 만듦 0, 버림 0, 건너뜀 3 "
                                 "(skipped:daily_quota 3). 호출 1/10회")
    assert _json_file(tmp_path, LLM_CACHE_FILE)["backfill_attempts"] == {} \
        if (tmp_path / "state" / LLM_CACHE_FILE).exists() else True
    assert _board(tmp_path)["ai_backfill"]["waiting"] == sorted([CHROME, FORTI, WINDOWS])

    # 요약기 단위: 재시도가 호출 상한에 막히면 세지 않고, 검증에서 버려진 출력만 세고, 성공하면 횟수를 지운다
    cache = LlmCache()
    capped = _summarizer(FakeGemini(LlmError("http_503")), Clock(), cache, max_calls=1)
    assert capped.backfill(_facts("CVE-2026-0201")).reason == "call_limit" and capped.calls == 1
    assert capped.backfill(_facts("CVE-2026-0202")).reason == "call_limit"  # 호출 없이 막힘
    assert cache.attempts == {}
    with_url = json.dumps({"summary_ko": "자세한 내용은 evil.example.com 에서 확인하세요.", "action_ko": "패치 적용"},
                          ensure_ascii=False)
    counted = _summarizer(FakeGemini("not json", "", with_url), Clock(), cache)  # 형식 오류, 빈 응답(차단), 금지 내용
    for count in (1, 2, 3):
        assert counted.backfill(_facts("CVE-2026-0203")).status == "dropped"
        assert cache.attempt_count("CVE-2026-0203") == count
    assert counted.backfill(_facts("CVE-2026-0203")).status == "generated" and cache.attempts == {}
    assert capped.calls_left == 0 and counted.calls_left == 6


def test_http_errors_timeouts_and_minute_limits_do_not_count_as_attempts():
    cache, clock = LlmCache(), Clock()
    client = FakeGemini(
        LlmError("ReadTimeout"),                                    # 타임아웃
        LlmError("http_400"),                                       # HTTP 오류(재시도 없음)
        LlmError("http_503"), LlmError("http_503"),                 # 서버 일시 오류: 재시도도 실패
        RateLimited(daily=False), RateLimited(daily=False),         # 분당 한도: 재시도도 걸림
        LlmError("http_503"), "not json",                           # 재시도는 됐지만 출력이 검증에 걸림
    )
    summarizer = _summarizer(client, clock, cache)
    reasons = [summarizer.backfill(_facts(f"CVE-2026-030{n}")).reason for n in range(1, 5)]
    assert reasons == ["ReadTimeout", "http_400", "http_503", "rate_limit"]
    assert [o.status for o in summarizer.outcomes] == ["skipped"] * 4 and summarizer.calls == 6
    assert cache.attempts == {} and not cache.changed  # 모델을 불렀지만 출력이 없던 실패는 세지 않는다
    dropped = summarizer.backfill(_facts("CVE-2026-0305"))
    assert (dropped.status, dropped.reason) == ("dropped", "schema") and summarizer.calls == 8
    assert {cve: record["count"] for cve, record in cache.attempts.items()} == {"CVE-2026-0305": 1}


def test_model_outage_across_scans_never_makes_the_queue_give_up(tmp_path, world, slack, monkeypatch):
    monkeypatch.setattr("vuln_radar.llm.TRANSIENT_RETRY_WAIT_SEC", 0.0)  # 503 재시도 대기(10초)를 기다리지 않는다
    _alerted_without_summary(tmp_path, world, slack)
    everyone = sorted([CHROME, FORTI, WINDOWS])
    outages = [  # (모든 호출이 받는 오류, 로그 사유, CVE당 요청 수)
        (lambda: LlmError("ReadTimeout"), "skipped:ReadTimeout 3", 1),
        (lambda: LlmError("http_503"), "skipped:http_503 3", 2),
        (lambda: RateLimited(daily=False), "skipped:rate_limit 3", 2),
        (lambda: LlmError("http_500"), "skipped:http_500 3", 2),
    ]
    assert len(outages) > BACKFILL_MAX_ATTEMPTS
    for scan, (make, reason, per_cve) in enumerate(outages, start=2):
        client, lines = Down(make), []
        assert _run(tmp_path, lines, client=client, hours=3 * scan) == 0
        assert client.calls == 3 * per_cve
        assert _fill_line(lines) == (f"[LLM 보충] 대상 3건(대기 3건): 새로 만듦 0, 버림 0, 건너뜀 3 ({reason}). "
                                     f"호출 {3 * per_cve}/10회")
        assert _board(tmp_path)["ai_backfill"] == {"waiting": everyone, "gave_up": []}
        assert not (tmp_path / "state" / LLM_CACHE_FILE).exists()  # 실패 횟수를 남기지 않는다

    client, lines = FakeGemini(), []  # 장애가 끝난 실행: 그대로 남아 있던 대기열을 채운다
    assert _run(tmp_path, lines, client=client, hours=3 * (len(outages) + 2)) == 0
    assert _cves(client) == [FORTI, WINDOWS, CHROME]
    board = _board(tmp_path)
    assert set(board["ai_summaries"]) == set(everyone) and board["ai_backfill"] == {"waiting": [], "gave_up": []}
    assert _json_file(tmp_path, LLM_CACHE_FILE)["backfill_attempts"] == {} and slack.payloads == []


def test_old_cache_file_without_attempts_field_is_read_and_field_round_trips(tmp_path):
    path = tmp_path / LLM_CACHE_FILE
    path.write_text(json.dumps({"version": 1, "entries": {}}), encoding="utf-8")
    cache = load_llm_cache(path)
    assert cache.attempts == {} and cache.attempt_count(FORTI) == 0
    cache.add_attempt(FORTI, NOW)
    cache.add_attempt(FORTI, NOW + timedelta(hours=3))
    cache.add_attempt(CHROME, NOW)
    save_llm_cache(cache, path, NOW + timedelta(hours=3))
    stored = json.loads(path.read_text(encoding="utf-8"))
    assert stored["version"] == 1 and stored["backfill_attempts"] == {
        CHROME: {"count": 1, "last_at": NOW.isoformat(timespec="seconds")},
        FORTI: {"count": 2, "last_at": (NOW + timedelta(hours=3)).isoformat(timespec="seconds")},
    }
    again = load_llm_cache(path)
    assert again.attempt_count(FORTI) == 2
    again.keep_attempts([FORTI])  # 후보가 아니게 된 CVE의 횟수는 지운다
    assert set(again.attempts) == {FORTI} and again.changed
    again.put(FORTI, AiSummary("요약입니다.", "패치를 적용", "m"), NOW)  # 요약이 생기면 횟수를 지운다
    assert again.attempts == {}

    for broken in ([], "x", {FORTI: 3}, {FORTI: {"count": "3"}}, {FORTI: {"count": True}}, {FORTI: {"count": -1}}):
        path.write_text(json.dumps({"version": 1, "entries": {}, "backfill_attempts": broken}), encoding="utf-8")
        assert load_llm_cache(path).attempt_count(FORTI) == 0


# ------------------------------------------------------------------ 하지 않는 경우

def test_dry_run_does_not_backfill_or_write(tmp_path, world, slack):
    _alerted_without_summary(tmp_path, world, slack)
    _chrome_leaves_window(world)  # CHROME은 NVD 조회가 필요한 상태
    world["requery"].append(_chrome_raw())
    before = _files(tmp_path)
    client, lines = FakeGemini(), []
    assert _run(tmp_path, lines, client=client, hours=6, dry_run=True) == 0
    assert client.calls == [] and world["requested"] == [] and slack.payloads == []
    assert _files(tmp_path) == before and not any(l.startswith("[LLM 보충]") for l in lines)


@pytest.mark.parametrize("env", [{"PUBLISH_MODE": "off"}, {"LLM_DEFENSE": "off"}])
def test_publish_off_and_defense_off_skip_backfill(tmp_path, world, slack, env):
    _alerted_without_summary(tmp_path, world, slack)
    _chrome_leaves_window(world)
    world["requery"].append(_chrome_raw())
    made, lines = [], []
    board_before = (tmp_path / "state" / "dashboard.json").read_bytes()
    environ = {"GEMINI_API_KEY": KEY, "LLM_INTERVAL_SEC": "0", **env}
    assert pipeline.run(state_path=tmp_path / "state" / "state.json", now=NOW + timedelta(hours=6), environ=environ,
                        out=lines.append, llm_client_factory=lambda s: made.append(s) or FakeGemini()) == 0
    assert made == [] and world["requested"] == []  # 클라이언트도 만들지 않고 NVD도 조회하지 않는다
    assert not any(l.startswith(("[LLM 보충]", "[LLM]")) for l in lines)
    assert not (tmp_path / "state" / LLM_CACHE_FILE).exists()
    if env.get("PUBLISH_MODE") == "off":
        assert (tmp_path / "state" / "dashboard.json").read_bytes() == board_before  # 보여 줄 대시보드를 쓰지 않는다
    else:
        assert _board(tmp_path)["ai_backfill"] == {"waiting": [], "gave_up": []}


def test_without_key_nothing_waits_and_nothing_is_logged(tmp_path, world, slack):
    _alerted_without_summary(tmp_path, world, slack)
    lines = []
    assert _run(tmp_path, lines, hours=6) == 0
    assert not any(l.startswith(("[LLM 보충]", "[LLM]")) for l in lines)
    assert _board(tmp_path)["ai_backfill"] == {"waiting": [], "gave_up": []}  # 화면은 기본 문구


# ------------------------------------------------------------------ 모델 입력(본문 출처, 신뢰 경계)

def test_text_comes_from_run_records_then_nvd_cache_then_fetch_by_id(tmp_path, world, slack):
    _alerted_without_summary(tmp_path, world, slack)
    _chrome_leaves_window(world)  # CHROME은 이번 수정분에 없고 nvd_cache.json에도 없다 → CVE ID로 조회
    world["requery"].append(_chrome_raw())
    client, lines = Picky(CHROME), []
    assert _run(tmp_path, lines, client=client, hours=6) == 0
    assert client.calls == [FORTI, WINDOWS, CHROME]
    assert world["requested"] == [[CHROME]]  # 고른 대상 중 본문이 없는 것만 조회
    assert CHROME in _json_file(tmp_path, "nvd_cache.json")["entries"]
    assert "Use after free in Chrome lets a remote attacker" in client.prompts[2]["prompt"]
    assert "Fortinet FortiOS Out-of-Bound Write" in client.prompts[0]["prompt"]  # 이번 실행의 KEV 레코드

    world["requested"].clear()
    client, lines = Picky(), []
    assert _run(tmp_path, lines, client=client, hours=9) == 0
    assert client.calls == [CHROME] and world["requested"] == []  # 저장된 NVD 레코드를 쓰고 다시 조회하지 않는다
    assert CHROME in _board(tmp_path)["ai_summaries"]


def test_backfill_model_input_has_no_asset_match_or_banner_details(tmp_path, world, slack):
    banners = ("Apache/2.4.58", "OpenSSH_9.3", "SSH-2.0")
    probes, _ = _probes(http="Apache/2.4.58 (Unix)", ssh="SSH-2.0-OpenSSH_9.3")
    _alerted_without_summary(tmp_path, world, slack)
    _chrome_leaves_window(world)
    world["requery"].append(_chrome_raw())
    first = Picky(CHROME)  # 이번 실행 레코드(FORTI·WINDOWS) + CVE ID 조회(CHROME)
    assert _run(tmp_path, [], client=first, hours=6, discovery_probes=probes) == 0
    second = Picky()       # nvd_cache.json(CHROME)
    assert _run(tmp_path, [], client=second, hours=9, discovery_probes=probes) == 0
    assert first.calls == [FORTI, WINDOWS, CHROME] and second.calls == [CHROME]
    assert_public_fields_only(first.prompts + second.prompts, banners=banners)
    for sent in first.prompts + second.prompts:  # 사용자 메시지는 무작위 구분자로 감싼 공개 CVE 필드뿐
        assert sent["prompt"].startswith("<CVE_DATA_") and "CVE ID: CVE-2026-" in sent["prompt"]


def test_cve_missing_from_nvd_is_not_called_and_leaves_the_queue(tmp_path, world, slack):
    _alerted_without_summary(tmp_path, world, slack)
    _chrome_leaves_window(world)  # CHROME: 이번 수정분에 없고, CVE ID로 조회해도 NVD에 없음
    client, lines = Picky(), []
    assert _run(tmp_path, lines, client=client, hours=6) == 0
    assert client.calls == [FORTI, WINDOWS] and world["requested"] == [[CHROME]]
    assert _fill_line(lines) == ("[LLM 보충] 대상 3건(대기 0건): 새로 만듦 2, 버림 0, 건너뜀 1 "
                                 "(skipped:no_text 1). 호출 2/10회")
    assert _board(tmp_path)["ai_backfill"] == {"waiting": [], "gave_up": []}
    assert _json_file(tmp_path, LLM_CACHE_FILE)["backfill_attempts"] == {}

    world["requested"].clear()
    client, lines = Picky(), []
    assert _run(tmp_path, lines, client=client, hours=9) == 0
    assert client.calls == [] and world["requested"] == [] and _fill_line(lines) is None


def test_records_cached_for_backfill_do_not_change_matching(tmp_path, world, slack):
    _alerted_without_summary(tmp_path, world, slack)
    window = list(world["nvd"])
    _chrome_leaves_window(world)
    # 일부러 자산 버전이 범위 밖이 되는 레코드를 준다: 매칭이 이 레코드를 본다면 CHROME 기록이 빠진다
    world["requery"].append(_chrome_raw(end="1.0"))
    assert _run(tmp_path, [], client=FakeGemini(), hours=6) == 0
    cached = _json_file(tmp_path, "nvd_cache.json")
    assert CHROME in cached["entries"] and world["requested"] == [[CHROME]]

    control = tmp_path / "control"  # 보충이 저장한 레코드만 지운 사본
    shutil.copytree(tmp_path / "state", control / "state")
    del cached["entries"][CHROME]
    (control / "state" / "nvd_cache.json").write_text(json.dumps(cached), encoding="utf-8")

    world["requested"].clear()
    for nvd_now in (world["nvd"], window):  # CHROME이 수정분에 없는 실행, 다시 들어온 실행
        world["nvd"] = nvd_now
        results = []
        for folder in (tmp_path, control):
            lines = []
            assert _run(folder, lines, hours=9) == 0  # 키 없음: 보충 없이 매칭만 비교
            board = _board(folder)
            results.append({
                "entries": _json_file(folder, "state.json")["entries"],
                "items": board["items"], "excluded": board["excluded"],
                "log": [l for l in lines if l.startswith(("[매칭]", "[제외]", "[다시 평가]", "[재조회]", "  "))],
            })
        assert results[0] == results[1]
        assert CHROME in results[0]["entries"]  # 범위 밖 레코드가 저장돼 있어도 기록은 그대로다
    assert world["requested"] == [] and slack.payloads == []


# ------------------------------------------------------------------ 슬랙 전송 일부 실패

class OnePerMessage(SlackNotifier):
    """알림마다 메시지를 하나씩 만든다(메시지 단위의 일부 실패를 만들려고)."""

    def render_alerts(self, alerts, run=None):
        return [message for alert in alerts for message in super().render_alerts([alert], run)]


def test_partial_slack_failure_keeps_undelivered_alert_cves_out_of_backfill(tmp_path, world, slack, monkeypatch):
    monkeypatch.setattr(pipeline, "create_notifier", lambda channel, *, environ=None: OnePerMessage(
        WEBHOOK, session=slack, sleep=lambda s: None))
    first, last = "CVE-2026-0009", "CVE-2026-0010"
    kev = list(world["kev"])
    nvd_window = [_in_window()] + [record for record in world["nvd"] if record.cve_id != CHROME]
    real_backfill = pipeline._backfill_summaries

    def failing_run(folder, fill):
        """FORTI·WINDOWS·CHROME이 요약 없이 나간 뒤, 알림 3건 중 첫 메시지만 전송된 실행. fill=False면 보충을 뺀다."""
        world["kev"], world["nvd"] = list(kev), list(nvd_window)
        slack.statuses = []
        slack.payloads.clear()
        _alerted_without_summary(folder, world, slack)
        # 이번 알림(정렬 순서): first 새 긴급·확정 → CHROME 재알림(높음 → 긴급) → last 새 긴급·확인 필요
        world["nvd"] = nvd_window + [_in_window(first, score=9.8)]
        world["kev"] = kev + [VulnRecord(cve, "kev", vendor="Google", product="Chromium", in_kev=True)
                              for cve in (CHROME, first)] + [
            VulnRecord(last, "kev", vendor="Google", product="Chrome", in_kev=True)]
        monkeypatch.setattr(pipeline, "_backfill_summaries", real_backfill if fill else (
            lambda state, summarizer, **kwargs: pipeline.SummaryBackfill(summarizer)))
        slack.statuses = [200, 200, 400]  # 머리 메시지, first 알림은 전송, CHROME 알림에서 실패(last는 보내지 못함)
        client, lines = Picky(CHROME, last), []  # 전송하지 못한 두 CVE는 알림 요약도 검증에 걸려 저장된 요약이 없다
        code = _run(folder, lines, client=client, hours=6)
        run = _json_file(folder, "runs.json")["runs"][-1]
        return {
            "code": code, "payloads": list(slack.payloads), "calls": client.calls,
            "state": (folder / "state" / "state.json").read_bytes(),
            "log": [l for l in lines if not l.startswith("[LLM 보충]")],
            "run": {k: v for k, v in run.items() if k not in ("started_at", "finished_at")},
            "fill": _fill_line(lines),
        }

    plain = failing_run(tmp_path / "plain", fill=False)
    filled = failing_run(tmp_path / "fill", fill=True)

    # 전송하지 못한 알림의 CVE는 보충 대상이 아니다: 알림 요약에서 한 번씩만 불렀고, 보충은 예전 알림 두 건만 채웠다
    assert plain["calls"] == [first, CHROME, last]
    assert filled["calls"] == [first, CHROME, last, FORTI, WINDOWS]
    assert filled["fill"] == "[LLM 보충] 대상 2건(대기 1건): 새로 만듦 2, 버림 0, 건너뜀 0. 호출 5/10회"
    board = _board(tmp_path / "fill")
    assert set(board["ai_summaries"]) == {first, FORTI, WINDOWS}
    # CHROME은 예전 높음 알림이 요약 없이 나갔으므로 대기로 남고, 한 번도 전송되지 않은 last는 대기열에 없다
    assert board["ai_backfill"] == {"waiting": [CHROME], "gave_up": []}
    assert _json_file(tmp_path / "fill", LLM_CACHE_FILE)["backfill_attempts"] == {}  # 알림 요약의 버림은 세지 않는다

    # 실행 결과는 보충이 없을 때와 같다: 실패 종료, 전송한 메시지, 기록(state.json), 실행 기록, 로그
    assert filled["code"] == plain["code"] == 1
    assert len(filled["payloads"]) == 3 and len(_ai_blocks(filled["payloads"])) == 1  # 슬랙에는 first의 요약만
    for key in ("payloads", "state", "log", "run"):
        assert filled[key] == plain[key], key
    assert "[전송] 메시지 2/4건, 알림 1/3건 기록" in filled["log"]
    assert filled["log"][-1].startswith("전송 실패: Slack HTTP 400")
    assert (filled["run"]["result"], filled["run"]["error"], filled["run"]["alerts_sent"]) == ("failure", "전송 실패", 1)
    entries = _json_file(tmp_path / "fill", "state.json")["entries"]
    assert entries[first]["brw-01"]["notified_at"] == (NOW + timedelta(hours=6)).isoformat()
    assert entries[CHROME]["brw-01"]["priority"] == "high" and last not in entries  # 전송 못 한 알림은 기록하지 않는다

    # 다음 실행: 전송하지 못한 알림이 다시 만들어지고, 요약은 보충이 아니라 알림 요약으로 붙어 슬랙에 나간다
    slack.payloads.clear()
    slack.statuses = []
    client, lines = FakeGemini(), []
    assert _run(tmp_path / "fill", lines, client=client, hours=9) == 0
    assert _cves(client) == [CHROME, last] and len(_ai_blocks(slack.payloads)) == 2
    assert _fill_line(lines) is None
    assert _board(tmp_path / "fill")["ai_backfill"] == {"waiting": [], "gave_up": []}


# ------------------------------------------------------------------ 오류와 시간 제한: 실행은 실패하지 않는다

def test_nvd_failure_is_logged_and_the_rest_continues(tmp_path, world, slack, monkeypatch):
    _alerted_without_summary(tmp_path, world, slack)
    _chrome_leaves_window(world)

    def failing(ids, on_result=None):
        raise CollectorError("GET https://example.invalid/nvd failed")

    monkeypatch.setattr(nvd, "collect_cves", failing)
    client, lines = Picky(), []
    assert _run(tmp_path, lines, client=client, hours=6) == 0
    assert client.calls == [FORTI, WINDOWS]
    text = "\n".join(lines)
    assert "[LLM 보충] NVD 조회 실패. 본문을 구한 대상만 진행" in text and "example.invalid" not in text
    assert _fill_line(lines).startswith("[LLM 보충] 대상 3건(대기 1건): 새로 만듦 2, 버림 0, 건너뜀 1 (skipped:no_text 1)")
    board = _board(tmp_path)
    assert board["ai_backfill"] == {"waiting": [CHROME], "gave_up": []} and set(board["ai_summaries"]) == {FORTI, WINDOWS}
    runs = _json_file(tmp_path, "runs.json")["runs"]
    assert runs[-1]["result"] == "success" and runs[-1]["error"] is None


def test_unexpected_llm_error_is_logged_without_details_and_run_succeeds(tmp_path, world, slack):
    _alerted_without_summary(tmp_path, world, slack)

    class Broken:
        def generate(self, *, model, system, prompt):
            raise RuntimeError("boom https://example.invalid/?key=SECRET")

    lines = []
    assert _run(tmp_path, lines, client=Broken(), hours=6) == 0
    text = "\n".join(lines)
    assert "[LLM 보충] 오류로 건너뜀: RuntimeError" in text and "SECRET" not in text and "example.invalid" not in text
    assert any(l.startswith("[대시보드]") for l in lines)
    assert _board(tmp_path)["ai_summaries"] == {} and _json_file(tmp_path, "runs.json")["runs"][-1]["result"] == "success"
    assert slack.payloads == []


def test_cache_write_failure_is_logged_and_run_succeeds(tmp_path, world, slack, monkeypatch):
    _alerted_without_summary(tmp_path, world, slack)

    def failing(cache, path, now):
        raise PermissionError("denied")

    monkeypatch.setattr(pipeline, "save_llm_cache", failing)
    lines = []
    assert _run(tmp_path, lines, client=FakeGemini(), hours=6) == 0
    assert "[LLM 보충] 요약 저장(llm_cache.json) 실패: PermissionError" in lines
    assert set(_board(tmp_path)["ai_summaries"]) == {FORTI, WINDOWS, CHROME}  # 이번 실행 대시보드에는 보인다
    assert not (tmp_path / "state" / LLM_CACHE_FILE).exists()


def test_time_budget_stops_between_requests_and_counts_nothing(tmp_path, world, slack, monkeypatch):
    _alerted_without_summary(tmp_path, world, slack)
    _chrome_leaves_window(world)
    world["requery"].append(_chrome_raw())
    monkeypatch.setattr(pipeline, "BACKFILL_BUDGET_SEC", 0.0)
    client, lines = FakeGemini(), []
    assert _run(tmp_path, lines, client=client, hours=6) == 0
    assert client.calls == []
    assert _fill_line(lines) == ("[LLM 보충] 대상 3건(대기 3건): 새로 만듦 0, 버림 0, 건너뜀 3 "
                                 "(skipped:time_budget 3). 호출 0/10회")
    assert _board(tmp_path)["ai_backfill"]["waiting"] == sorted([CHROME, FORTI, WINDOWS])
    assert not (tmp_path / "state" / LLM_CACHE_FILE).exists()


def test_fetch_into_cache_stops_after_the_request_in_flight(tmp_path, world):
    world["requery"].append(_chrome_raw())
    cache, path = NvdCache(), tmp_path / "nvd_cache.json"
    pipeline._fetch_into_cache([CHROME, FORTI, EXCHANGE], cache, path, now=NOW, persist=True, stop=lambda: True)
    assert set(cache.entries) == {CHROME} and set(json.loads(path.read_text(encoding="utf-8"))["entries"]) == {CHROME}
    pipeline._fetch_into_cache([FORTI, EXCHANGE], cache, path, now=NOW, persist=False, stop=lambda: False)
    assert set(cache.entries) == {CHROME, FORTI, EXCHANGE}
