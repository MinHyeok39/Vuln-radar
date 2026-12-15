"""외부 예약 호출(Apps Script → workflow_dispatch source=external): 입력 검증, 트리거 분류, 같은 예정 시각 중복,
실행 기록 복원(backfill)에서 외부 예약 보존, 대시보드 표시."""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from vuln_radar import backfill, pipeline
from vuln_radar.dashboard import (
    RunRecord,
    check_scheduled_for,
    runs_document,
    schedule_summary,
    slot_runs,
)

from test_pipeline import NOW, slack, world  # noqa: F401  (fixture 재사용)

ROOT = Path(__file__).resolve().parents[1]
CRON = "17 */3 * * *"
SLOT = datetime(2026, 12, 14, 12, 17, tzinfo=UTC)
WORKFLOW = yaml.safe_load((ROOT / ".github/workflows/scan.yml").read_text(encoding="utf-8"))


# ---------------------------------------------------------------- 입력 검증

@pytest.mark.parametrize("text", ["2026-12-14T12:17:00Z", "2026-12-14T12:17Z", "2026-12-14T12:17:00+00:00"])
def test_valid_scheduled_for_is_accepted(text):
    cron, slot, problem = check_scheduled_for(text, SLOT + timedelta(seconds=40), [CRON])
    assert (cron, slot, problem) == (CRON, SLOT, None)


@pytest.mark.parametrize("text, problem", [
    ("", "예정 시각 없음"),
    ("2026-12-14", "형식"),
    ("2026-12-14 12:17:00Z", "형식"),
    ("2026-12-14T12:17:00", "형식"),            # 시간대 없음
    ("2026-12-14T21:17:00+09:00", "형식"),      # UTC가 아님
    ("2026-12-14T12:17:00.5Z", "형식"),
    ("2026-12-14T12:17:30Z", "초가 0이 아님"),
    ("2026-13-14T12:17:00Z", "형식"),
    ("$(curl evil.example)", "형식"),
    ("2026-12-14T12:17:00Z; rm -rf /", "형식"),
    ("2026-12-14T12:00:00Z", "cron의 예정 시각이 아님"),
    ("2026-12-14T12:18:00Z", "cron의 예정 시각이 아님"),
    ("2026-12-14T13:17:00Z", "cron의 예정 시각이 아님"),  # 3시간 단위가 아님
    ("2026-12-14T15:17:00Z", "미래"),
    ("2026-12-13T09:17:00Z", "24시간보다 오래됨"),
])
def test_invalid_scheduled_for_is_rejected(text, problem):
    cron, slot, found = check_scheduled_for(text, SLOT + timedelta(minutes=5), [CRON])
    assert (cron, slot) == (None, None) and problem in found
    assert text not in found or not text  # 문제 문구에 입력값을 옮기지 않는다


def test_scheduled_for_boundaries():
    assert check_scheduled_for("2026-12-14T12:17:00Z", SLOT, [CRON])[2] is None  # 시작과 같은 시각
    assert check_scheduled_for("2026-12-13T12:17:00Z", SLOT, [CRON])[2] is None  # 정확히 24시간
    assert "24시간" in check_scheduled_for("2026-12-13T12:17:00Z", SLOT + timedelta(seconds=1), [CRON])[2]
    assert "cron을 읽지 못함" in check_scheduled_for("2026-12-14T12:17:00Z", SLOT, [])[2]


def test_run_record_delay_for_external_and_ignored_elsewhere():
    started = SLOT + timedelta(minutes=2, seconds=5)
    row = RunRecord(started_at=started, trigger="external", schedule=CRON, scheduled_for=SLOT).to_dict()
    assert (row["trigger"], row["schedule"], row["scheduled_for"], row["delay_seconds"]) == (
        "external", CRON, "2026-12-14T12:17:00+00:00", 125)
    bad = RunRecord(started_at=started, trigger="external", schedule=CRON).to_dict()  # 검사 실패 → 예정 시각 없음
    assert (bad["schedule"], bad["scheduled_for"], bad["delay_seconds"]) == (None, None, None)
    manual = RunRecord(started_at=started, trigger="manual", schedule=CRON, scheduled_for=SLOT).to_dict()
    assert (manual["schedule"], manual["scheduled_for"], manual["delay_seconds"]) == (None, None, None)


# ---------------------------------------------------------------- 진입점

def _run(tmp_path, lines, **kwargs):
    return pipeline.run(state_path=tmp_path / "state" / "state.json", now=NOW, environ={}, out=lines.append, **kwargs)


def _runs(tmp_path):
    return json.loads((tmp_path / "state" / "runs.json").read_text(encoding="utf-8"))


def test_pipeline_records_external_run_with_delay(tmp_path, world, slack):
    lines = []
    assert _run(tmp_path, lines, trigger="external", scheduled_for="2026-12-11T03:17:00Z", run_number=9) == 0
    row = _runs(tmp_path)["runs"][-1]
    assert (row["trigger"], row["schedule"], row["scheduled_for"], row["delay_seconds"]) == (
        "external", CRON, "2026-12-11T03:17:00+00:00", 2 * 3600 + 43 * 60)
    assert any(line.startswith("[실행] 외부 예약: 예정 2026-12-11 03:17Z") for line in lines)


@pytest.mark.parametrize("value", ["2026-12-11T04:00:00Z", "2026-12-11T09:17:00Z", "not-a-time", None])
def test_pipeline_ignores_invalid_external_slot_with_warning(tmp_path, world, slack, value):
    lines = []
    assert _run(tmp_path, lines, trigger="external", scheduled_for=value) == 0
    row = _runs(tmp_path)["runs"][-1]
    assert (row["trigger"], row["scheduled_for"], row["delay_seconds"]) == ("external", None, None)
    warning, = [line for line in lines if line.startswith("[경고] 외부 예약")]
    assert "지연은 계산하지 않는다" in warning and (value is None or value not in warning)


def test_pipeline_ignores_scheduled_for_on_manual_run(tmp_path, world, slack):
    lines = []
    assert _run(tmp_path, lines, trigger="manual", scheduled_for="2026-12-11T03:17:00Z") == 0
    row = _runs(tmp_path)["runs"][-1]
    assert (row["trigger"], row["scheduled_for"]) == ("manual", None)
    assert any("외부 예약이 아닌 실행" in line for line in lines)


def test_cli_accepts_external_trigger(monkeypatch):
    seen = {}
    monkeypatch.setattr(pipeline, "run", lambda **kwargs: seen.update(kwargs) or 0)
    assert pipeline.main(["--state", "s.json", "--trigger", "external", "--scheduled-for", "2026-12-14T12:17:00Z"]) == 0
    assert (seen["trigger"], seen["scheduled_for"]) == ("external", "2026-12-14T12:17:00Z")
    assert pipeline.main(["--state", "s.json", "--trigger", "manual", "--scheduled-for", ""]) == 0
    assert seen["scheduled_for"] is None


# ---------------------------------------------------------------- 워크플로 트리거 분류

def _expression(text):
    """${{ }} 식을 GitHub와 같은 &&·|| 의미(값을 돌려주는 단락 평가)로 계산할 수 있게 파이썬 식으로 바꾼다."""
    body = re.fullmatch(r"\$\{\{(.*)\}\}", text.strip(), re.S).group(1)
    body = body.replace("&&", " and ").replace("||", " or ").replace("!=", " != ")
    body = body.replace("github.event_name", "event").replace("inputs.source", "source")
    return body.replace("inputs.scheduled_for", "scheduled_for")


def _evaluate(text, event, source="", scheduled_for=""):
    namespace = {"event": event, "source": source, "scheduled_for": scheduled_for,
                 "format": lambda template, *args: template.format(*args)}
    return eval(_expression(text), {"__builtins__": {}}, namespace)  # 저장소 워크플로의 식만 계산한다


def _scan_step():
    return next(step for step in WORKFLOW["jobs"]["scan"]["steps"] if step.get("name") == "Scan and notify")


@pytest.mark.parametrize("event, source, expected", [
    ("schedule", "", "schedule"),
    ("workflow_dispatch", "external", "external"),
    ("workflow_dispatch", "manual", "manual"),
    ("workflow_dispatch", "", "manual"),
    ("push", "external", "manual"),
])
def test_workflow_classifies_trigger(event, source, expected):
    assert _evaluate(_scan_step()["env"]["RUN_TRIGGER"], event, source) == expected


def test_workflow_run_name_marks_external_slot_for_backfill():
    title = _evaluate(WORKFLOW["run-name"], "workflow_dispatch", "external", "2026-12-14T12:17:00Z")
    assert title == "scan · 외부 예약 2026-12-14T12:17:00Z"
    assert backfill.EXTERNAL_TITLE.search(title).group(1) == "2026-12-14T12:17:00Z"
    assert _evaluate(WORKFLOW["run-name"], "workflow_dispatch", "manual", "2026-12-14T12:17:00Z") == "scan"
    assert _evaluate(WORKFLOW["run-name"], "schedule") == "scan"


def test_workflow_inputs_and_env_only_passing():
    inputs = WORKFLOW[True]["workflow_dispatch"]["inputs"]
    assert inputs["source"] == {"description": inputs["source"]["description"], "type": "choice",
                                "options": ["manual", "external"], "default": "manual"}
    assert inputs["scheduled_for"]["type"] == "string" and inputs["scheduled_for"]["default"] == ""
    assert WORKFLOW[True]["schedule"] == [{"cron": CRON}]  # GitHub cron은 그대로
    step = _scan_step()
    assert step["env"]["RUN_SCHEDULED_FOR"] == "${{ inputs.scheduled_for }}"
    assert '--scheduled-for "$RUN_SCHEDULED_FOR"' in step["run"] and '--trigger "$RUN_TRIGGER"' in step["run"]
    for job in WORKFLOW["jobs"].values():
        for item in job["steps"]:
            assert "${{" not in item.get("run", ""), item.get("name")  # 입력값을 스크립트에 직접 넣지 않는다


def test_external_runs_get_the_scheduled_time_limit():
    job = WORKFLOW["jobs"]["scan"]["timeout-minutes"]
    assert _evaluate(job, "workflow_dispatch", "external") == 35
    assert _evaluate(job, "workflow_dispatch", "manual") == 95
    assert _evaluate(job, "schedule") == 35


# ---------------------------------------------------------------- 같은 예정 시각 중복

def _row(trigger, started, slot=SLOT, number=None):
    delay = int((started - slot).total_seconds()) if slot else None
    return {"number": number, "trigger": trigger, "schedule": CRON if slot else None,
            "scheduled_for": slot.isoformat() if slot else None, "delay_seconds": delay,
            "started_at": started.isoformat(), "result": "success"}


PERIODS = [{"crons": [CRON], "since": "2026-12-14T09:00:00+00:00"}]


@pytest.mark.parametrize("first", ["external", "schedule"])
def test_same_slot_counts_only_the_earlier_run(first):
    second = "schedule" if first == "external" else "external"
    runs = [_row(second, SLOT + timedelta(hours=2)), _row(first, SLOT + timedelta(seconds=30))]
    summary = schedule_summary(runs, SLOT + timedelta(hours=3), PERIODS)
    assert (summary["observed"], summary["duplicates"]) == (1, 1)
    assert summary["average_delay_seconds"] == summary["max_delay_seconds"] == 30
    chosen, = slot_runs(runs)
    assert chosen["trigger"] == first


def test_schedule_and_external_slots_are_combined():
    earlier = SLOT - timedelta(hours=3)
    runs = [_row("schedule", earlier + timedelta(minutes=50), earlier), _row("external", SLOT + timedelta(seconds=20)),
            _row("manual", SLOT + timedelta(minutes=30), None), _row("external", SLOT + timedelta(hours=1), None)]
    summary = schedule_summary(runs, SLOT + timedelta(hours=4), PERIODS)
    # 09:17·12:17은 실행, 15:17은 아직 유예 시간 안(대기), 외부 예약이라도 예정 시각이 없으면 세지 않는다
    assert (summary["expected"], summary["observed"], summary["pending"], summary["missed"]) == (3, 2, 1, 0)
    assert summary["duplicates"] == 0 and summary["max_delay_seconds"] == 50 * 60


def test_runs_document_keeps_duplicates_in_the_run_list():
    runs = [_row("external", SLOT + timedelta(seconds=30)), _row("schedule", SLOT + timedelta(hours=1))]
    data = runs_document(runs, SLOT + timedelta(hours=2), periods=PERIODS)
    assert [r["trigger"] for r in data["runs"]] == ["external", "schedule"]  # 표에는 둘 다 남긴다
    assert data["schedule_summary"]["duplicates"] == 1


# ---------------------------------------------------------------- 실행 기록 복원(backfill)

def _api(run_id, number, started, title="scan", event="workflow_dispatch", conclusion="success"):
    iso = lambda t: t.isoformat().replace("+00:00", "Z")  # noqa: E731
    return {"id": run_id, "run_number": number, "event": event, "status": "completed", "conclusion": conclusion,
            "run_started_at": iso(started), "created_at": iso(started), "updated_at": iso(started + timedelta(minutes=8)),
            "head_sha": "abc1234", "display_title": title}


def _commit(started):
    iso = started.isoformat()
    return (started + timedelta(minutes=6), {"version": 1, "baseline_at": "2026-12-11T07:00:00+00:00",
                                             "updated_at": iso, "nvd_collected_at": iso, "entries": {}})


def _from_actions(runs, existing=(), commits=()):
    return {row["number"]: row for row in backfill.from_actions(runs, list(commits), lambda sha: [CRON],
                                                                list(existing), current_run_id=None)}


def test_backfill_recognizes_external_from_run_name():
    started = SLOT + timedelta(seconds=50)
    rows = _from_actions([_api(1, 10, started, "scan · 외부 예약 2026-12-14T12:17:00Z"),
                          _api(2, 11, started + timedelta(hours=1), "scan · 외부 예약 2026-12-14T13:17:00Z"),
                          _api(3, 12, started + timedelta(hours=2), "scan")],
                         commits=[_commit(started), _commit(started + timedelta(hours=1)),
                                  _commit(started + timedelta(hours=2))])
    assert (rows[10]["trigger"], rows[10]["schedule"], rows[10]["scheduled_for"], rows[10]["delay_seconds"]) == (
        "external", CRON, "2026-12-14T12:17:00+00:00", 50)
    assert (rows[11]["trigger"], rows[11]["scheduled_for"]) == ("external", None)  # cron 슬롯이 아님 → 예정 시각 없음
    assert (rows[12]["trigger"], rows[12]["scheduled_for"]) == ("manual", None)


def test_backfill_does_not_overwrite_external_with_manual():
    started = SLOT + timedelta(seconds=50)
    recorded = {**_row("external", started), "number": 10, "matches": 7,
                "finished_at": (started + timedelta(minutes=8)).isoformat()}
    rows = _from_actions([_api(1, 10, started, "scan")], [recorded])  # 실행 이름을 못 읽어도
    assert (rows[10]["trigger"], rows[10]["scheduled_for"], rows[10]["delay_seconds"], rows[10]["matches"]) == (
        "external", "2026-12-14T12:17:00+00:00", 50, 7)


def test_backfill_upgrades_recorded_manual_row_to_external():
    started = SLOT + timedelta(seconds=50)
    recorded = {**_row("manual", started, None), "number": 10, "finished_at": (started + timedelta(minutes=8)).isoformat()}
    rows = _from_actions([_api(1, 10, started, "scan · 외부 예약 2026-12-14T12:17:00Z")], [recorded])
    assert (rows[10]["trigger"], rows[10]["scheduled_for"], rows[10]["delay_seconds"]) == (
        "external", "2026-12-14T12:17:00+00:00", 50)


def test_backfill_drops_external_dry_runs_and_keeps_schedule_rows():
    started = SLOT + timedelta(seconds=50)
    rows = _from_actions([_api(1, 10, started, "scan · 외부 예약 2026-12-14T12:17:00Z"),     # 커밋 없음 → dry-run
                          _api(2, 11, started + timedelta(minutes=30), "scan", event="schedule")],
                         commits=[_commit(started + timedelta(minutes=30))])
    assert sorted(rows) == [11] and rows[11]["trigger"] == "schedule"
    assert rows[11]["scheduled_for"] == "2026-12-14T12:17:00+00:00"


# ---------------------------------------------------------------- 대시보드 화면

def test_dashboard_labels_external_and_combines_slots():
    js = (ROOT / "site" / "app.js").read_text(encoding="utf-8")
    assert 'external: "외부 예약"' in js
    assert 'const SLOT_TRIGGERS = new Set(["schedule", "external"]);' in js
    body = js[js.index("const bySlot = new Map();"):js.index("if (inside(nextTime))")]
    assert "SLOT_TRIGGERS.has(run.trigger)" in body and "startOf(run) < startOf(current)" in body
    assert "counted.has(run)" in body and "집계 제외" in body


def test_readme_documents_external_dispatch_and_token():
    text = re.sub(r"\s*\n\s*", " ", (ROOT / "README.md").read_text(encoding="utf-8"))
    section = text[text.index("## 운영: 외부 예약 호출"):text.index("## 웹 대시보드")]
    for phrase in ("workflow_dispatch", '"source": "external"', "scheduled_for", "Actions 읽기·쓰기만",
                   "만료일", "스크립트 속성", "env"):
        assert phrase in section, phrase
