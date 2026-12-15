"""대시보드 데이터 version 2(추가 필드)와 runs.json 초기값 복원(backfill), 배포 워크플로 검사."""

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml

from vuln_radar import backfill, pipeline
from vuln_radar.dashboard import RunRecord, append_run, schedule_summary
from vuln_radar.matcher import load_assets
from vuln_radar.models import ASSET_GROUPS, Asset

from test_pipeline import NOW, slack, world  # noqa: F401  (fixture 재사용)

ROOT = Path(__file__).resolve().parents[1]


def _read(tmp_path, name):
    return json.loads((tmp_path / "state" / name).read_text(encoding="utf-8"))


def _run(tmp_path, when=NOW, **kwargs):
    return pipeline.run(state_path=tmp_path / "state" / "state.json", now=when, environ={}, out=lambda s: None,
                        **kwargs)


# ---------------------------------------------------------------- 추가 필드

def test_assets_have_valid_groups():
    assets = load_assets(ROOT / "assets.yaml")
    assert {a.group for a in assets} == set(ASSET_GROUPS)
    assert {a.id for a in assets if a.group == "network"} == {"fw-01", "nas-01"}
    with pytest.raises(ValueError):
        Asset(id="x", vendor="v", product="p", version="1", group="cloud")


def test_dashboard_v2_has_groups_and_feeds(tmp_path, world, slack):
    assert _run(tmp_path) == 0
    board = _read(tmp_path, "dashboard.json")
    assert board["version"] == 3
    assert {a["id"]: a["group"] for a in board["assets"]}["os-01"] == "endpoint"
    assert all(item["asset"]["group"] in ASSET_GROUPS for item in board["items"])
    assert board["feeds"] == {
        "kev_count": 2, "nvd_from": (NOW - timedelta(hours=12)).isoformat(), "nvd_to": NOW.isoformat(),
        "nvd_count": 2, "cache_count": 2,
    }


def test_runs_v3_records_cumulative_counts(tmp_path, world, slack):
    assert _run(tmp_path) == 0
    runs = _read(tmp_path, "runs.json")
    assert runs["version"] == 3 and _read(tmp_path, "dashboard.json")["version"] == 3
    run = runs["runs"][-1]
    state = _read(tmp_path, "state.json")
    entries = [e for assets in state["entries"].values() for e in assets.values()]
    assert run["records"] == len(entries) == 4
    assert run["records_confirmed"] == sum(e["status"] == "confirmed" for e in entries) == 2
    assert run["confirmed"] == 2 and run["matches"] == 4


def test_schedule_summary_lists_recent_slots_and_next_slot():
    def run(at):
        return RunRecord(started_at=at, trigger="schedule", schedule="17 */3 * * *").to_dict()

    start = datetime(2026, 11, 1, 0, 20, tzinfo=UTC)
    now = datetime(2026, 12, 14, 13, 0, tzinfo=UTC)
    summary = schedule_summary([run(start), run(now - timedelta(minutes=30))], now)
    # 최근 30일(11/14 13:00 이후) 3시간 간격 = 240개(상한), 가장 최근은 12:17
    assert len(summary["slots"]) == 240 and summary["slots"][-1] == "2026-12-14T12:17:00+00:00"
    assert summary["slots"][0] == "2026-11-14T15:17:00+00:00"
    assert summary["next_slot"] == "2026-12-14T15:17:00+00:00"
    assert summary["expected"] > 240  # 누락 계산은 첫 예약부터 전체


def test_schedule_summary_next_slot_when_now_is_exactly_on_slot():
    at = datetime(2026, 12, 14, 12, 17, tzinfo=UTC)
    summary = schedule_summary([RunRecord(started_at=at, trigger="schedule", schedule="17 */3 * * *").to_dict()], at)
    assert summary["slots"] == ["2026-12-14T12:17:00+00:00"] and summary["next_slot"] == "2026-12-14T15:17:00+00:00"


# ---------------------------------------------------------------- 시기별 cron(실제 운영 기록과 같은 상황)

OLD_CRON = "0 0,6,12,18 * * *"
NEW_CRON = "17 */3 * * *"
PERIODS = [{"crons": [OLD_CRON], "since": "2026-12-11T06:11:08+00:00"},   # 8f2af3d
           {"crons": [NEW_CRON], "since": "2026-12-14T00:43:32+00:00"}]   # 43aab6d


def _record(number, trigger, started, schedule=None):
    at = datetime.fromisoformat(started)
    return RunRecord(started_at=at, trigger=trigger, number=number, schedule=schedule).to_dict()


def _real_runs():
    return [
        _record(1, "manual", "2026-12-11T07:00:46+00:00"),
        _record(3, "manual", "2026-12-11T07:13:07+00:00"),
        _record(4, "schedule", "2026-12-12T04:44:14+00:00", OLD_CRON),
        _record(5, "schedule", "2026-12-12T21:14:29+00:00", OLD_CRON),
        _record(6, "schedule", "2026-12-13T10:42:01+00:00", OLD_CRON),
        _record(7, "manual", "2026-12-14T00:47:35+00:00"),   # 수동: 예약으로 세면 안 된다
    ]


def test_schedule_summary_by_cron_period_matches_operations():
    now = datetime(2026, 12, 14, 2, 41, tzinfo=UTC)
    summary = schedule_summary(_real_runs(), now, PERIODS)
    # 예정: cron이 main에 들어간 12/11 15:11 KST 이후 첫 슬롯 12/11 21:00 KST(12:00Z) ~ 12/14 09:00 KST(이전 cron
    # 11회), 12/14 09:43 KST 이후 새 cron은 아직 없음(12:17 KST 전)
    # 실행이 없는 8개 중 12/14 09:00 KST(00:00Z)는 2시간 41분 지나 아직 대기, 나머지 7개는 6시간이 지나 누락
    assert summary["expected"] == 11 and summary["observed"] == 3
    assert summary["pending"] == 1 and summary["missed"] == 7
    assert summary["pending_slots"] == ["2026-12-14T00:00:00+00:00"]
    assert summary["since"] == "2026-12-11T12:00:00+00:00"  # 집계 시작(12/11 21:00 KST)
    assert summary["average_delay_seconds"] == round((17054 + 11669 + 16921) / 3)  # 4시간 13분
    assert summary["max_delay_seconds"] == 17054
    assert summary["next_slot"] == "2026-12-14T03:17:00+00:00"  # 12:17 KST
    assert summary["schedule"] == NEW_CRON and summary["periods"] == PERIODS
    assert summary["missed_slots"][-1] == "2026-12-13T18:00:00+00:00"

    later = schedule_summary(_real_runs() + [_record(8, "schedule", "2026-12-14T03:40:00+00:00", NEW_CRON)],
                             datetime(2026, 12, 14, 4, 0, tzinfo=UTC), PERIODS)
    assert (later["expected"], later["observed"], later["pending"], later["missed"]) == (12, 4, 1, 7)
    six_hours = schedule_summary(_real_runs(), datetime(2026, 12, 14, 6, 0, tzinfo=UTC), PERIODS)
    # 6시간이 되는 순간 누락으로 바뀐다. 새 cron의 03:17Z는 2시간 43분이라 대기
    assert six_hours["missed_slots"][-1] == "2026-12-14T00:00:00+00:00" and six_hours["missed"] == 8
    assert six_hours["pending_slots"] == ["2026-12-14T03:17:00+00:00"]
    assert later["next_slot"] == "2026-12-14T06:17:00+00:00"


def test_schedule_summary_counts_all_slots_missed_before_any_scheduled_run():
    summary = schedule_summary([_record(1, "manual", "2026-12-11T07:00:46+00:00")],
                               datetime(2026, 12, 12, 1, 0, tzinfo=UTC), PERIODS[:1])
    # 예약 실행이 한 번도 없어도 cron이 들어간 뒤의 예정 시각은 센다: 12:00Z·18:00Z는 누락, 00:00Z는 1시간이라 대기
    assert (summary["expected"], summary["observed"], summary["pending"], summary["missed"]) == (3, 0, 1, 2)
    assert summary["average_delay_seconds"] is None and summary["next_slot"] == "2026-12-12T06:00:00+00:00"


def test_unknown_runs_are_left_out_of_schedule_statistics():
    unknown = {**_record(None, "manual", "2026-12-13T12:30:00+00:00"), "trigger": "unknown"}
    with_unknown = schedule_summary(_real_runs() + [unknown], datetime(2026, 12, 14, 2, 41, tzinfo=UTC), PERIODS)
    assert with_unknown == schedule_summary(_real_runs(), datetime(2026, 12, 14, 2, 41, tzinfo=UTC), PERIODS)


def test_append_run_keeps_periods_and_history(tmp_path):
    path = tmp_path / "runs.json"
    path.write_text(json.dumps({"version": 3, "history": {"source": "actions_api", "rebuilt_at": "x"},
                                "schedule_periods": PERIODS, "runs": _real_runs()}), encoding="utf-8")
    at = datetime(2026, 12, 14, 3, 40, tzinfo=UTC)
    data = append_run(path, RunRecord(started_at=at, trigger="schedule", schedule=NEW_CRON, number=8), now=at)
    assert data["schedule_periods"] == PERIODS and data["history"]["source"] == "actions_api"
    assert data["schedule_summary"]["observed"] == 4 and [r["number"] for r in data["runs"]][-1] == 8


def test_periods_from_history_and_current_repo():
    t = datetime(2026, 12, 11, tzinfo=UTC)
    history = [(t, [OLD_CRON]), (t + timedelta(hours=1), [OLD_CRON]), (t + timedelta(days=3), [NEW_CRON]),
               (t + timedelta(days=4), [])]
    assert backfill.periods_from_history(history) == [
        {"crons": [OLD_CRON], "since": t.isoformat()}, {"crons": [NEW_CRON], "since": (t + timedelta(days=3)).isoformat()}]
    try:
        shallow = backfill._git("rev-parse", "--is-shallow-repository").strip() == "true"
        periods = backfill._git_periods("HEAD")
    except Exception:  # git이 없는 환경
        pytest.skip("git 기록 없음")
    if shallow:
        pytest.skip("얕은 clone")
    assert [p["crons"] for p in periods] == [[OLD_CRON], [NEW_CRON]]
    assert periods[1]["since"] == "2026-12-14T00:43:32+00:00"  # 43aab6d 커밋 시각(09:43 KST)


# ---------------------------------------------------------------- 실행 목록 다시 만들기

WORKFLOW = f"on:\n  schedule:\n    - cron: \"{OLD_CRON}\"\n  workflow_dispatch:\n"


def _api_run(run_id, number, event, started, minutes=10, conclusion="success", status="completed", sha="abc1234"):
    finished = started + timedelta(minutes=minutes)
    return {"id": run_id, "run_number": number, "event": event, "status": status, "conclusion": conclusion,
            "run_started_at": started.isoformat().replace("+00:00", "Z"),
            "created_at": started.isoformat().replace("+00:00", "Z"),
            "updated_at": finished.isoformat().replace("+00:00", "Z"), "head_sha": sha}


def _state(at, entries, baseline_at):
    iso = at.isoformat()
    return {"version": 1, "baseline_at": baseline_at.isoformat(), "updated_at": iso, "nvd_collected_at": iso,
            "entries": entries}


T0 = datetime(2026, 12, 11, 7, 0, tzinfo=UTC)
T1 = datetime(2026, 12, 12, 4, 40, tzinfo=UTC)
T2 = datetime(2026, 12, 13, 10, 40, tzinfo=UTC)


def _history():
    def entry(at, status, notified=None):
        return {"first_seen": at.isoformat(), "last_seen": at.isoformat(), "notified_at": notified,
                "priority": "urgent", "status": status}

    s0 = _state(T0, {"CVE-1": {"a": entry(T0, "confirmed")}, "CVE-2": {"b": entry(T0, "review")}}, T0)
    seen = {**entry(T0, "confirmed"), "last_seen": T1.isoformat()}  # CVE-1은 두 번째 실행에도 매칭, CVE-2는 아님
    s1 = _state(T1, {"CVE-1": {"a": seen}, "CVE-2": s0["entries"]["CVE-2"],
                     "CVE-3": {"a": entry(T1, "confirmed", T1.isoformat())}}, T0)
    commits = [(T0 + timedelta(minutes=6), s0), (T1 + timedelta(minutes=4), s1)]
    runs = [
        _api_run(1, 1, "workflow_dispatch", T0),                                   # 기준선
        _api_run(2, 2, "workflow_dispatch", T0 + timedelta(hours=1)),              # dry-run(커밋 없음) → 뺌
        _api_run(3, 3, "workflow_dispatch", T0 + timedelta(hours=2), conclusion="failure"),
        _api_run(4, 4, "schedule", T1),                                            # 00:00 예정, 4시간 40분 지연
        _api_run(5, 5, "schedule", T2, conclusion="cancelled"),
        _api_run(6, 6, "schedule", T2 + timedelta(hours=1), status="in_progress"),  # 끝나지 않음 → 뺌
        _api_run(7, 7, "schedule", T2 + timedelta(hours=2)),                       # 지금 실행 → 뺌
        _api_run(8, 8, "push", T2),                                                # 다른 이벤트 → 뺌
    ]
    return runs, commits


def _by_number(rows):
    return {row["number"]: row for row in rows}


def test_from_actions_uses_event_for_trigger_and_bot_state_for_counts():
    runs, commits = _history()
    rows = backfill.from_actions(runs, commits, lambda sha: backfill.crons_in_workflow(WORKFLOW), [],
                                 current_run_id=7)
    assert sorted(_by_number(rows)) == [1, 3, 4, 5]
    first, failed, scheduled, cancelled = (_by_number(rows)[n] for n in (1, 3, 4, 5))
    assert first["trigger"] == "manual" and first["baseline"] is True and first["matches"] == 2
    assert first["confirmed"] == 1 and first["new_matches"] == 2 and first["alerts_sent"] == 0
    assert (first["records"], first["records_confirmed"]) == (2, 1)
    assert failed["result"] == "failure" and failed["error"] == "Actions 기록에서 복원: failure"
    assert failed["matches"] is None and failed["collected"] == {"kev": None, "nvd": None, "requeried": None}
    assert scheduled["schedule"] == OLD_CRON and scheduled["scheduled_for"] == "2026-12-12T00:00:00+00:00"
    assert scheduled["delay_seconds"] == 4 * 3600 + 40 * 60
    # matches는 그 실행에서 매칭된 쌍(진입점과 같은 뜻), records는 누적 기록 수
    assert (scheduled["matches"], scheduled["confirmed"], scheduled["records"], scheduled["records_confirmed"]) == (
        2, 2, 3, 2)
    assert (scheduled["new_matches"], scheduled["alerts_sent"]) == (1, 1)
    assert cancelled["result"] == "failure" and cancelled["scheduled_for"] == "2026-12-13T06:00:00+00:00"


def test_from_actions_keeps_recorded_rows_but_trusts_api_event():
    runs, commits = _history()
    wrong = {**_record(4, "schedule", T1.isoformat(), OLD_CRON), "matches": 99,   # 진입점이 쓴 줄(수치 유지)
             "finished_at": (T1 + timedelta(minutes=5)).isoformat()}
    guessed = {**_record(1, "schedule", T0.isoformat(), OLD_CRON)}                # 잘못 짐작한 방식 → 수동
    unknown = {**_record(None, "manual", (T1 + timedelta(hours=3)).isoformat()), "trigger": "unknown"}
    old_unknown = {**_record(None, "manual", (T0 - timedelta(days=30)).isoformat()), "trigger": "unknown"}
    local = _record(None, "local", (T2 - timedelta(hours=5)).isoformat())
    rows = backfill.from_actions(runs, commits, lambda sha: [OLD_CRON], [wrong, guessed, unknown, old_unknown, local],
                                 current_run_id=7)
    numbered = _by_number([r for r in rows if r["number"] is not None])
    assert numbered[4]["matches"] == 99 and numbered[4]["trigger"] == "schedule" and numbered[4]["records"] == 3
    assert numbered[1]["trigger"] == "manual" and numbered[1]["scheduled_for"] is None
    assert numbered[1]["delay_seconds"] is None and numbered[1]["schedule"] is None
    others = [r["trigger"] for r in rows if r["number"] is None]
    assert sorted(others) == ["local", "unknown"]  # API 기간 안의 "알 수 없음"은 빠지고 그보다 오래된 것은 남음


def test_from_bot_state_marks_unknown_and_keeps_recorded_rows():
    _, commits = _history()
    recorded = _record(4, "schedule", T1.isoformat(), OLD_CRON)
    recorded["finished_at"] = (T1 + timedelta(minutes=5)).isoformat()
    rows = backfill.from_bot_state(commits, [recorded])
    assert len(rows) == 2
    unknown = next(r for r in rows if r["trigger"] == "unknown")
    assert unknown["number"] is None and unknown["scheduled_for"] is None and unknown["delay_seconds"] is None
    assert unknown["started_at"] == T0.isoformat() and unknown["records"] == 2
    kept = next(r for r in rows if r["number"] == 4)
    assert kept["records"] == 3 and kept["trigger"] == "schedule"
    summary = schedule_summary(rows, T2, PERIODS)
    assert summary["observed"] == 1  # 알 수 없음은 예약으로 세지 않는다


def _cli(tmp_path, monkeypatch, actions):
    runs, commits = _history()
    calls = []
    monkeypatch.setattr(backfill, "_fetch_full", lambda branch: calls.append(branch))
    monkeypatch.setattr(backfill, "_git_commits", lambda ref: commits)
    monkeypatch.setattr(backfill, "_git_crons", lambda sha: [OLD_CRON])
    monkeypatch.setattr(backfill, "_git_periods", lambda ref: PERIODS)
    listing = tmp_path / "api.json"
    if actions:
        listing.write_text(json.dumps({"workflow_runs": runs}), encoding="utf-8")
    elif listing.exists():
        listing.unlink()
    path = tmp_path / "runs.json"
    assert backfill.main(["--runs", str(path), "--actions", str(listing), "--current-run-id", "7", "--fetch"]) == 0
    return json.loads(path.read_text(encoding="utf-8")), calls


def test_cli_rebuilds_old_runs_json_once_from_api(tmp_path, monkeypatch):
    path = tmp_path / "runs.json"
    late = T2 + timedelta(hours=3)
    append_run(path, RunRecord(started_at=late, trigger="schedule", schedule=NEW_CRON, number=9), now=late)
    old = json.loads(path.read_text(encoding="utf-8"))
    old.update(version=1, history=None)  # 이전 형식(12:17 실행이 쓴 runs.json)
    path.write_text(json.dumps(old), encoding="utf-8")

    data, calls = _cli(tmp_path, monkeypatch, actions=True)
    assert data["version"] == 3 and data["history"]["source"] == "actions_api" and calls == ["main", "bot-state"]
    assert [r["number"] for r in data["runs"]] == [1, 3, 4, 5, 9] and data["schedule_periods"] == PERIODS

    data["runs"][0]["matches"] = 12345  # 다시 만들지 않는다(이미 API로 만듦)
    path.write_text(json.dumps(data), encoding="utf-8")
    again, calls = _cli(tmp_path, monkeypatch, actions=True)
    assert again["runs"][0]["matches"] == 12345 and calls == ["main"]


def test_cli_falls_back_to_bot_state_then_retries_api(tmp_path, monkeypatch, capsys):
    data, _ = _cli(tmp_path, monkeypatch, actions=False)
    assert data["history"]["source"] == "bot_state"
    assert [r["trigger"] for r in data["runs"]] == ["unknown", "unknown"]
    assert data["schedule_summary"]["observed"] == 0 and data["schedule_summary"]["average_delay_seconds"] is None
    assert "다음 실행에서 다시 시도" in capsys.readouterr().out

    data, _ = _cli(tmp_path, monkeypatch, actions=False)  # 여전히 API 없음: 그대로
    assert data["history"]["source"] == "bot_state" and len(data["runs"]) == 2
    data, _ = _cli(tmp_path, monkeypatch, actions=True)   # API가 되면 다시 만든다
    assert data["history"]["source"] == "actions_api"
    assert [r["trigger"] for r in data["runs"]] == ["manual", "manual", "schedule", "schedule"]


def test_crons_in_workflow_reads_current_scan_yml():
    text = (ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8")
    assert backfill.crons_in_workflow(text) == [NEW_CRON]
    assert backfill.crons_in_workflow("not: [valid") == []


# ---------------------------------------------------------------- 배포 워크플로

def test_scan_workflow_permissions_and_restore_step():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8"))
    assert workflow["permissions"] == {}
    scan, deploy = workflow["jobs"]["scan"], workflow["jobs"]["deploy"]
    assert scan["permissions"] == {"contents": "write", "actions": "read"}
    assert deploy["permissions"] == {"contents": "read", "pages": "write", "id-token": "write"}
    assert deploy["needs"] == "scan" and "continue-on-error" not in deploy and "dry_run" in deploy["if"]
    assert deploy["if"] == "${{ !inputs.dry_run && (vars.PUBLISH_MODE || 'pages') == 'pages' }}"
    names = [s.get("name") for s in scan["steps"]]
    history = scan["steps"][names.index("Update run history")]
    assert history["continue-on-error"] is True and "dry_run" in history["if"]
    assert history["env"]["GH_TOKEN"] == "${{ github.token }}" and "actions/workflows/scan.yml/runs" in history["run"]
    assert names.index("Update run history") < names.index("Scan and notify")
    assert all("GH_TOKEN" not in (s.get("env") or {}) for s in scan["steps"] if s is not history)
    assert "actions" not in deploy["permissions"]
    assemble = next(s for s in deploy["steps"] if s.get("name") == "Assemble site")
    script = (ROOT / "scripts" / "assemble_site.sh").read_text(encoding="utf-8")
    assert assemble["run"] == "bash scripts/assemble_site.sh" and "rm -rf _site/data/sample" in script
    assert "llm_cache" not in script and "state.json" not in script


def test_deploy_retries_once_and_a_second_failure_stays_red():
    """deploy-pages 일시 오류(아티팩트를 못 찾음, #14·#19)는 30초 뒤 한 번만 다시 한다. 다시 실패하면 job이 실패한다."""
    deploy = yaml.safe_load((ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8"))["jobs"]["deploy"]
    steps = deploy["steps"]
    first = next(s for s in steps if s.get("id") == "deployment")
    retry = next(s for s in steps if s.get("id") == "deployment_retry")
    wait = next(s for s in steps if s.get("name") == "Wait before retrying deploy")
    assert first["continue-on-error"] is True and "continue-on-error" not in retry  # 두 번째 실패는 빨간색
    assert first["uses"] == retry["uses"] and retry["uses"].startswith("actions/deploy-pages@")
    condition = "${{ steps.deployment.outcome == 'failure' }}"
    assert wait["if"] == retry["if"] == condition and "sleep 30" in wait["run"]
    assert steps.index(first) < steps.index(wait) < steps.index(retry) == len(steps) - 1
    assert sum(1 for s in steps if "deploy-pages" in str(s.get("uses"))) == 2  # 다시 하기는 한 번뿐
    assert "steps.deployment_retry.outputs.page_url" in deploy["environment"]["url"]


@pytest.mark.parametrize("name", ["scan.yml", "redteam.yml"])
def test_actions_are_pinned_to_node24_versions(name):
    text = (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
    minimum = {"checkout": 7, "setup-python": 7, "setup-node": 7, "upload-artifact": 7,
               "upload-pages-artifact": 5, "deploy-pages": 5}
    for action, major in re.findall(r"uses: actions/([a-z-]+)@v(\d+)\.\d+\.\d+", text):
        assert int(major) >= minimum[action], action
    assert not re.search(r"uses: actions/[a-z-]+@v\d+\s*$", text, re.M)  # 주 버전만 쓴 것 없음


# ---------------------------------------------------------------- 누락 판정 유예 시간(config.yaml)


def test_missed_grace_hours_from_config(tmp_path):
    from vuln_radar.dashboard import DEFAULT_MISSED_GRACE_HOURS, load_missed_grace_hours

    assert load_missed_grace_hours(ROOT / "config.yaml") == DEFAULT_MISSED_GRACE_HOURS == 6
    path = tmp_path / "config.yaml"
    path.write_text("priority: {}\n", encoding="utf-8")
    assert load_missed_grace_hours(path) == 6  # 절이 없으면 기본값
    path.write_text("schedule:\n  missed_grace_hours: 12\n", encoding="utf-8")
    assert load_missed_grace_hours(path) == 12
    for bad in ("-1", "49", "1.5", "true", "'6'"):
        path.write_text(f"schedule:\n  missed_grace_hours: {bad}\n", encoding="utf-8")
        with pytest.raises(ValueError):
            load_missed_grace_hours(path)
    path.write_text("schedule:\n  missed_grace_hours: 6\n  other: 1\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_missed_grace_hours(path)


def test_pipeline_and_backfill_use_configured_grace(tmp_path, monkeypatch):
    at = datetime(2026, 12, 14, 4, 0, tzinfo=UTC)
    path = tmp_path / "runs.json"
    append_run(path, RunRecord(started_at=at, trigger="manual", number=1), now=at, grace_hours=1)
    # Actions 목록으로 이미 만든 기록(다시 만들지 않음)이라 backfill은 git을 읽지 않고 요약만 다시 계산한다
    history = {"source": "actions_api", "rebuilt_at": "2026-12-14T03:00:00+00:00"}
    path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), "schedule_periods": PERIODS,
                                "history": history}), encoding="utf-8")
    data = append_run(path, RunRecord(started_at=at, trigger="manual", number=2), now=at, grace_hours=1)
    # 유예 1시간: 00:00Z(4시간 전)도 누락, 03:17Z(43분 전)만 대기
    assert data["schedule_summary"]["grace_hours"] == 1
    assert data["schedule_summary"]["pending_slots"] == ["2026-12-14T03:17:00+00:00"]

    config = tmp_path / "config.yaml"
    config.write_text("schedule:\n  missed_grace_hours: 0\n", encoding="utf-8")
    monkeypatch.setattr(backfill, "_git_periods", lambda ref: PERIODS)
    monkeypatch.setattr(backfill, "_git_commits", lambda ref: pytest.fail("다시 만들 필요가 없는데 git을 읽음"))
    assert backfill.main(["--runs", str(path), "--config", str(config)]) == 0
    summary = json.loads(path.read_text(encoding="utf-8"))["schedule_summary"]
    assert summary["grace_hours"] == 0 and summary["pending"] == 0
