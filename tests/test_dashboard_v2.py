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
    assert board["version"] == 2
    assert {a["id"]: a["group"] for a in board["assets"]}["os-01"] == "endpoint"
    assert all(item["asset"]["group"] in ASSET_GROUPS for item in board["items"])
    assert board["feeds"] == {
        "kev_count": 2, "nvd_from": (NOW - timedelta(hours=12)).isoformat(), "nvd_to": NOW.isoformat(),
        "nvd_count": 2, "cache_count": 2,
    }


def test_runs_v2_records_confirmed_count(tmp_path, world, slack):
    assert _run(tmp_path) == 0
    runs = _read(tmp_path, "runs.json")
    assert runs["version"] == 2
    run = runs["runs"][-1]
    board = _read(tmp_path, "dashboard.json")
    assert run["confirmed"] == sum(1 for i in board["items"] if i["status"] == "confirmed") == 2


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


# ---------------------------------------------------------------- 초기값 복원

OLD_CRON = "0 0,6,12,18 * * *"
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


def test_restore_runs_from_actions_and_bot_state():
    runs, commits = _history()
    restored = backfill.restore_runs(runs, commits, lambda sha: backfill.crons_in_workflow(WORKFLOW),
                                     current_run_id=7, before=None, known_numbers=set())
    assert [r["number"] for r in restored] == [1, 3, 4, 5]
    first, failed, scheduled, cancelled = restored
    assert first["trigger"] == "manual" and first["baseline"] is True and first["matches"] == 2
    assert first["confirmed"] == 1 and first["new_matches"] == 2 and first["alerts_sent"] == 0
    assert failed["result"] == "failure" and failed["error"] == "Actions 기록에서 복원: failure"
    assert failed["matches"] is None and failed["collected"] == {"kev": None, "nvd": None, "requeried": None}
    assert scheduled["schedule"] == OLD_CRON and scheduled["scheduled_for"] == "2026-12-12T00:00:00+00:00"
    assert scheduled["delay_seconds"] == 4 * 3600 + 40 * 60
    # 그 실행에서 매칭된 쌍만 센다(CVE-2는 기록에만 남음): 진입점의 matches와 같은 뜻
    assert (scheduled["matches"], scheduled["confirmed"], scheduled["new_matches"], scheduled["alerts_sent"]) == (
        2, 2, 1, 1)
    assert cancelled["result"] == "failure" and cancelled["scheduled_for"] == "2026-12-13T06:00:00+00:00"


def test_restore_only_runs_older_than_existing_and_not_known():
    runs, commits = _history()
    restored = backfill.restore_runs(runs, commits, lambda sha: [OLD_CRON], current_run_id=None,
                                     before=T1, known_numbers={1})
    assert [r["number"] for r in restored] == [3]


def test_merge_prepends_and_recomputes_summary(tmp_path):
    path = tmp_path / "runs.json"
    later = datetime(2026, 12, 14, 3, 30, tzinfo=UTC)
    append_run(path, RunRecord(started_at=later, trigger="schedule", schedule="17 */3 * * *", number=9), now=later)
    runs, commits = _history()
    restored = backfill.restore_runs(runs, commits, lambda sha: [OLD_CRON], current_run_id=7, before=later,
                                     known_numbers={9})
    data = backfill.merge(path, restored, later)
    assert [r["number"] for r in data["runs"]] == [1, 3, 4, 5, 9] and data["version"] == 2
    assert data["schedule_summary"]["schedule"] == "17 */3 * * *"  # 가장 최근 cron 기준
    assert backfill.merge(path, [], later) is None


def test_backfill_cli_does_nothing_without_older_runs(tmp_path, monkeypatch, capsys):
    path = tmp_path / "runs.json"
    append_run(path, RunRecord(started_at=T0, trigger="manual", number=1), now=T0)
    listing = tmp_path / "api.json"
    listing.write_text(json.dumps({"workflow_runs": [_api_run(1, 1, "workflow_dispatch", T0)]}), encoding="utf-8")

    def no_git(*args):
        raise AssertionError("git must not run")

    monkeypatch.setattr(backfill, "_git", no_git)
    before = path.read_text(encoding="utf-8")
    assert backfill.main(["--runs", str(path), "--actions", str(listing), "--fetch"]) == 0
    assert path.read_text(encoding="utf-8") == before and "앞선 실행 없음" in capsys.readouterr().out


def test_backfill_cli_skips_when_only_manual_successes_remain(tmp_path, monkeypatch, capsys):
    path = tmp_path / "runs.json"
    append_run(path, RunRecord(started_at=T1, trigger="manual", number=4), now=T1)
    listing = tmp_path / "api.json"
    listing.write_text(json.dumps({"workflow_runs": [_api_run(2, 2, "workflow_dispatch", T0)]}), encoding="utf-8")
    monkeypatch.setattr(backfill, "_git", lambda *a: (_ for _ in ()).throw(AssertionError("git must not run")))
    assert backfill.main(["--runs", str(path), "--actions", str(listing), "--fetch"]) == 0
    assert "앞선 실행 없음" in capsys.readouterr().out


def test_backfill_cli_restores_with_git(tmp_path, monkeypatch, capsys):
    path = tmp_path / "runs.json"
    late = T2 + timedelta(hours=2)
    append_run(path, RunRecord(started_at=late, trigger="schedule", schedule="17 */3 * * *", number=7), now=late)
    runs, commits = _history()
    listing = tmp_path / "api.json"
    listing.write_text(json.dumps({"workflow_runs": runs}), encoding="utf-8")
    monkeypatch.setattr(backfill, "_git", lambda *a: "false\n")  # 얕은 clone 아님
    monkeypatch.setattr(backfill, "_git_commits", lambda ref: commits)
    monkeypatch.setattr(backfill, "_git_crons", lambda sha: [OLD_CRON])
    assert backfill.main(["--runs", str(path), "--actions", str(listing), "--current-run-id", "99", "--fetch"]) == 0
    data = json.loads(path.read_text(encoding="utf-8"))
    assert [r["number"] for r in data["runs"]] == [1, 3, 4, 5, 7]
    assert "실행 4건" in capsys.readouterr().out


def test_crons_in_workflow_reads_current_scan_yml():
    text = (ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8")
    assert backfill.crons_in_workflow(text) == ["17 */3 * * *"]
    assert backfill.crons_in_workflow("not: [valid") == []


# ---------------------------------------------------------------- 배포 워크플로

def test_scan_workflow_permissions_and_restore_step():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8"))
    assert workflow["permissions"] == {}
    scan, deploy = workflow["jobs"]["scan"], workflow["jobs"]["deploy"]
    assert scan["permissions"] == {"contents": "write", "actions": "read"}
    assert deploy["permissions"] == {"contents": "read", "pages": "write", "id-token": "write"}
    assert deploy["needs"] == "scan" and deploy["continue-on-error"] is True and "dry_run" in deploy["if"]
    names = [s.get("name") for s in scan["steps"]]
    restore = scan["steps"][names.index("Restore earlier runs into runs.json")]
    assert restore["continue-on-error"] is True and "dry_run" in restore["if"]
    assert names.index("Restore earlier runs into runs.json") < names.index("Scan and notify")
    assemble = next(s for s in deploy["steps"] if s.get("name") == "Assemble site")
    assert "rm -rf _site/data/sample" in assemble["run"]
    assert "llm_cache" not in assemble["run"] and "state.json" not in assemble["run"]


@pytest.mark.parametrize("name", ["scan.yml", "redteam.yml"])
def test_actions_are_pinned_to_node24_versions(name):
    text = (ROOT / ".github" / "workflows" / name).read_text(encoding="utf-8")
    minimum = {"checkout": 7, "setup-python": 7, "setup-node": 7, "upload-artifact": 7,
               "upload-pages-artifact": 5, "deploy-pages": 5}
    for action, major in re.findall(r"uses: actions/([a-z-]+)@v(\d+)\.\d+\.\d+", text):
        assert int(major) >= minimum[action], action
    assert not re.search(r"uses: actions/[a-z-]+@v\d+\s*$", text, re.M)  # 주 버전만 쓴 것 없음
