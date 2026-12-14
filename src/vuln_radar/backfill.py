"""runs.json 초기값 채우기: runs.json보다 먼저 있었던 실행(#1~)을 GitHub Actions 실행 목록과 bot-state 기록으로 복원한다.

scan.yml이 실행마다 부르지만, runs.json의 가장 오래된 실행보다 앞선 실행(성공한 수동 실행만 있으면 dry-run일 수 있어
제외)이 Actions 목록에 없으면 git을 건드리지 않고 끝낸다(처음 한 번만 실제로 채운다). 실패해도 스캔에는 영향이 없다
(워크플로 단계가 continue-on-error).

복원하는 값(가능한 범위까지):
- Actions 실행 목록: 실행 번호, 방식(schedule → 예약, workflow_dispatch → 수동), 시작·종료 시각, 결과(conclusion)
- 그 실행 시점의 워크플로 파일(head_sha)의 cron → 예약 시각과 지연
- 그 실행이 만든 bot-state 커밋의 state.json → 매칭 수, 확정 수, 새 매칭, 알림 수, 기준선 여부
- 수집 건수·재알림·메시지 수는 남아 있지 않아 null

dry-run 실행은 runs.json에 기록하지 않는 규칙이라, bot-state 커밋이 없는 성공한 수동 실행은 dry-run으로 보고 뺀다.

    python -m vuln_radar.backfill --runs .bot-state/runs.json --actions runs_api.json \\
        --current-run-id $GITHUB_RUN_ID [--bot-state-ref origin/bot-state] [--fetch]
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from .dashboard import (
    DATA_VERSION,
    RESULT_FAILURE,
    RESULT_SUCCESS,
    RUNS_LIMIT,
    TRIGGER_MANUAL,
    TRIGGER_SCHEDULE,
    _read_json,
    _time,
    _write_json,
    schedule_delay,
    schedule_summary,
)

EVENTS = {"schedule": TRIGGER_SCHEDULE, "workflow_dispatch": TRIGGER_MANUAL}
COMMIT_GRACE = timedelta(minutes=3)  # 실행 종료 시각과 bot-state 커밋 시각의 차이 허용
SOURCE_NOTE = "Actions 기록에서 복원"


def _parse_time(text: str | None) -> datetime | None:
    if not text:
        return None
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)


def crons_in_workflow(text: str) -> list[str]:
    """워크플로 YAML의 on.schedule[].cron 목록."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    on = (data or {}).get(True, (data or {}).get("on")) if isinstance(data, dict) else None
    schedule = on.get("schedule") if isinstance(on, dict) else None
    return [item["cron"] for item in schedule or [] if isinstance(item, dict) and isinstance(item.get("cron"), str)]


def _best_slot(crons: list[str], started: datetime) -> tuple[str | None, datetime | None, int | None]:
    """여러 cron 중 시작 직전 예정 시각이 가장 늦은 것."""
    best = (None, None, None)
    for cron in crons:
        slot, delay = schedule_delay(cron, started)
        if slot is not None and (best[1] is None or slot > best[1]):
            best = (cron, slot, delay)
    return best


def state_counts(state: dict, previous: dict | None) -> dict[str, Any]:
    """실행 한 번의 수치. 진입점과 같은 뜻: matches는 그 실행에서 매칭된 쌍(last_seen이 그 실행 시각인 기록)이다.

    confirmed는 그 쌍 중 기록 수준이 확정인 것(기록은 최고 수준을 남기므로 확정 뒤 확인 필요로 내려간 드문 경우는 확정으로 센다).
    """
    entries = {(c, a): e for c, assets in (state.get("entries") or {}).items() for a, e in assets.items()}
    before = set() if previous is None else {
        (c, a) for c, assets in (previous.get("entries") or {}).items() for a in assets
    }
    updated = state.get("updated_at")
    matched = [e for e in entries.values() if updated and e.get("last_seen") == updated]
    sent = sum(1 for e in entries.values() if e.get("notified_at") and e.get("notified_at") == updated)
    baseline = bool(state.get("baseline_at")) and state.get("baseline_at") == updated
    return {
        "matches": len(matched),
        "confirmed": sum(1 for e in matched if e.get("status") == "confirmed"),
        "new_matches": len(set(entries) - before),
        "alerts": None if baseline else sent,
        "alerts_sent": 0 if baseline else sent,
        "baseline": baseline,
    }


def candidates(actions_runs: Iterable[dict], *, current_run_id: int | None, before: datetime | None,
               known_numbers: set[int]) -> list[dict]:
    """복원할 수 있는 실행(끝났고, 지금 실행이 아니고, runs.json에 없고, runs.json보다 앞선 것). 오래된 순."""
    found = []
    for run in actions_runs:
        started = _parse_time(run.get("run_started_at") or run.get("created_at"))
        if (EVENTS.get(run.get("event")) is None or started is None or run.get("status") != "completed"
                or run.get("id") == current_run_id or run.get("run_number") in known_numbers
                or (before is not None and started >= before)):
            continue
        found.append((started, run))
    return [run for _, run in sorted(found, key=lambda item: item[0])]


def restore_runs(
    actions_runs: Iterable[dict],
    commits: list[tuple[datetime, dict]],
    crons_for: Callable[[str], list[str]],
    *,
    current_run_id: int | None,
    before: datetime | None,
    known_numbers: set[int],
) -> list[dict[str, Any]]:
    """runs.json 한 줄 형식의 복원 목록(오래된 순). ``before``(runs.json 가장 오래된 시작 시각)보다 앞선 실행만."""
    commits = sorted(commits, key=lambda item: item[0])
    restored = []
    for run in candidates(actions_runs, current_run_id=current_run_id, before=before, known_numbers=known_numbers):
        trigger = EVENTS[run["event"]]
        started = _parse_time(run.get("run_started_at") or run.get("created_at"))
        finished = _parse_time(run.get("updated_at"))
        made = [(i, when) for i, (when, _) in enumerate(commits)
                if started <= when <= (finished or started) + COMMIT_GRACE]
        success = run.get("conclusion") == "success"
        if trigger == TRIGGER_MANUAL and success and not made:
            continue  # dry-run(기록을 쓰지 않는 실행)
        cron, slot, delay = (_best_slot(crons_for(run.get("head_sha") or ""), started)
                             if trigger == TRIGGER_SCHEDULE else (None, None, None))
        counts = {"matches": None, "confirmed": None, "new_matches": None, "alerts": None, "alerts_sent": None,
                  "baseline": False}
        if made:
            index = made[-1][0]
            counts = state_counts(commits[index][1], commits[index - 1][1] if index > 0 else None)
        restored.append({
            "number": run.get("run_number"),
            "trigger": trigger,
            "schedule": cron,
            "scheduled_for": _time(slot),
            "delay_seconds": delay,
            "started_at": _time(started),
            "finished_at": _time(finished),
            "collected": {"kev": None, "nvd": None, "requeried": None},
            "matches": counts["matches"],
            "confirmed": counts["confirmed"],
            "new_matches": counts["new_matches"],
            "realerts": None,
            "alerts": counts["alerts"],
            "alerts_sent": counts["alerts_sent"],
            "messages_sent": None,
            "baseline": counts["baseline"],
            "result": RESULT_SUCCESS if success else RESULT_FAILURE,
            "error": None if success else f"{SOURCE_NOTE}: {run.get('conclusion') or '알 수 없음'}",
        })
    return restored


def merge(path: Path, restored: list[dict], now: datetime) -> dict | None:
    """복원 목록을 runs.json 앞에 붙인다. 붙일 것이 없으면 None(파일을 건드리지 않는다)."""
    if not restored:
        return None
    previous = _read_json(path)
    runs = previous.get("runs", []) if isinstance(previous, dict) else []
    runs = (restored + [run for run in runs if isinstance(run, dict)])[-RUNS_LIMIT:]
    data = {"version": DATA_VERSION, "generated_at": _time(now), "schedule_summary": schedule_summary(runs, now),
            "runs": runs}
    _write_json(data, path)
    return data


def _git(*args: str) -> str:
    return subprocess.run(["git", *args], capture_output=True, text=True, encoding="utf-8", check=True).stdout


def _git_commits(ref: str) -> list[tuple[datetime, dict]]:
    commits = []
    for line in _git("log", "--format=%H %cI", ref).splitlines():
        sha, when = line.split()
        try:
            state = json.loads(_git("show", f"{sha}:state.json"))
        except (subprocess.CalledProcessError, ValueError):
            continue
        commits.append((_parse_time(when), state))
    return commits


def _git_crons(sha: str) -> list[str]:
    if not re.fullmatch(r"[0-9a-f]{7,40}", sha):
        return []
    try:
        return crons_in_workflow(_git("show", f"{sha}:.github/workflows/scan.yml"))
    except subprocess.CalledProcessError:
        return []


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=Path, required=True, help="runs.json 경로(bot-state)")
    parser.add_argument("--actions", type=Path, required=True, help="GET .../actions/workflows/scan.yml/runs 응답 JSON")
    parser.add_argument("--current-run-id", type=int, default=None)
    parser.add_argument("--bot-state-ref", default="origin/bot-state")
    parser.add_argument("--fetch", action="store_true", help="복원할 실행이 있으면 git 기록 전체를 받는다(얕은 clone)")
    args = parser.parse_args(argv)

    data = _read_json(args.runs)
    existing = [r for r in (data.get("runs", []) if isinstance(data, dict) else []) if isinstance(r, dict)]
    known = {r["number"] for r in existing if isinstance(r.get("number"), int)}
    starts = [_parse_time(r.get("started_at")) for r in existing if r.get("started_at")]
    before = min(starts) if starts else None
    listing = json.loads(args.actions.read_text(encoding="utf-8"))
    listed = [r for r in listing.get("workflow_runs", []) if isinstance(r, dict)]
    found = candidates(listed, current_run_id=args.current_run_id, before=before, known_numbers=known)
    # 성공한 수동 실행만 남았으면 dry-run일 수 있는 것뿐이다. 매번 기록 전체를 받지 않도록 여기서 끝낸다
    # (처음 복원 뒤 runs.json 맨 앞보다 오래된 것은 기준선 전 dry-run뿐이다).
    if not [run for run in found if not (EVENTS[run["event"]] == TRIGGER_MANUAL and run.get("conclusion") == "success")]:
        print("[복원] runs.json보다 앞선 실행 없음")
        return 0
    if args.fetch and _git("rev-parse", "--is-shallow-repository").strip() == "true":
        _git("fetch", "--quiet", "--unshallow", "origin",
             "+refs/heads/main:refs/remotes/origin/main", "+refs/heads/bot-state:refs/remotes/origin/bot-state")
    restored = restore_runs(listed, _git_commits(args.bot_state_ref), _git_crons,
                            current_run_id=args.current_run_id, before=before, known_numbers=known)
    result = merge(args.runs, restored, datetime.now(UTC))
    if result is None:
        print("[복원] runs.json보다 앞선 실행 없음")
    else:
        numbers = ", ".join(f"#{r['number']}" for r in restored)
        print(f"[복원] Actions 기록에서 실행 {len(restored)}건을 runs.json 앞에 붙임({numbers})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
