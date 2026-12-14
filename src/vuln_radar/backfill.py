"""runs.json 실행 목록 정리: Actions 실행 목록으로 한 번 다시 만들고, 시기별 cron을 매번 갱신한다.

scan.yml이 스캔 직전에 부른다(실패해도 스캔은 계속). 하는 일:

1. 시기별 cron(schedule_periods): main의 .github/workflows/scan.yml 변경 이력에서 cron이 바뀐 커밋 시각을 경계로
   [{crons, since}]를 만든다. 매 실행 갱신한다(git을 읽지 못하면 이전 값 유지). 경계는 커밋 시각이다(push 시각은
   git에 없다).
2. 실행 목록(history.source가 actions_api가 아니면 다시 만든다. 예: 이전 형식, 처음 배포, 이전에 API를 못 쓴 경우):
   - Actions API(GET .../actions/workflows/scan.yml/runs)의 run_number, event, run_started_at이 기준이다.
     event로 예약(schedule)과 수동(workflow_dispatch)을 나눈다. workflow_dispatch 중 실행 이름(display_title, scan.yml
     run-name)이 "외부 예약 <예정 시각>"이면 외부 예약(external)으로 보고, 예정 시각을 진입점과 같은 검사
     (dashboard.check_scheduled_for)로 확인해 지연을 계산한다. runs.json에 이미 있는 실행(같은 번호)은 내용을 두고
     방식만 API 값으로 맞추되, 외부 예약으로 기록된 줄은 수동으로 덮어쓰지 않는다. 없는 실행은 그 실행이 만든 bot-state 커밋의 state.json으로 수치를 채운다.
     기록을 남기지 않은 성공한 수동 실행은 dry-run으로 보고 뺀다. 수집 건수·재알림·메시지 수는 남아 있지 않아 null.
   - API를 못 쓰면 bot-state 커밋마다 한 줄을 만들되 예약/수동을 알 수 없으므로 trigger를 unknown으로 두고
     번호·예정 시각·지연을 비운다(지연 통계에서 빠진다). 다음 실행에서 API로 다시 만든다.

    python -m vuln_radar.backfill --runs .bot-state/runs.json --actions runs_api.json \\
        --current-run-id $GITHUB_RUN_ID [--bot-state-ref origin/bot-state] [--main-ref origin/main] [--fetch]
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
    DEFAULT_MISSED_GRACE_HOURS,
    RESULT_FAILURE,
    RESULT_SUCCESS,
    TRIGGER_EXTERNAL,
    TRIGGER_MANUAL,
    TRIGGER_SCHEDULE,
    TRIGGER_UNKNOWN,
    _read_json,
    _time,
    _write_json,
    check_scheduled_for,
    load_missed_grace_hours,
    runs_document,
    schedule_delay,
)

EVENTS = {"schedule": TRIGGER_SCHEDULE, "workflow_dispatch": TRIGGER_MANUAL}
# scan.yml run-name이 외부 예약에 붙이는 표시(예: "scan · 외부 예약 2026-12-14T12:17:00Z")
EXTERNAL_TITLE = re.compile(r"외부 예약(?: (\S{1,32}))?")
COMMIT_GRACE = timedelta(minutes=3)  # 실행 종료 시각과 bot-state 커밋 시각의 차이 허용
SOURCE_NOTE = "Actions 기록에서 복원"
SOURCE_API = "actions_api"
SOURCE_BOT_STATE = "bot_state"
WORKFLOW_PATH = ".github/workflows/scan.yml"
FULL_DEPTH = "2147483647"
CONFIG_PATH = Path(__file__).resolve().parents[2] / "config.yaml"

Commit = tuple[datetime, dict]


def _parse_time(text: str | None) -> datetime | None:
    if not text:
        return None
    return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)


# ---------------------------------------------------------------- 시기별 cron

def crons_in_workflow(text: str) -> list[str]:
    """워크플로 YAML의 on.schedule[].cron 목록."""
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError:
        return []
    on = (data or {}).get(True, (data or {}).get("on")) if isinstance(data, dict) else None
    schedule = on.get("schedule") if isinstance(on, dict) else None
    return [item["cron"] for item in schedule or [] if isinstance(item, dict) and isinstance(item.get("cron"), str)]


def periods_from_history(history: Iterable[tuple[datetime, list[str]]]) -> list[dict[str, Any]]:
    """(커밋 시각, 그 시점 cron 목록) 오래된 순 → cron이 바뀐 시각마다 한 시기."""
    periods: list[dict[str, Any]] = []
    for when, crons in history:
        if crons and (not periods or periods[-1]["crons"] != crons):
            periods.append({"crons": crons, "since": _time(when)})
    return periods


# ---------------------------------------------------------------- 실행 한 줄

def state_counts(state: dict, previous: dict | None) -> dict[str, Any]:
    """bot-state 커밋 하나(실행 한 번)의 수치. 진입점과 같은 뜻이다.

    matches·confirmed: 그 실행에서 매칭된 쌍(last_seen이 그 실행 시각인 기록). 기록은 최고 수준을 남기므로 확정 뒤
    확인 필요로 내려간 드문 경우는 확정으로 센다. records·records_confirmed: 그 시점 기록 전체(누적).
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
        "records": len(entries),
        "records_confirmed": sum(1 for e in entries.values() if e.get("status") == "confirmed"),
        "new_matches": len(set(entries) - before),
        "alerts": None if baseline else sent,
        "alerts_sent": 0 if baseline else sent,
        "baseline": baseline,
    }


def _empty_counts() -> dict[str, Any]:
    return {"matches": None, "confirmed": None, "records": None, "records_confirmed": None, "new_matches": None,
            "alerts": None, "alerts_sent": None, "baseline": False}


def _row(*, number, trigger, schedule, slot, delay, started, finished, counts, result, error) -> dict[str, Any]:
    return {
        "number": number, "trigger": trigger, "schedule": schedule, "scheduled_for": _time(slot),
        "delay_seconds": delay, "started_at": _time(started), "finished_at": _time(finished),
        "collected": {"kev": None, "nvd": None, "requeried": None},
        "matches": counts["matches"], "confirmed": counts["confirmed"], "records": counts["records"],
        "records_confirmed": counts["records_confirmed"], "new_matches": counts["new_matches"], "realerts": None,
        "alerts": counts["alerts"], "alerts_sent": counts["alerts_sent"], "messages_sent": None,
        "baseline": counts["baseline"], "result": result, "error": error,
    }


def _api_trigger(run: dict, crons_for: Callable[[str], list[str]], started: datetime | None
                 ) -> tuple[str | None, str | None, datetime | None, int | None]:
    """Actions 실행 하나의 (방식, cron, 예정 시각, 지연). 외부 예약은 실행 이름의 예정 시각을 검사해 쓴다."""
    trigger = EVENTS.get(run.get("event"))
    if trigger is None or started is None:
        return trigger, None, None, None
    if trigger == TRIGGER_SCHEDULE:
        return (trigger, *_best_slot(crons_for(run.get("head_sha") or ""), started))
    title = run.get("display_title")
    found = EXTERNAL_TITLE.search(title) if isinstance(title, str) else None
    if found is None:
        return TRIGGER_MANUAL, None, None, None
    cron, slot, problem = check_scheduled_for(found.group(1) or "", started, crons_for(run.get("head_sha") or ""))
    if problem is not None:
        return TRIGGER_EXTERNAL, None, None, None
    return TRIGGER_EXTERNAL, cron, slot, int((started - slot).total_seconds())


def _best_slot(crons: list[str], started: datetime) -> tuple[str | None, datetime | None, int | None]:
    """여러 cron 중 시작 직전 예정 시각이 가장 늦은 것."""
    best = (None, None, None)
    for cron in crons:
        slot, delay = schedule_delay(cron, started)
        if slot is not None and (best[1] is None or slot > best[1]):
            best = (cron, slot, delay)
    return best


class _Commits:
    """bot-state 커밋(시각 순)과 실행 시간대의 짝짓기."""

    def __init__(self, commits: list[Commit]):
        self.commits = sorted(commits, key=lambda item: item[0])

    def made_by(self, started: datetime | None, finished: datetime | None) -> int | None:
        """started~finished(+3분)에 생긴 마지막 커밋의 위치."""
        if started is None:
            return None
        found = [i for i, (when, _) in enumerate(self.commits)
                 if started <= when <= (finished or started) + COMMIT_GRACE]
        return found[-1] if found else None

    def counts(self, index: int) -> dict[str, Any]:
        return state_counts(self.commits[index][1], self.commits[index - 1][1] if index > 0 else None)


def _fill_counts(run: dict, commits: _Commits) -> dict:
    """runs.json에 이미 있는 줄에 빠진 누적 기록 수만 채운다."""
    if run.get("records") is not None:
        return run
    index = commits.made_by(_parse_time(run.get("started_at")), _parse_time(run.get("finished_at")))
    if index is None:
        return {"records": None, "records_confirmed": None, **run}
    counts = commits.counts(index)
    return {**run, "records": counts["records"], "records_confirmed": counts["records_confirmed"]}


# ---------------------------------------------------------------- 다시 만들기

def from_actions(
    actions_runs: Iterable[dict],
    commits: list[Commit],
    crons_for: Callable[[str], list[str]],
    existing: list[dict],
    *,
    current_run_id: int | None,
) -> list[dict[str, Any]]:
    """Actions 실행 목록 기준으로 실행 기록을 다시 만든다(시작 순 정렬은 runs_document가 한다)."""
    index = _Commits(commits)
    known = {run["number"]: run for run in existing
             if isinstance(run.get("number"), int)
             and run.get("trigger") in (TRIGGER_SCHEDULE, TRIGGER_EXTERNAL, TRIGGER_MANUAL)}
    listed = [run for run in actions_runs if isinstance(run, dict)]
    starts = [_parse_time(r.get("run_started_at") or r.get("created_at")) for r in listed]
    earliest = min((s for s in starts if s is not None), default=None)
    rows, covered = [], set()
    for run in listed:
        started = _parse_time(run.get("run_started_at") or run.get("created_at"))
        trigger, cron, slot, delay = _api_trigger(run, crons_for, started)
        finished = _parse_time(run.get("updated_at"))
        number = run.get("run_number")
        if (trigger is None or started is None or run.get("status") != "completed"
                or run.get("id") == current_run_id or not isinstance(number, int)):
            continue
        covered.add(number)
        old = known.get(number)
        if old is not None:  # 진입점이 쓴 줄: 내용은 두고 방식만 API 값으로
            row = _fill_counts(dict(old), index)
            keep = row.get("trigger") == TRIGGER_EXTERNAL and run.get("event") == "workflow_dispatch"
            if row.get("trigger") != trigger and not keep:  # 외부 예약 줄은 수동으로 덮어쓰지 않는다
                row["trigger"] = trigger
                if trigger == TRIGGER_MANUAL:
                    row.update(schedule=None, scheduled_for=None, delay_seconds=None)
                elif trigger == TRIGGER_EXTERNAL:
                    row.update(schedule=cron, scheduled_for=_time(slot), delay_seconds=delay)
                else:
                    cron, slot, delay = _best_slot(crons_for(run.get("head_sha") or ""), _parse_time(row["started_at"]))
                    row.update(schedule=cron, scheduled_for=_time(slot), delay_seconds=delay)
            rows.append(row)
            continue
        made = index.made_by(started, finished)
        success = run.get("conclusion") == "success"
        if trigger in (TRIGGER_MANUAL, TRIGGER_EXTERNAL) and success and made is None:
            continue  # dry-run(기록을 쓰지 않는 실행)
        rows.append(_row(
            number=number, trigger=trigger, schedule=cron, slot=slot, delay=delay, started=started, finished=finished,
            counts=index.counts(made) if made is not None else _empty_counts(),
            result=RESULT_SUCCESS if success else RESULT_FAILURE,
            error=None if success else f"{SOURCE_NOTE}: {run.get('conclusion') or '알 수 없음'}",
        ))
    for run in existing:  # API 목록 밖(로컬 실행, 목록보다 오래된 실행)은 그대로 둔다
        number = run.get("number")
        if run.get("trigger") == TRIGGER_UNKNOWN:
            started = _parse_time(run.get("started_at"))
            if earliest is not None and started is not None and started >= earliest:
                continue  # API 목록 기간 안의 "알 수 없음"은 API 줄로 대신한다
        elif isinstance(number, int) and number in covered:
            continue
        rows.append(_fill_counts(dict(run), index))
    return rows


def from_bot_state(commits: list[Commit], existing: list[dict]) -> list[dict[str, Any]]:
    """API 없이: bot-state 커밋마다 한 줄. runs.json에 이미 있는 실행과 겹치는 커밋은 그 줄을 쓴다."""
    index = _Commits(commits)
    rows = [_fill_counts(dict(run), index) for run in existing if run.get("trigger") != TRIGGER_UNKNOWN]
    taken = {index.made_by(_parse_time(run.get("started_at")), _parse_time(run.get("finished_at"))) for run in rows}
    for position, (committed, state) in enumerate(index.commits):
        if position in taken:
            continue
        rows.append(_row(
            number=None, trigger=TRIGGER_UNKNOWN, schedule=None, slot=None, delay=None,
            started=_parse_time(state.get("updated_at")) or committed, finished=committed,
            counts=index.counts(position), result=RESULT_SUCCESS, error=None,
        ))
    return rows


def needs_rebuild(data: Any) -> bool:
    history = data.get("history") if isinstance(data, dict) else None
    return not (isinstance(history, dict) and history.get("source") == SOURCE_API)


# ---------------------------------------------------------------- git·실행

def _git(*args: str) -> str:
    return subprocess.run(["git", *args], capture_output=True, text=True, encoding="utf-8", check=True).stdout


def _fetch_full(branch: str) -> None:
    """얕은 clone에서 한 브랜치의 전체 기록만 받는다(main은 작고, bot-state는 다시 만들 때만)."""
    _git("fetch", "--quiet", f"--depth={FULL_DEPTH}", "origin", f"+refs/heads/{branch}:refs/remotes/origin/{branch}")


def _git_commits(ref: str) -> list[Commit]:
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
        return crons_in_workflow(_git("show", f"{sha}:{WORKFLOW_PATH}"))
    except subprocess.CalledProcessError:
        return []


def _git_periods(ref: str) -> list[dict[str, Any]]:
    history = []
    for line in _git("log", "--reverse", "--format=%H %cI", ref, "--", WORKFLOW_PATH).splitlines():
        sha, when = line.split()
        history.append((_parse_time(when), _git_crons(sha)))
    return periods_from_history(history)


def _load_actions(path: Path | None) -> list[dict] | None:
    if path is None:
        return None
    try:
        listing = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    runs = listing.get("workflow_runs") if isinstance(listing, dict) else None
    return [run for run in runs if isinstance(run, dict)] if isinstance(runs, list) else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=Path, required=True, help="runs.json 경로(bot-state)")
    parser.add_argument("--actions", type=Path, default=None, help="Actions 실행 목록 API 응답 JSON(없으면 bot-state로만)")
    parser.add_argument("--current-run-id", type=int, default=None)
    parser.add_argument("--bot-state-ref", default="origin/bot-state")
    parser.add_argument("--main-ref", default="origin/main")
    parser.add_argument("--fetch", action="store_true", help="필요한 브랜치의 git 기록 전체를 받는다(얕은 clone)")
    parser.add_argument("--config", type=Path, default=CONFIG_PATH, help="누락 판정 유예 시간을 읽을 config.yaml")
    args = parser.parse_args(argv)
    now = datetime.now(UTC)
    try:
        grace_hours = load_missed_grace_hours(args.config)
    except (OSError, ValueError):
        grace_hours = DEFAULT_MISSED_GRACE_HOURS
        print(f"[실행 기록] config.yaml의 schedule.missed_grace_hours를 읽지 못해 기본 {grace_hours}시간을 쓴다")

    data = _read_json(args.runs)
    data = data if isinstance(data, dict) else {}
    existing = [run for run in data.get("runs", []) if isinstance(run, dict)] if isinstance(
        data.get("runs"), list) else []
    periods, history = data.get("schedule_periods"), data.get("history")

    try:
        if args.fetch:
            _fetch_full("main")
        periods = _git_periods(args.main_ref) or periods
    except (subprocess.CalledProcessError, OSError, ValueError):
        print("[실행 기록] scan.yml 변경 이력을 읽지 못해 이전 시기별 cron을 쓴다")

    runs = existing
    if needs_rebuild(data):
        actions = _load_actions(args.actions)
        if actions is not None or history is None:
            try:
                if args.fetch:
                    _fetch_full("bot-state")
                commits = _git_commits(args.bot_state_ref)
            except (subprocess.CalledProcessError, OSError):
                commits = []  # bot-state가 아직 없다(첫 실행)
            if actions is not None:
                runs = from_actions(actions, commits, _git_crons, existing, current_run_id=args.current_run_id)
                history = {"source": SOURCE_API, "rebuilt_at": _time(now)}
                print(f"[실행 기록] Actions 실행 목록으로 다시 만듦: {len(runs)}건")
            else:
                runs = from_bot_state(commits, existing)
                history = {"source": SOURCE_BOT_STATE, "rebuilt_at": _time(now)}
                unknown = sum(1 for run in runs if run.get("trigger") == TRIGGER_UNKNOWN)
                print(f"[실행 기록] Actions 목록 없음: bot-state로 {len(runs)}건(방식 알 수 없음 {unknown}건). 다음 실행에서 다시 시도")
        else:
            print("[실행 기록] Actions 목록 없음: 이전에 만든 실행 기록을 그대로 둔다. 다음 실행에서 다시 시도")
    _write_json(runs_document(runs, now, periods=periods, history=history, grace_hours=grace_hours), args.runs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
