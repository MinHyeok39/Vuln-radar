"""웹 대시보드 데이터: dashboard.json(현재 매칭 전체)과 runs.json(실행 기록, 최근 200회).

둘 다 bot-state 브랜치에 state.json과 함께 저장하고, GitHub Pages 배포 때 site/data/로 복사한다.
공개될 수 있는 파일이므로 비밀값, 예외 원문, URL은 넣지 않는다. 피드 텍스트(제목, 근거)는 원문 그대로
넣고, 화면에서는 textContent로만 표시한다.

dashboard.json의 항목은 "기록된 (CVE, 자산) 전체 + 이번 실행 매칭"이다. NVD에만 있는 CVE는 NVD 수정분에
들어온 실행에서만 매칭되므로, 이번 실행에 없는 기록은 직전 dashboard.json의 내용을 이어 쓰고 current=false로 둔다.

형식 version 2(1에서 필드만 추가): 자산 group, dashboard.json feeds(이번 실행 수집 범위·건수),
runs.json runs[].confirmed(실행별 확정 매칭 수), schedule_summary.slots(최근 30일 예약 시각, 최대 240)·next_slot.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

from .models import Asset, MatchResult, PriorityResult
from .state import AlertState

DASHBOARD_FILE = "dashboard.json"
RUNS_FILE = "runs.json"
RUNS_LIMIT = 200
DATA_VERSION = 2
SLOTS_DAYS = 30
SLOTS_LIMIT = 240

TRIGGER_SCHEDULE = "schedule"
TRIGGER_MANUAL = "manual"
TRIGGER_LOCAL = "local"
TRIGGERS = (TRIGGER_SCHEDULE, TRIGGER_MANUAL, TRIGGER_LOCAL)

RESULT_SUCCESS = "success"
RESULT_FAILURE = "failure"


def _time(value: datetime | None) -> str | None:
    return None if value is None else value.astimezone(UTC).isoformat(timespec="seconds")


def _write_json(data: Any, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile("w", encoding="utf-8", newline="\n", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(data, stream, ensure_ascii=False, indent=1, sort_keys=True)
            stream.write("\n")
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _read_json(path: Path) -> Any | None:
    """없거나 깨졌으면 None. 대시보드 데이터는 보조 기록이라 실행을 막지 않는다."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


# ---------------------------------------------------------------- cron


def _cron_field(spec: str, low: int, high: int) -> set[int]:
    values: set[int] = set()
    for part in spec.split(","):
        body, _, step_text = part.partition("/")
        step = int(step_text) if step_text else 1
        if step < 1:
            raise ValueError(f"invalid cron step: {part!r}")
        if body == "*":
            start, end = low, high
        elif "-" in body:
            start_text, end_text = body.split("-", 1)
            start, end = int(start_text), int(end_text)
        else:
            start = int(body)
            end = high if step_text else start
        if not low <= start <= end <= high:
            raise ValueError(f"cron value out of range: {part!r}")
        values.update(range(start, end + 1, step))
    return values


@dataclass(frozen=True)
class Cron:
    """GitHub Actions schedule의 5필드 cron(UTC). *, a, a-b, */n, a-b/n, 목록(,)을 지원한다."""

    minutes: frozenset[int]
    hours: frozenset[int]
    days: frozenset[int]
    months: frozenset[int]
    weekdays: frozenset[int]
    days_restricted: bool
    weekdays_restricted: bool

    @classmethod
    def parse(cls, expression: str) -> Cron:
        fields = expression.split()
        if len(fields) != 5:
            raise ValueError(f"cron needs 5 fields: {expression!r}")
        minute, hour, day, month, weekday = fields
        weekdays = {0 if value == 7 else value for value in _cron_field(weekday, 0, 7)}
        return cls(
            frozenset(_cron_field(minute, 0, 59)),
            frozenset(_cron_field(hour, 0, 23)),
            frozenset(_cron_field(day, 1, 31)),
            frozenset(_cron_field(month, 1, 12)),
            frozenset(weekdays),
            day != "*",
            weekday != "*",
        )

    def _day_matches(self, moment: datetime) -> bool:
        if moment.month not in self.months:
            return False
        day_ok = moment.day in self.days
        weekday_ok = (moment.isoweekday() % 7) in self.weekdays
        if self.days_restricted and self.weekdays_restricted:
            return day_ok or weekday_ok
        return day_ok and weekday_ok

    def previous(self, at: datetime, *, limit_days: int = 400) -> datetime | None:
        """at(포함) 이전의 가장 최근 실행 예정 시각."""
        moment = at.astimezone(UTC).replace(second=0, microsecond=0)
        floor = moment - timedelta(days=limit_days)
        while moment >= floor:
            if not self._day_matches(moment):
                moment = moment.replace(hour=0, minute=0) - timedelta(minutes=1)
            elif moment.hour not in self.hours:
                moment = moment.replace(minute=0) - timedelta(minutes=1)
            elif moment.minute not in self.minutes:
                moment -= timedelta(minutes=1)
            else:
                return moment
        return None

    def slots(self, start: datetime, end: datetime) -> list[datetime]:
        """start 이상 end 이하의 실행 예정 시각(오래된 순)."""
        found = []
        moment = self.previous(end)
        while moment is not None and moment >= start:
            found.append(moment)
            moment = self.previous(moment - timedelta(minutes=1))
        return found[::-1]


def schedule_delay(schedule: str | None, started_at: datetime) -> tuple[datetime | None, int | None]:
    """예약 실행의 예정 시각(github.event.schedule 기준)과 지연(초). 계산할 수 없으면 (None, None).

    GitHub은 어느 예정 시각에 대한 실행인지 알려 주지 않으므로 시작 직전의 예정 시각을 쓴다.
    간격보다 더 늦으면 지연이 작게 잡히고 앞의 예정 시각은 누락으로 센다.
    """
    if not schedule:
        return None, None
    try:
        slot = Cron.parse(schedule).previous(started_at)
    except ValueError:
        return None, None
    if slot is None:
        return None, None
    return slot, int((started_at - slot).total_seconds())


# ---------------------------------------------------------------- runs.json


@dataclass
class RunRecord:
    """실행 한 번의 기록. 진입점이 단계마다 채운다."""

    started_at: datetime
    trigger: str = TRIGGER_LOCAL
    number: int | None = None
    schedule: str | None = None
    finished_at: datetime | None = None
    kev: int | None = None
    nvd: int | None = None
    requeried: int | None = None
    matches: int | None = None
    confirmed: int | None = None
    new_matches: int | None = None
    realerts: int | None = None
    alerts: int | None = None
    alerts_sent: int | None = None
    messages_sent: int | None = None
    baseline: bool = False
    result: str = RESULT_FAILURE
    error: str | None = None  # 사람이 읽는 실패 단계(예외 원문은 넣지 않는다)

    def __post_init__(self) -> None:
        if self.trigger not in TRIGGERS:
            raise ValueError(f"unknown trigger: {self.trigger!r}")
        if self.trigger != TRIGGER_SCHEDULE:
            self.schedule = None

    def fail(self, stage: str) -> None:
        self.result, self.error = RESULT_FAILURE, stage

    def to_dict(self) -> dict[str, Any]:
        scheduled_for, delay = (
            schedule_delay(self.schedule, self.started_at) if self.trigger == TRIGGER_SCHEDULE else (None, None)
        )
        return {
            "number": self.number,
            "trigger": self.trigger,
            "schedule": self.schedule,
            "scheduled_for": _time(scheduled_for),
            "delay_seconds": delay,
            "started_at": _time(self.started_at),
            "finished_at": _time(self.finished_at),
            "collected": {"kev": self.kev, "nvd": self.nvd, "requeried": self.requeried},
            "matches": self.matches,
            "confirmed": self.confirmed,
            "new_matches": self.new_matches,
            "realerts": self.realerts,
            "alerts": self.alerts,
            "alerts_sent": self.alerts_sent,
            "messages_sent": self.messages_sent,
            "baseline": self.baseline,
            "result": self.result,
            "error": self.error,
        }


def schedule_summary(runs: list[dict[str, Any]], now: datetime) -> dict[str, Any] | None:
    """가장 최근 cron 기준 예약 실행 누락과 평균 지연. 첫 예약 실행의 예정 시각부터 now까지 센다."""
    scheduled = [run for run in runs if run.get("trigger") == TRIGGER_SCHEDULE and run.get("scheduled_for")]
    if not scheduled:
        return None
    cron_text = scheduled[-1]["schedule"]
    same = [run for run in scheduled if run.get("schedule") == cron_text]
    try:
        cron = Cron.parse(cron_text)
    except ValueError:
        return None
    first = min(datetime.fromisoformat(run["scheduled_for"]) for run in same)
    expected = cron.slots(first, now)
    observed = {datetime.fromisoformat(run["scheduled_for"]) for run in same}
    missed = [slot for slot in expected if slot not in observed]
    delays = [run["delay_seconds"] for run in same if isinstance(run.get("delay_seconds"), int)]
    window = [slot for slot in expected if slot >= now - timedelta(days=SLOTS_DAYS)][-SLOTS_LIMIT:]
    upcoming = cron.slots(now + timedelta(minutes=1), now + timedelta(days=8))
    return {
        "schedule": cron_text,
        "since": _time(first),
        "expected": len(expected),
        "observed": len(observed),
        "missed": len(missed),
        "missed_slots": [_time(slot) for slot in missed[-20:]],
        "average_delay_seconds": round(sum(delays) / len(delays)) if delays else None,
        "max_delay_seconds": max(delays) if delays else None,
        "slots": [_time(slot) for slot in window],
        "next_slot": _time(upcoming[0]) if upcoming else None,
    }


def append_run(path: Path, record: RunRecord, *, now: datetime) -> dict[str, Any]:
    """runs.json에 한 줄 덧붙이고(최근 200회만) 예약 요약을 다시 계산한다."""
    previous = _read_json(path)
    runs = previous.get("runs", []) if isinstance(previous, dict) else []
    runs = [run for run in runs if isinstance(run, dict)]
    runs.append(record.to_dict())
    runs = runs[-RUNS_LIMIT:]
    data = {
        "version": DATA_VERSION,
        "generated_at": _time(now),
        "schedule_summary": schedule_summary(runs, now),
        "runs": runs,
    }
    _write_json(data, path)
    return data


# ---------------------------------------------------------------- dashboard.json


def _asset_dict(asset: Asset | None, asset_id: str) -> dict[str, Any]:
    if asset is None:  # assets.yaml에서 빠진 자산의 기록
        return {"id": asset_id, "vendor": None, "product": None, "version": None, "eol": False, "purpose": None,
                "group": None}
    return {
        "id": asset.id, "vendor": asset.vendor, "product": asset.product, "version": asset.version,
        "eol": asset.eol, "purpose": getattr(asset, "purpose", None), "group": asset.group,
    }


@dataclass
class DashboardInput:
    now: datetime
    assets: list[Asset]
    rules: Mapping[str, Iterable[str]]
    unscored_max_age_days: int
    pairs: list[tuple[MatchResult, PriorityResult]]
    titles: Mapping[str, str | None]
    state: AlertState | None
    previous_items: list[dict[str, Any]] = field(default_factory=list)
    # 이번 실행 수집: kev_count, nvd_from, nvd_to, nvd_count, cache_count(NVD 재조회 저장 건수)
    feeds: Mapping[str, Any] | None = None


def build_dashboard(data: DashboardInput) -> dict[str, Any]:
    assets_by_id = {asset.id: asset for asset in data.assets}
    entries = {} if data.state is None else data.state.entries
    previous = {
        (item["cve_id"], item["asset"]["id"]): item
        for item in data.previous_items
        if isinstance(item, dict) and isinstance(item.get("asset"), dict) and "cve_id" in item
    }
    items: dict[tuple[str, str], dict[str, Any]] = {}

    def times(key: tuple[str, str]) -> dict[str, str | None]:
        entry = entries.get(key)
        return {
            "first_seen": _time(entry.first_seen) if entry else None,
            "last_seen": _time(entry.last_seen) if entry else None,
            "notified_at": _time(entry.notified_at) if entry and entry.notified_at else None,
        }

    for match, priority in data.pairs:
        key = match.cve_id, match.asset_id
        items[key] = {
            "cve_id": match.cve_id,
            "asset": _asset_dict(assets_by_id.get(match.asset_id), match.asset_id),
            "priority": priority.priority,
            "status": match.status,
            "basis": match.basis,
            "evidence": match.evidence,
            "in_kev": priority.in_kev,
            "ransomware": priority.ransomware,
            "epss": priority.epss_score,
            "cvss": priority.cvss_score,
            "title": data.titles.get(match.cve_id),
            "current": True,
            **times(key),
        }
    for key, entry in entries.items():
        if key in items:
            continue
        old = previous.get(key)
        if old is not None:
            item = {**old, "current": False, "asset": _asset_dict(assets_by_id.get(key[1]), key[1])}
        else:
            item = {
                "cve_id": key[0], "asset": _asset_dict(assets_by_id.get(key[1]), key[1]),
                "priority": entry.level.priority, "status": entry.level.status, "basis": None,
                "evidence": None, "in_kev": None, "ransomware": None, "epss": None, "cvss": None,
                "title": None, "current": False,
            }
        item.update(times(key))
        items[key] = item

    return {
        "version": DATA_VERSION,
        "generated_at": _time(data.now),
        "baseline_at": _time(data.state.baseline_at) if data.state else None,
        "nvd_collected_at": _time(data.state.nvd_collected_at) if data.state else None,
        "assets": [_asset_dict(asset, asset.id) for asset in data.assets],
        "rules": {priority: sorted(statuses) for priority, statuses in data.rules.items()},
        "unscored_max_age_days": data.unscored_max_age_days,
        "feeds": _feeds(data.feeds),
        "items": [items[key] for key in sorted(items)],
    }


def _feeds(feeds: Mapping[str, Any] | None) -> dict[str, Any] | None:
    if feeds is None:
        return None
    return {
        "kev_count": feeds.get("kev_count"),
        "nvd_from": _time(feeds.get("nvd_from")),
        "nvd_to": _time(feeds.get("nvd_to")),
        "nvd_count": feeds.get("nvd_count"),
        "cache_count": feeds.get("cache_count"),
    }


def load_previous_items(path: Path) -> list[dict[str, Any]]:
    data = _read_json(path)
    items = data.get("items") if isinstance(data, dict) else None
    return items if isinstance(items, list) else []


def write_dashboard(data: DashboardInput, path: Path) -> dict[str, Any]:
    dashboard = build_dashboard(data)
    _write_json(dashboard, path)
    return dashboard


