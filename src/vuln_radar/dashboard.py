"""웹 대시보드 데이터: dashboard.json(현재 매칭 전체)과 runs.json(실행 기록, 최근 200회).

둘 다 bot-state 브랜치에 state.json과 함께 저장하고, GitHub Pages 배포 때 site/data/로 복사한다.
공개될 수 있는 파일이므로 비밀값, 예외 원문, URL은 넣지 않는다. 피드 텍스트(제목, 근거)는 원문 그대로
넣고, 화면에서는 textContent로만 표시한다.

dashboard.json의 항목은 "기록된 (CVE, 자산) 전체 + 이번 실행 매칭"이다. NVD에만 있는 CVE는 NVD 수정분에
들어온 실행에서만 매칭되므로, 이번 실행에 없는 기록은 직전 dashboard.json의 내용을 이어 쓰고 current=false로 둔다.

형식 version 2(1에서 필드만 추가): 자산 group, dashboard.json feeds(이번 실행 수집 범위·건수),
runs.json runs[].confirmed(실행별 확정 매칭 수), schedule_summary.slots(최근 30일 예약 시각, 최대 240)·next_slot.
runs.json 형식 version 3(dashboard.json은 2 그대로):
- runs[].records·records_confirmed: 실행이 끝났을 때의 누적 기록 수(state 항목 수)와 그중 확정. 추이는 이 값으로 그린다.
- runs[].trigger "unknown": Actions 기록 없이 bot-state로만 복원해 예약/수동을 알 수 없는 실행. 지연 통계에서 뺀다.
- schedule_periods: 시기별 cron([{crons, since}], since는 scan.yml이 그 cron으로 바뀐 커밋 시각). 예정·누락은 시기별
  cron으로 그 since 이후 첫 예정 시각부터 세고(schedule_summary.since = 집계 시작), 다음 실행은 마지막 시기(지금
  scan.yml)의 cron으로 계산한다. schedule_summary.periods로도 보여 준다.
- history: 실행 목록의 출처({"source": "actions_api"|"bot_state", "rebuilt_at"}). backfill.py가 쓴다.
- schedule_summary.pending·pending_slots·grace_hours(필드 추가): 예약 실행이 없는 예정 시각 중 아직 유예 시간
  (config.yaml schedule.missed_grace_hours, 기본 6시간) 안인 것은 "대기", 지난 것만 "누락"(missed)으로 센다.
- runs[].trigger "external"(값 추가): 외부(Apps Script)가 예정 시각마다 workflow_dispatch(source=external)로 부른
  실행. 넘겨받은 예정 시각(scheduled_for)이 검사를 통과하면 그 시각의 예약 실행으로 보고 지연 = 시작 - 예정 시각.
  예정 시각의 실행은 schedule과 external을 합쳐 세고, 같은 예정 시각에 둘 이상이면 먼저 시작한 것만 센다
  (나머지 수는 schedule_summary.duplicates).
dashboard.json 형식 version 3(2에서 필드만 추가):
- excluded: 이번 실행에서 이름은 맞았지만 규칙에 따라 제외한 (CVE, 자산)과 사유(reason: models.EXCLUDE_*)·근거.
  items(확정·확인 필요)와 겹치지 않고, 확인 필요·전체 매칭 집계에 들어가지 않는다.
- items[].compared_version: 범위·CPE 칸 비교에 실제로 쓴 자산 쪽 값(models.MatchResult.compared_version). 비교 없이
  정한 결과는 null. 화면은 표시 버전(asset.version)과 다를 때만 근거 옆에 보인다.
- match_rules: 이번 실행의 매칭 규칙 버전. assets[]에 비교용 값(match_version, cpe_version, cpe_update, edition,
  eol_date)을 더했다.
- ai_summaries: items의 CVE 중 검증을 통과한 AI 요약(llm_cache.json에서 옮김).
- ai_backfill(필드 추가): 요약 없이 알림이 나간 긴급·높음 CVE의 요약 보충 상태. {"waiting": 다음 실행에서 다시 만들
  CVE, "gave_up": 출력 검증에 3회 걸려 그만둔 CVE}. items에 있는 CVE만, CVE ID순. 보충을 하지 않는 실행은 둘 다 빈 목록.
- kisa(필드 추가, 표시 전용): KISA 보안공지 누적 기록(kisa_notices.py)에서 옮긴 값. {status: 마지막 수집 결과
  "ok"|"failed", fetched_at, last_ok_at, since: 누적을 시작한 시각, total: 누적 공지 수, notices: 최근 30건
  [{id, title, published, cve_count, matched_records, matched_assets, kind: "cve"|"no_cve"}]}. matched_*는 그 공지의
  CVE를 가진 items 수와 자산 수다. 링크 주소는 넣지 않는다(화면이 형식을 확인한 id로 만든다).
  config.yaml kisa.enabled가 false면 이 키 자체를 두지 않는다.
- items[].kisa(필드 추가): 그 CVE가 나온 공지가 있을 때만. {total: 공지 수, notices: 최근 3건 [{id, published, title,
  cve_count, bulk}]}. bulk는 CVE가 20개를 넘는 정기 공지다. 실행마다 전체 항목에 대해 다시 계산한다.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

import yaml

from .fsutil import replace_file
from .kisa_notices import NoticeIndex, dashboard_field, item_links, notices_by_cve
from .models import Asset, Exclusion, MatchResult, PriorityResult
from .state import AlertState

DASHBOARD_FILE = "dashboard.json"
RUNS_FILE = "runs.json"
RUNS_LIMIT = 200
DASHBOARD_VERSION = 3
RUNS_VERSION = 3
SLOTS_DAYS = 30
SLOTS_LIMIT = 240
# 예정 시각이 지나고 이 시간 안에는 예약 실행이 아직 올 수 있어 "대기"로, 지나도 안 오면 "누락"으로 센다.
# GitHub Actions 예약 실행은 몇 시간씩 늦기도 한다(관측 최대 4시간 44분). config.yaml schedule.missed_grace_hours.
DEFAULT_MISSED_GRACE_HOURS = 6
MAX_MISSED_GRACE_HOURS = 48

TRIGGER_SCHEDULE = "schedule"
TRIGGER_MANUAL = "manual"
TRIGGER_LOCAL = "local"
TRIGGER_EXTERNAL = "external"  # 외부(Apps Script)가 예정 시각마다 workflow_dispatch로 부른 실행. 예약 실행으로 센다
TRIGGER_UNKNOWN = "unknown"  # 복원한 실행 중 예약/수동을 알 수 없는 것(진입점은 쓰지 않는다)
TRIGGERS = (TRIGGER_SCHEDULE, TRIGGER_EXTERNAL, TRIGGER_MANUAL, TRIGGER_LOCAL)
SLOT_TRIGGERS = (TRIGGER_SCHEDULE, TRIGGER_EXTERNAL)  # 예정 시각의 실행으로 세는 방식
EXTERNAL_MAX_AGE = timedelta(hours=24)  # 외부 호출이 넘긴 예정 시각은 시작 시각 기준 24시간 이내만 받는다
_SCHEDULED_FOR = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?(?:Z|\+00:00)")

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
        replace_file(temporary, path)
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


def check_scheduled_for(text: str | None, started_at: datetime, crons: list[str]
                        ) -> tuple[str | None, datetime | None, str | None]:
    """외부 호출이 넘긴 예정 시각을 검사한다. (맞는 cron, 예정 시각, 문제) 중 문제가 있으면 앞의 둘은 None.

    조건: ISO 8601 UTC(끝이 Z 또는 +00:00, 초는 0), cron 예정 시각과 일치, 시작 시각보다 미래가 아님, 24시간 이내.
    문제 문구에는 입력값을 넣지 않는다(외부 입력을 로그에 그대로 옮기지 않는다).
    """
    if not text:
        return None, None, "예정 시각 없음"
    if not isinstance(text, str) or len(text) > 32 or not _SCHEDULED_FOR.fullmatch(text):
        return None, None, "형식이 ISO 8601 UTC(YYYY-MM-DDTHH:MM:00Z)가 아님"
    try:
        slot = datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        return None, None, "형식이 ISO 8601 UTC(YYYY-MM-DDTHH:MM:00Z)가 아님"
    if slot.second or slot.microsecond:
        return None, None, "초가 0이 아님"
    matched = None
    for cron in crons:
        try:
            if Cron.parse(cron).previous(slot) == slot:
                matched = cron
                break
        except ValueError:
            continue
    if matched is None:
        return None, None, "scan.yml cron의 예정 시각이 아님" if crons else "scan.yml cron을 읽지 못함"
    if slot > started_at:
        return None, None, "시작 시각보다 미래"
    if started_at - slot > EXTERNAL_MAX_AGE:
        return None, None, "24시간보다 오래됨"
    return matched, slot, None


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
    scheduled_for: datetime | None = None  # 외부 예약만: 검사를 통과한 예정 시각(check_scheduled_for)
    finished_at: datetime | None = None
    kev: int | None = None
    nvd: int | None = None
    requeried: int | None = None
    matches: int | None = None
    confirmed: int | None = None
    records: int | None = None  # 실행이 끝났을 때 state 항목 수(누적)
    records_confirmed: int | None = None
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
        if self.trigger not in SLOT_TRIGGERS:
            self.schedule = None
        if self.trigger != TRIGGER_EXTERNAL:
            self.scheduled_for = None
        elif self.scheduled_for is None:
            self.schedule = None

    def fail(self, stage: str) -> None:
        self.result, self.error = RESULT_FAILURE, stage

    def slot(self) -> tuple[datetime | None, int | None]:
        """예정 시각과 지연(초). 예약은 cron에서, 외부 예약은 검사를 통과한 예정 시각에서. 그 밖이나 모르면 (None, None)."""
        if self.trigger == TRIGGER_SCHEDULE:
            return schedule_delay(self.schedule, self.started_at)
        if self.trigger == TRIGGER_EXTERNAL and self.scheduled_for is not None:
            return self.scheduled_for, int((self.started_at - self.scheduled_for).total_seconds())
        return None, None

    def to_dict(self) -> dict[str, Any]:
        scheduled_for, delay = self.slot()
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
            "records": self.records,
            "records_confirmed": self.records_confirmed,
            "new_matches": self.new_matches,
            "realerts": self.realerts,
            "alerts": self.alerts,
            "alerts_sent": self.alerts_sent,
            "messages_sent": self.messages_sent,
            "baseline": self.baseline,
            "result": self.result,
            "error": self.error,
        }


def _parse(text: Any) -> datetime | None:
    if not isinstance(text, str) or not text:
        return None
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(UTC)
    except ValueError:
        return None


def clean_periods(periods: Any) -> list[dict[str, Any]]:
    """schedule_periods 검사: cron을 읽을 수 있고 since가 시각인 것만, since 순."""
    found = []
    for period in periods if isinstance(periods, list) else []:
        if not isinstance(period, dict):
            continue
        since = _parse(period.get("since"))
        crons = [c for c in period.get("crons") or [] if isinstance(c, str)]
        try:
            for cron in crons:
                Cron.parse(cron)
        except ValueError:
            continue
        if since is not None and crons:
            found.append({"crons": crons, "since": _time(since)})
    return sorted(found, key=lambda period: period["since"])


def slot_runs(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """예정 시각마다 그 시각의 실행 하나(예약·외부 예약 중 먼저 시작한 것). 예정 시각 순."""
    chosen: dict[datetime, dict[str, Any]] = {}
    for run in runs:
        slot = _parse(run.get("scheduled_for"))
        if run.get("trigger") not in SLOT_TRIGGERS or slot is None:
            continue
        started = _parse(run.get("started_at")) or datetime.max.replace(tzinfo=UTC)
        current = chosen.get(slot)
        if current is None or started < (_parse(current.get("started_at")) or datetime.max.replace(tzinfo=UTC)):
            chosen[slot] = run
    return [chosen[slot] for slot in sorted(chosen)]


def _periods_from_runs(scheduled: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """시기 정보가 없을 때: 실행 기록의 cron이 바뀐 첫 예정 시각을 경계로 본다."""
    periods: list[dict[str, Any]] = []
    for run in sorted(scheduled, key=lambda r: r["scheduled_for"]):
        cron = run.get("schedule")
        if cron and (not periods or periods[-1]["crons"] != [cron]):
            periods.append({"crons": [cron], "since": run["scheduled_for"]})
    return clean_periods(periods)


def load_missed_grace_hours(config_path: str | Path) -> int:
    """config.yaml의 schedule.missed_grace_hours. 절이 없으면 기본 6시간."""
    with Path(config_path).open(encoding="utf-8") as stream:
        data = yaml.safe_load(stream) or {}
    section = data.get("schedule") if isinstance(data, dict) else None
    if section is None:
        return DEFAULT_MISSED_GRACE_HOURS
    if not isinstance(section, dict) or set(section) - {"missed_grace_hours"}:
        raise ValueError("schedule: missed_grace_hours만 둘 수 있습니다")
    hours = section.get("missed_grace_hours", DEFAULT_MISSED_GRACE_HOURS)
    if isinstance(hours, bool) or not isinstance(hours, int) or not 0 <= hours <= MAX_MISSED_GRACE_HOURS:
        raise ValueError(f"schedule.missed_grace_hours: 0 이상 {MAX_MISSED_GRACE_HOURS} 이하의 정수여야 합니다")
    return hours


def schedule_summary(runs: list[dict[str, Any]], now: datetime,
                     periods: list[dict[str, Any]] | None = None, *,
                     grace_hours: int = DEFAULT_MISSED_GRACE_HOURS) -> dict[str, Any] | None:
    """예약 실행 누락과 지연. 시기마다 그 cron이 main에 들어간 시각(커밋 시각) 이후 예정 시각을 now까지 센다.

    예약 실행이 없는 예정 시각은 now까지 grace_hours가 지났으면 누락(missed), 아니면 대기(pending)로 센다.

    시기 정보가 없으면 실행 기록에서 cron별 첫 예정 시각을 시기 시작으로 쓴다. 커밋 시각과 push 시각 사이가 길면
    push 전 예정 시각이 누락으로 잡힐 수 있다(git에는 push 시각이 없다). summary.since는 첫 예정 시각(집계 시작).
    예정 시각의 실행은 예약(schedule)과 외부 예약(external)을 합쳐 센다. 같은 예정 시각에 둘 이상 있으면 먼저 시작한
    것만 그 시각의 실행으로 세고(지연 통계도 그것만), 나머지는 duplicates로 센다. 수동·알 수 없음은 빠진다.
    다음 실행은 마지막 시기의 cron.
    """
    scheduled = slot_runs(runs)
    duplicates = sum(1 for run in runs if run.get("trigger") in SLOT_TRIGGERS and _parse(run.get("scheduled_for"))) \
        - len(scheduled)
    periods = clean_periods(periods) or _periods_from_runs(scheduled)
    if not periods:
        return None
    expected: set[datetime] = set()
    for index, period in enumerate(periods):
        since = _parse(period["since"])
        until = _parse(periods[index + 1]["since"]) - timedelta(seconds=1) if index + 1 < len(periods) else now
        for cron in period["crons"]:
            expected.update(Cron.parse(cron).slots(since, until))
    ordered = sorted(expected)
    first = ordered[0] if ordered else None
    observed = {_parse(run["scheduled_for"]) for run in scheduled}
    grace = timedelta(hours=grace_hours)
    unobserved = [slot for slot in ordered if slot not in observed]
    pending = [slot for slot in unobserved if now - slot < grace]
    missed = [slot for slot in unobserved if now - slot >= grace]
    delays = [run["delay_seconds"] for run in scheduled if isinstance(run.get("delay_seconds"), int)]
    window = [slot for slot in ordered if slot >= now - timedelta(days=SLOTS_DAYS)][-SLOTS_LIMIT:]
    upcoming = sorted(slot for cron in periods[-1]["crons"]
                      for slot in Cron.parse(cron).slots(now + timedelta(minutes=1), now + timedelta(days=8))[:1])
    return {
        "schedule": " | ".join(periods[-1]["crons"]),
        "periods": periods,
        "since": _time(first),
        "expected": len(ordered),
        "observed": len(observed),
        "duplicates": duplicates,
        "pending": len(pending),
        "missed": len(missed),
        "grace_hours": grace_hours,
        "pending_slots": [_time(slot) for slot in pending],
        "missed_slots": [_time(slot) for slot in missed[-20:]],
        "average_delay_seconds": round(sum(delays) / len(delays)) if delays else None,
        "max_delay_seconds": max(delays) if delays else None,
        "slots": [_time(slot) for slot in window],
        "next_slot": _time(upcoming[0]) if upcoming else None,
    }


def runs_document(runs: list[dict[str, Any]], now: datetime, *, periods: Any = None,
                  history: Any = None, grace_hours: int = DEFAULT_MISSED_GRACE_HOURS) -> dict[str, Any]:
    """runs.json 전체. 실행은 시작 시각 순으로 최근 200회."""
    runs = sorted((run for run in runs if isinstance(run, dict)), key=lambda run: str(run.get("started_at") or ""))
    runs = runs[-RUNS_LIMIT:]
    periods = clean_periods(periods)
    return {
        "version": RUNS_VERSION,
        "generated_at": _time(now),
        "history": history if isinstance(history, dict) else None,
        "schedule_periods": periods,
        "schedule_summary": schedule_summary(runs, now, periods, grace_hours=grace_hours),
        "runs": runs,
    }


def append_run(path: Path, record: RunRecord, *, now: datetime,
               grace_hours: int = DEFAULT_MISSED_GRACE_HOURS) -> dict[str, Any]:
    """runs.json에 한 줄 덧붙이고(최근 200회만) 예약 요약을 다시 계산한다. 시기별 cron과 출처는 그대로 둔다."""
    previous = _read_json(path)
    previous = previous if isinstance(previous, dict) else {}
    runs = [run for run in previous.get("runs", []) if isinstance(run, dict)] if isinstance(
        previous.get("runs"), list) else []
    runs.append(record.to_dict())
    data = runs_document(runs, now, periods=previous.get("schedule_periods"), history=previous.get("history"),
                         grace_hours=grace_hours)
    _write_json(data, path)
    return data


# ---------------------------------------------------------------- dashboard.json


def _asset_dict(asset: Asset | None, asset_id: str, *, discovery: bool = False) -> dict[str, Any]:
    """자산 한 개. discovery=True(최상위 assets)일 때만 자동 확인 결과를 넣는다(항목마다 되풀이하지 않는다)."""
    if asset is None:  # assets.yaml에서 빠진 자산의 기록
        return {"id": asset_id, "vendor": None, "product": None, "version": None, "eol": False, "purpose": None,
                "group": None, "match_version": None, "cpe_version": None, "cpe_update": None, "edition": None,
                "eol_date": None}
    found = getattr(asset, "discovery", None)
    return {
        "id": asset.id, "vendor": asset.vendor, "product": asset.product, "version": asset.version,
        "eol": asset.eol, "purpose": getattr(asset, "purpose", None), "group": asset.group,
        "match_version": asset.match_version, "cpe_version": asset.cpe_version, "cpe_update": asset.cpe_update,
        "edition": asset.edition, "eol_date": asset.eol_date.isoformat() if asset.eol_date else None,
    } | ({
        # 자동 확인 결과(discover가 있는 자산만, 없으면 None). version은 이번 실행 매칭에 쓴 값, declared_version이 선언값
        "discovery": found.to_dict() if found is not None else None,
    } if discovery else {})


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
    excluded: list[Exclusion] = field(default_factory=list)
    # 자산 버전이 바뀌어 기록에서 빠진 쌍 → (이전 비교 버전, 새 비교 버전). excluded[].version_change로 남긴다.
    version_changes: Mapping[tuple[str, str], tuple[str, str]] = field(default_factory=dict)
    kev_cves: frozenset[str] = frozenset()  # 제외 항목의 KEV 포함 표시용
    match_rules: int | None = None
    # CVE → 검증을 통과한 AI 요약(llm_cache.json에서 옮김: summary_ko, action_ko, model, created_at). items에 있는 CVE만 쓴다.
    ai_summaries: Mapping[str, Mapping[str, str]] = field(default_factory=dict)
    # 요약 보충 상태: {"waiting": 요약을 기다리는 CVE, "gave_up": 그만둔 CVE}. items에 있는 CVE만 쓴다.
    ai_backfill: Mapping[str, Iterable[str]] = field(default_factory=dict)
    # KISA 보안공지 누적 기록(표시 전용). None이면(kisa.enabled: false) kisa 키와 items[].kisa를 두지 않는다.
    kisa: NoticeIndex | None = None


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
            "compared_version": match.compared_version,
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
                "evidence": None, "compared_version": None, "in_kev": None, "ransomware": None, "epss": None, "cvss": None,
                "title": None, "current": False,
            }
        item.update(times(key))
        items[key] = item

    # KISA 보안공지 연결(표시 전용). 직전 dashboard.json에서 이어 쓴 항목에 남은 값은 버리고 전체를 다시 계산한다.
    kisa_by_cve = notices_by_cve(data.kisa)
    for (cve_id, _), item in items.items():
        item.pop("kisa", None)
        links = item_links(kisa_by_cve, cve_id)
        if links is not None:
            item["kisa"] = links

    item_cves = {cve_id for cve_id, _ in items}
    return {
        "version": DASHBOARD_VERSION,
        "generated_at": _time(data.now),
        "baseline_at": _time(data.state.baseline_at) if data.state else None,
        "nvd_collected_at": _time(data.state.nvd_collected_at) if data.state else None,
        "assets": [_asset_dict(asset, asset.id, discovery=True) for asset in data.assets],
        "rules": {priority: sorted(statuses) for priority, statuses in data.rules.items()},
        "unscored_max_age_days": data.unscored_max_age_days,
        "feeds": _feeds(data.feeds),
        "match_rules": data.match_rules,
        "items": [items[key] for key in sorted(items)],
        "excluded": [
            _excluded_dict(exclusion, data)
            for exclusion in sorted(data.excluded, key=lambda e: (e.cve_id, e.asset_id))
            if (exclusion.cve_id, exclusion.asset_id) not in items
        ],
        "ai_summaries": {
            cve_id: dict(data.ai_summaries[cve_id])
            for cve_id in sorted(item_cves)
            if cve_id in data.ai_summaries
        },
        "ai_backfill": {
            key: sorted(item_cves & set(data.ai_backfill.get(key, ())))
            for key in ("waiting", "gave_up")
        },
    } | ({} if data.kisa is None else {"kisa": dashboard_field(data.kisa, sorted(items))})


def _excluded_dict(exclusion: Exclusion, data: DashboardInput) -> dict[str, Any]:
    entry = {
        "cve_id": exclusion.cve_id, "asset_id": exclusion.asset_id, "reason": exclusion.reason,
        "evidence": exclusion.evidence, "title": data.titles.get(exclusion.cve_id),
        "in_kev": exclusion.cve_id in data.kev_cves,
    }
    change = data.version_changes.get((exclusion.cve_id, exclusion.asset_id))
    if change is not None:  # 해당 없어짐: 기록에 있던 쌍이 자산 버전 변경으로 빠졌다
        entry["version_change"] = {"from": change[0], "to": change[1]}
    return entry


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


