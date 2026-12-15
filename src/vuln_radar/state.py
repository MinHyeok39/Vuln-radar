"""(CVE, 자산)별 알림 기준선과 재알림 기록.

match_rules: 이 기록을 만든 매칭 규칙 버전(matcher.MATCH_RULES_VERSION). 필드가 없던 기록은 1이다. 버전이 바뀐 첫
실행은 확인 필요 → 확정 전환을 개별로 알리지 않고 기록만 바꾼다(plan quiet_transitions, pipeline이 요약 1건을 보낸다).

assets: 자산별 기록(AssetRecord). 필드가 없던 기록은 빈 값이다(첫 실행은 버전 변경으로 보지 않고 기록만 한다).
- compared: 그 실행 매칭에 쓴 버전. 다음 실행의 값과 다르면 버전이 바뀐 자산으로 보고 기록을 다시 판정한다.
- last_discovery: 마지막으로 성공한 자동 확인(배너 값·비교값·시각·상태). 자동 확인이 실패하면 7일 안이면 비교값을 쓴다.
- resolved: 버전이 바뀌어 기록에서 지운(해당 없어짐) CVE. 버전이 다시 바뀌면 함께 다시 판정해, 다시 맞으면 새로 알린다.
- pending: resolved 중 다시 맞았지만 알림을 못 보낸 CVE. 버전이 그대로여도 다음 실행에서 다시 판정해 다시 보낸다.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import total_ordering
from pathlib import Path
from tempfile import NamedTemporaryFile

from .fsutil import replace_file
from .models import (
    MATCH_CONFIRMED,
    MATCH_REVIEW,
    PRIORITY_ORDER,
    LastDiscovery,
    MatchResult,
    PriorityResult,
    normalize_cve_id,
)

_VERSION = 1
_STATUS_ORDER = (MATCH_REVIEW, MATCH_CONFIRMED)

type _Key = tuple[str, str]
type _Pair = tuple[MatchResult, PriorityResult]


class StateError(RuntimeError):
    """기존 알림 기록을 읽거나 해석할 수 없다."""


@total_ordering
@dataclass(frozen=True)
class Level:
    priority: str
    status: str

    def __post_init__(self) -> None:
        if self.priority not in PRIORITY_ORDER or self.status not in _STATUS_ORDER:
            raise ValueError("invalid alert level")

    def _rank(self) -> tuple[int, int]:
        return -PRIORITY_ORDER.index(self.priority), _STATUS_ORDER.index(self.status)

    def __lt__(self, other: Level) -> bool:
        if not isinstance(other, Level):
            return NotImplemented
        return self._rank() < other._rank()


@dataclass(frozen=True)
class StateEntry:
    level: Level
    first_seen: datetime
    last_seen: datetime
    notified_at: datetime | None


@dataclass(frozen=True)
class AssetRecord:
    compared: str
    last_discovery: LastDiscovery | None = None
    resolved: tuple[str, ...] = ()
    pending: tuple[str, ...] = ()


@dataclass(frozen=True)
class AlertState:
    baseline_at: datetime
    updated_at: datetime
    entries: dict[_Key, StateEntry]
    # 마지막으로 성공한 NVD 수집의 조회 끝 시각. 다음 실행은 여기서 1시간 겹쳐 조회한다.
    nvd_collected_at: datetime | None = None
    match_rules: int = 1
    assets: dict[str, AssetRecord] = field(default_factory=dict)


@dataclass(frozen=True)
class Plan:
    baseline: bool
    pairs: tuple[_Pair, ...]
    to_notify: tuple[tuple[MatchResult, PriorityResult, Level | None], ...]

    def counts_by_priority(self) -> dict[str, int]:
        """기준선 요약에 쓸 우선순위별 고유 쌍 수."""
        return dict(Counter(priority.priority for _, priority in self.pairs))


def _read_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() != timedelta(0):
        raise ValueError("state timestamps must be in UTC")
    return parsed


def _write_time(value: datetime) -> str:
    if value.utcoffset() is None:
        raise ValueError("state timestamps must include a time zone")
    return value.astimezone(UTC).isoformat()


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate JSON key")
    return result


def load_state(path: str | Path) -> AlertState | None:
    """기록 파일이 없을 때만 새 기준선이 필요하다고 판단한다."""
    try:
        with Path(path).open(encoding="utf-8") as stream:
            data = json.load(stream, object_pairs_hook=_unique_object)
        if not isinstance(data, dict) or type(data.get("version")) is not int:
            raise ValueError("invalid state version")
        if data["version"] != _VERSION:
            raise ValueError("unsupported state version")
        if not isinstance(data["entries"], dict):
            raise ValueError("invalid entries")

        entries: dict[_Key, StateEntry] = {}
        for cve_id, assets in data["entries"].items():
            if normalize_cve_id(cve_id) != cve_id or not isinstance(assets, dict):
                raise ValueError("invalid CVE entry")
            for asset_id, record in assets.items():
                if not asset_id.strip() or not isinstance(record, dict):
                    raise ValueError("invalid asset entry")
                notified_at = record["notified_at"]
                entries[cve_id, asset_id] = StateEntry(
                    level=Level(record["priority"], record["status"]),
                    first_seen=_read_time(record["first_seen"]),
                    last_seen=_read_time(record["last_seen"]),
                    notified_at=None if notified_at is None else _read_time(notified_at),
                )

        assets = _read_assets(data.get("assets", {}))
        nvd_collected_at = data.get("nvd_collected_at")
        match_rules = data.get("match_rules", 1)
        if type(match_rules) is not int or match_rules < 1:
            raise ValueError("invalid match_rules")
        return AlertState(
            baseline_at=_read_time(data["baseline_at"]),
            updated_at=_read_time(data["updated_at"]),
            entries=entries,
            nvd_collected_at=None if nvd_collected_at is None else _read_time(nvd_collected_at),
            match_rules=match_rules,
            assets=assets,
        )
    except FileNotFoundError:
        if Path(path).is_symlink():
            raise StateError(f"Cannot read alert state at {path}") from None
        return None
    except (OSError, KeyError, TypeError, ValueError, RecursionError) as exc:
        raise StateError(f"Invalid or unreadable alert state at {path}") from exc


def _text(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("expected text")
    return value


def _read_assets(data: object) -> dict[str, AssetRecord]:
    if not isinstance(data, dict):
        raise ValueError("invalid assets")
    assets = {}
    for asset_id, record in data.items():
        if not asset_id.strip() or not isinstance(record, dict) or set(record) - {
                "compared", "last_discovery", "resolved", "pending"}:
            raise ValueError("invalid asset record")
        compared, last, resolved = record["compared"], record.get("last_discovery"), record.get("resolved", [])
        pending = record.get("pending", [])
        if not isinstance(compared, str) or not compared.strip():
            raise ValueError("invalid compared version")
        if last is not None:
            required = {"banner_version", "compared", "checked_at", "status"}
            if not isinstance(last, dict) or not required <= set(last) <= required | {"declared"}:
                raise ValueError("invalid last discovery")
            declared = last.get("declared")
            last = LastDiscovery(banner_version=last["banner_version"], compared=last["compared"],
                                 checked_at=_read_time(_text(last["checked_at"])),
                                 status=last["status"], declared=None if declared is None else _text(declared))
        for values in (resolved, pending):
            if not isinstance(values, list) or any(normalize_cve_id(_text(cve)) != cve for cve in values):
                raise ValueError("invalid CVE list")
        if set(pending) - set(resolved):
            raise ValueError("pending CVE must be resolved")
        assets[asset_id] = AssetRecord(compared=compared, last_discovery=last, resolved=tuple(sorted(set(resolved))),
                                       pending=tuple(sorted(set(pending))))
    return assets


def _write_asset(record: AssetRecord) -> dict[str, object]:
    data: dict[str, object] = {"compared": record.compared}
    if record.last_discovery is not None:
        data["last_discovery"] = record.last_discovery.to_dict()
    if record.resolved:
        data["resolved"] = sorted(record.resolved)
    if record.pending:
        data["pending"] = sorted(record.pending)
    return data


def save_state(state: AlertState, path: str | Path) -> None:
    """같은 디렉터리의 임시 파일에 쓴 뒤 기록 파일을 교체한다."""
    entries: dict[str, dict[str, dict[str, str | None]]] = {}
    for (cve_id, asset_id), record in state.entries.items():
        entries.setdefault(cve_id, {})[asset_id] = {
            "priority": record.level.priority,
            "status": record.level.status,
            "first_seen": _write_time(record.first_seen),
            "last_seen": _write_time(record.last_seen),
            "notified_at": (
                None if record.notified_at is None else _write_time(record.notified_at)
            ),
        }
    data = {
        "version": _VERSION,
        "baseline_at": _write_time(state.baseline_at),
        "updated_at": _write_time(state.updated_at),
        "nvd_collected_at": (
            None if state.nvd_collected_at is None else _write_time(state.nvd_collected_at)
        ),
        "entries": entries,
        "match_rules": state.match_rules,
    }
    if state.assets:
        data["assets"] = {asset_id: _write_asset(record) for asset_id, record in sorted(state.assets.items())}

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False,
        ) as stream:
            temporary = Path(stream.name)
            json.dump(data, stream, ensure_ascii=False, indent=2, sort_keys=True)
            stream.write("\n")
        replace_file(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def plan(
    state: AlertState | None,
    pairs: Iterable[_Pair],
    should_notify: Callable[[str, str], bool],
    *,
    quiet_transitions: bool = False,
) -> Plan:
    """각 쌍의 최고 수준을 고른 뒤 필요한 알림을 정한다.

    quiet_transitions면(매칭 규칙이 바뀐 첫 실행) 기록된 쌍의 확인 필요 → 확정 전환은 알리지 않고 기록만 바꾼다.
    새 쌍과 같은 상태에서의 등급 상승은 평소대로 알린다.
    """
    selected: dict[_Key, tuple[_Pair, Level]] = {}
    for match, priority in pairs:
        key = match.cve_id, match.asset_id
        current = Level(priority.priority, match.status)
        if key not in selected or current > selected[key][1]:
            selected[key] = (match, priority), current

    unique_pairs = tuple(pair for pair, _ in selected.values())
    if state is None:
        return Plan(baseline=True, pairs=unique_pairs, to_notify=())

    notifications = []
    for key, ((match, priority), current) in selected.items():
        previous = state.entries[key].level if key in state.entries else None
        if quiet_transitions and previous is not None and previous.status != current.status:
            continue
        if should_notify(current.priority, current.status) and (
            previous is None or current > previous
        ):
            notifications.append((match, priority, previous))
    return Plan(baseline=False, pairs=unique_pairs, to_notify=tuple(notifications))


def apply(
    state: AlertState | None,
    plan: Plan,
    *,
    delivered: set[_Key],
    now: datetime,
    drop: Iterable[_Key] = (),
    match_rules: int | None = None,
) -> AlertState:
    """기준선과 전송 결과를 반영한 새 기록을 만든다.

    drop: 규칙에 따라 제외된 쌍. 기록에서 지운다(다시 매칭되면 새 쌍으로 알린다).
    match_rules: 새 기록의 매칭 규칙 버전. None이면 이전 값(없으면 1)을 그대로 둔다.
    """
    if now.utcoffset() is None:
        raise ValueError("now must include a time zone")
    now = now.astimezone(UTC)
    entries = {} if state is None else state.entries.copy()
    for key in drop:
        entries.pop(key, None)
    pending = {(match.cve_id, match.asset_id) for match, _, _ in plan.to_notify}
    for match, priority in plan.pairs:
        key = match.cve_id, match.asset_id
        sent = not plan.baseline and key in delivered
        if key in pending and not sent:
            continue
        previous = entries.get(key)
        current = Level(priority.priority, match.status)
        notified_at = previous.notified_at if previous else None
        entries[key] = StateEntry(
            level=current if previous is None else max(previous.level, current),
            first_seen=now if previous is None else previous.first_seen,
            last_seen=now,
            notified_at=now if sent else notified_at,
        )
    baseline_at = now if plan.baseline or state is None else state.baseline_at
    if match_rules is None:
        match_rules = 1 if state is None else state.match_rules
    return AlertState(
        baseline_at=baseline_at,
        updated_at=now,
        entries=entries,
        nvd_collected_at=None if state is None else state.nvd_collected_at,
        match_rules=match_rules,
        assets={} if state is None else state.assets,
    )
