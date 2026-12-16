"""KISA 보안공지 누적 기록(kisa_notices.json)과 기록·대시보드 연결. 표시 전용.

- 파일은 알림 기록(state.json)과 같은 폴더(bot-state 브랜치)에 둔다. 공지마다 id, 제목, 게시 시각, CVE ID 목록,
  처음 본 시각을 두고, 수집 상태(status, fetched_at, last_ok_at, since)를 같이 둔다. 본문은 저장하지 않는다.
- 첫 실행부터 쌓인다. 피드는 최근 10건뿐이라 그 전 공지는 없다(since = 처음 수집에 성공한 시각).
  게시 시각이 config.yaml kisa.retention_days(기본 180일)보다 오래된 공지는 지운다.
- 수집이 실패하면 공지 목록은 그대로 두고 상태만 failed로 바꾼다.
- 이 모듈의 값은 매칭·우선순위·알림 판단·state.json·LLM 입력 어디에도 쓰지 않는다. 쓰는 곳은 dashboard.json의
  kisa·items[].kisa와 슬랙 알림 맨 아래 줄의 링크뿐이다.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

import yaml

from .collectors.kisa import MAX_CVES, Notice, clean_title, find_cve_ids, is_notice_id
from .fsutil import replace_file

KISA_FILE = "kisa_notices.json"
FILE_VERSION = 1
DEFAULT_RETENTION_DAYS = 180
MAX_RETENTION_DAYS = 3650
STATUS_OK = "ok"
STATUS_FAILED = "failed"
STATUSES = (STATUS_OK, STATUS_FAILED)
BULK_CVES = 20        # CVE가 이보다 많은 공지는 정기 공지(여러 제품 묶음)로 표시한다
LINKED_NOTICES = 3    # 기록 한 건에 붙이는 공지 수(최근 순)
CARD_NOTICES = 30     # 대시보드 카드에 싣는 공지 수(최근 순)
MAX_NOTICES = 2000    # 기록에 두는 공지 수 상한(최근 순으로 남김)
FUTURE_SLACK = timedelta(days=1)  # 게시 시각이 지금보다 이만큼 넘게 앞서면 버린다(보존 기한이 듣지 않게 되는 것을 막음)
KIND_CVE = "cve"
KIND_NO_CVE = "no_cve"


class KisaStoreError(RuntimeError):
    """kisa_notices.json을 읽을 수 없다."""


@dataclass(frozen=True, slots=True)
class KisaSettings:
    """config.yaml kisa 절. enabled=False면 요청하지 않고 카드·링크도 만들지 않는다."""

    enabled: bool = True
    retention_days: int = DEFAULT_RETENTION_DAYS


def load_settings(config_path: str | Path) -> KisaSettings:
    """config.yaml의 kisa.enabled(기본 true), kisa.retention_days(기본 180). 절이 없으면 기본값."""
    with Path(config_path).open(encoding="utf-8") as stream:
        data = yaml.safe_load(stream) or {}
    section = data.get("kisa") if isinstance(data, dict) else None
    if section is None:
        return KisaSettings()
    if not isinstance(section, dict) or set(section) - {"enabled", "retention_days"}:
        raise ValueError("kisa: enabled, retention_days만 둘 수 있습니다")
    enabled = section.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ValueError("kisa.enabled: true 또는 false여야 합니다")
    days = section.get("retention_days", DEFAULT_RETENTION_DAYS)
    if isinstance(days, bool) or not isinstance(days, int) or not 1 <= days <= MAX_RETENTION_DAYS:
        raise ValueError(f"kisa.retention_days: 1 이상 {MAX_RETENTION_DAYS} 이하의 정수여야 합니다")
    return KisaSettings(enabled=enabled, retention_days=days)


@dataclass(slots=True)
class NoticeIndex:
    """누적 기록. status는 마지막 수집 결과(ok, failed, 아직 없으면 None)."""

    notices: dict[str, Notice] = field(default_factory=dict)
    status: str | None = None
    fetched_at: datetime | None = None   # 마지막으로 수집을 시도한 시각
    last_ok_at: datetime | None = None   # 마지막으로 수집에 성공한 시각
    since: datetime | None = None        # 누적을 시작한 시각(처음 성공한 수집)

    def newest_first(self) -> list[Notice]:
        return sorted(self.notices.values(), key=lambda n: (n.published, n.id), reverse=True)


def _iso(value: datetime | None) -> str | None:
    return None if value is None else value.astimezone(UTC).replace(microsecond=0).isoformat()


def _when(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return None if parsed.utcoffset() is None else parsed.astimezone(UTC)


def load_index(path: str | Path) -> NoticeIndex:
    """파일이 없으면 빈 기록. 파일 전체를 읽을 수 없으면 KisaStoreError. 형식이 맞지 않는 공지는 그 공지만 버린다.

    id는 여기서도 다시 확인한다(링크는 확인된 id로만 만든다). 제목과 CVE ID도 수집 때와 같은 규칙으로 다시 거른다.
    """
    path = Path(path)
    if not path.exists():
        return NoticeIndex()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("version") != FILE_VERSION:
            raise ValueError("unsupported version")
        raw_notices = data.get("notices")
        fetch = data.get("fetch")
        if not isinstance(raw_notices, dict) or not isinstance(fetch, dict):
            raise ValueError("unexpected layout")
    except (OSError, ValueError) as exc:
        raise KisaStoreError("kisa_notices.json을 읽을 수 없음") from exc
    notices = {}
    for notice_id, item in raw_notices.items():
        published = _when(item.get("published")) if isinstance(item, dict) else None
        if not is_notice_id(notice_id) or published is None:
            continue
        cves = item.get("cve_ids")
        cve_ids = find_cve_ids(" ".join(c for c in cves if isinstance(c, str))) if isinstance(cves, list) else ()
        notices[notice_id] = Notice(id=notice_id, title=clean_title(item.get("title")), published=published,
                                    cve_ids=cve_ids[:MAX_CVES], first_seen=_when(item.get("first_seen")))
    status = fetch.get("status")
    return NoticeIndex(notices=notices, status=status if status in STATUSES else None,
                       fetched_at=_when(fetch.get("fetched_at")), last_ok_at=_when(fetch.get("last_ok_at")),
                       since=_when(fetch.get("since")))


def save_index(index: NoticeIndex, path: str | Path) -> None:
    """같은 폴더의 임시 파일에 쓴 뒤 바꾼다. 공지 하나가 한 줄(id순)."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fetch = {"status": index.status, "fetched_at": _iso(index.fetched_at), "last_ok_at": _iso(index.last_ok_at),
             "since": _iso(index.since)}
    lines = []
    for notice_id in sorted(index.notices):
        notice = index.notices[notice_id]
        item = {"title": notice.title, "published": _iso(notice.published), "cve_ids": list(notice.cve_ids),
                "first_seen": _iso(notice.first_seen)}
        lines.append(f"    {json.dumps(notice_id)}: "
                     f"{json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(',', ':'))}")
    body = "{\n" + ",\n".join(lines) + "\n  }" if lines else "{}"
    text = (f'{{\n  "version": {FILE_VERSION},\n'
            f'  "fetch": {json.dumps(fetch, sort_keys=True)},\n'
            f'  "notices": {body}\n}}\n')
    temporary = None
    try:
        with NamedTemporaryFile("w", encoding="utf-8", newline="\n", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(text)
        replace_file(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def merge(index: NoticeIndex, notices: Iterable[Notice], *, now: datetime,
          retention_days: int = DEFAULT_RETENTION_DAYS) -> tuple[NoticeIndex, int]:
    """수집에 성공한 공지를 기록에 합친다. 돌려주는 값: (새 기록, 새로 들어온 공지 수).

    - 이미 있는 id는 제목·게시 시각·CVE 목록을 피드 값으로 바꾸고 처음 본 시각은 그대로 둔다(공지가 고쳐지는 경우).
    - 게시 시각이 보존 기한보다 오래됐거나 지금보다 하루 넘게 앞선 공지는 두지 않는다. 수가 상한을 넘으면 최근 것만 남긴다.
    """
    now = now.astimezone(UTC)
    merged = dict(index.notices)
    for notice in notices:
        if notice.published > now + FUTURE_SLACK:
            continue
        old = merged.get(notice.id)
        merged[notice.id] = replace(notice, first_seen=old.first_seen if old and old.first_seen else now)
    cutoff = now - timedelta(days=retention_days)
    kept = sorted((n for n in merged.values() if n.published >= cutoff),
                  key=lambda n: (n.published, n.id), reverse=True)[:MAX_NOTICES]
    result = NoticeIndex(notices={n.id: n for n in kept}, status=STATUS_OK, fetched_at=now, last_ok_at=now,
                         since=index.since or now)
    return result, sum(1 for notice_id in result.notices if notice_id not in index.notices)


def mark_failed(index: NoticeIndex, now: datetime) -> NoticeIndex:
    """수집 실패: 공지 목록과 마지막 성공 시각은 그대로 두고 상태만 바꾼다."""
    return replace(index, status=STATUS_FAILED, fetched_at=now.astimezone(UTC))


# ---------------------------------------------------------------- 기록·대시보드 연결(표시용)


def notices_by_cve(index: NoticeIndex | None) -> dict[str, list[Notice]]:
    """CVE ID → 그 CVE가 나온 공지(최근 게시 순)."""
    found: dict[str, list[Notice]] = {}
    if index is not None:
        for notice in index.newest_first():
            for cve_id in notice.cve_ids:
                found.setdefault(cve_id, []).append(notice)
    return found


def newest_notice(by_cve: Mapping[str, list[Notice]], cve_id: str) -> Notice | None:
    notices = by_cve.get(cve_id)
    return notices[0] if notices else None


def item_links(by_cve: Mapping[str, list[Notice]], cve_id: str) -> dict[str, Any] | None:
    """dashboard.json items[].kisa: 이 CVE가 나온 공지 수(total)와 최근 3건. 없으면 None(키를 두지 않는다)."""
    notices = by_cve.get(cve_id)
    if not notices:
        return None
    return {
        "total": len(notices),
        "notices": [
            {"id": n.id, "published": _iso(n.published), "title": n.title, "cve_count": len(n.cve_ids),
             "bulk": len(n.cve_ids) > BULK_CVES}
            for n in notices[:LINKED_NOTICES]
        ],
    }


def dashboard_field(index: NoticeIndex, pairs: Iterable[tuple[str, str]]) -> dict[str, Any]:
    """dashboard.json kisa: 수집 상태, 누적 시작 시각, 최근 공지 30건.

    pairs는 대시보드 항목의 (CVE, 자산 id)다. 공지마다 그 CVE를 가진 항목 수(matched_records)와 자산 수
    (matched_assets)를 센다. kind는 CVE ID가 있으면 "cve", 없으면 "no_cve"(목록에만 보이고 연결은 없다).
    """
    assets_by_cve: dict[str, list[str]] = {}
    for cve_id, asset_id in pairs:
        assets_by_cve.setdefault(cve_id, []).append(asset_id)
    notices = []
    for notice in index.newest_first()[:CARD_NOTICES]:
        matched = [asset for cve_id in notice.cve_ids for asset in assets_by_cve.get(cve_id, ())]
        notices.append({
            "id": notice.id, "title": notice.title, "published": _iso(notice.published),
            "cve_count": len(notice.cve_ids), "matched_records": len(matched), "matched_assets": len(set(matched)),
            "kind": KIND_CVE if notice.cve_ids else KIND_NO_CVE,
        })
    return {
        "status": index.status,
        "fetched_at": _iso(index.fetched_at),
        "last_ok_at": _iso(index.last_ok_at),
        "since": _iso(index.since),
        "total": len(index.notices),
        "notices": notices,
    }
