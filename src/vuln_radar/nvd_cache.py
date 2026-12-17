"""KEV 이름 일치 건의 NVD CVE ID 재조회 결과 저장(nvd_cache.json, bot-state 브랜치에 state.json과 함께 둔다).

- CVE마다 조회 시각과 NVD 원본 응답(vulnerabilities[].cve)을 저장한다. NVD에 없거나 Rejected면 cve는 null.
- 저장 결과가 있으면 다시 조회하지 않는다. config.yaml ``nvd_requery.cache_days``(30일)가 지난 결과는,
  기록에 없는 새 (CVE, 자산) 조합이 그 CVE를 필요로 할 때 다시 조회한다.
- 수정분 갱신: 저장 결과가 있는 CVE가 NVD 수정분에 다시 오면 그 레코드와 그 실행 시각으로 바꾼다(pipeline, 없음으로
  저장된 것 포함). 바꾸지 않으면 수정분에서 빠진 다음 실행부터 점수가 붙기 전의 옛 레코드로 되돌아간다.
- 분석 전 레코드: vulnStatus가 Received·Awaiting Analysis·Undergoing Analysis인 레코드는 점수·CPE가 아직 없을 수 있다.
  ``nvd_requery.unanalyzed_cache_days``(1일)가 지나면 없는 것으로 보고 CVE ID로 다시 조회한다(is_stale_unanalyzed).
  다시 조회하기 전까지는 저장된 레코드를 그대로 쓴다. Analyzed·Modified·Deferred와 없음(null)은 위 30일 규칙 그대로다.
- 파일은 CVE 하나가 한 줄인 JSON이다(키 정렬). 그래서 bot-state의 diff가 CVE 단위로 보인다.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any

import yaml

from .collectors import nvd
from .fsutil import replace_file
from .models import VulnRecord, normalize_cve_id

CACHE_VERSION = 1
DEFAULT_CACHE_DAYS = 30
DEFAULT_UNANALYZED_CACHE_DAYS = 1
# NVD가 아직 분석을 끝내지 않은 상태. 점수·CPE가 나중에 붙으므로 저장 결과를 오래 믿지 않는다.
UNANALYZED_STATUSES = frozenset({"Received", "Awaiting Analysis", "Undergoing Analysis"})
_SECTION_KEYS = ("cache_days", "unanalyzed_cache_days")


class CacheError(RuntimeError):
    """저장 파일을 읽거나 해석할 수 없다."""


@dataclass(frozen=True)
class CacheEntry:
    fetched_at: datetime
    cve: dict[str, Any] | None


@dataclass
class NvdCache:
    entries: dict[str, CacheEntry] = field(default_factory=dict)

    def put(self, cve_id: str, cve: dict[str, Any] | None, now: datetime) -> None:
        self.entries[normalize_cve_id(cve_id)] = CacheEntry(now.astimezone(UTC), cve)

    def is_fresh(self, cve_id: str, now: datetime, max_age_days: int) -> bool:
        entry = self.entries.get(cve_id)
        return entry is not None and now - entry.fetched_at <= timedelta(days=max_age_days)

    def is_stale_unanalyzed(self, cve_id: str, now: datetime, max_age_days: int) -> bool:
        """분석 전 상태(UNANALYZED_STATUSES)의 레코드로 저장된 지 max_age_days일이 넘었으면 참.

        항목이 없거나 없음(null)으로 저장된 것, 분석이 끝난 레코드는 거짓이다(is_fresh의 기간 규칙을 따른다)."""
        entry = self.entries.get(cve_id)
        if entry is None or entry.cve is None:
            return False
        return (entry.cve.get("vulnStatus") in UNANALYZED_STATUSES
                and now - entry.fetched_at > timedelta(days=max_age_days))

    def record(self, cve_id: str) -> VulnRecord | None:
        """저장된 원본을 수집기와 같은 방식(nvd.parse)으로 VulnRecord로 바꾼다. 없으면 None."""
        entry = self.entries.get(cve_id)
        if entry is None or entry.cve is None:
            return None
        records = nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": entry.cve}]})
        return records[0] if records else None


def _requery_days(config_path: str | Path, key: str, default: int) -> int:
    with Path(config_path).open(encoding="utf-8") as stream:
        data = yaml.safe_load(stream) or {}
    section = data.get("nvd_requery")
    if section is None:
        return default
    if not isinstance(section, dict) or set(section) - set(_SECTION_KEYS):
        raise ValueError(f"nvd_requery: {', '.join(_SECTION_KEYS)}만 둘 수 있습니다")
    days = section.get(key, default)
    if isinstance(days, bool) or not isinstance(days, int) or days < 0:
        raise ValueError(f"nvd_requery.{key}: 0 이상의 정수여야 합니다")
    return days


def load_cache_days(config_path: str | Path) -> int:
    """config.yaml의 nvd_requery.cache_days. 절이나 값이 없으면 기본 30일."""
    return _requery_days(config_path, "cache_days", DEFAULT_CACHE_DAYS)


def load_unanalyzed_cache_days(config_path: str | Path) -> int:
    """config.yaml의 nvd_requery.unanalyzed_cache_days(분석 전 레코드를 믿는 기간). 절이나 값이 없으면 기본 1일."""
    return _requery_days(config_path, "unanalyzed_cache_days", DEFAULT_UNANALYZED_CACHE_DAYS)


def load_cache(path: str | Path) -> NvdCache:
    """파일이 없으면 빈 저장소. 깨졌으면 CacheError(조용히 비우면 재조회가 몰려 시간 초과가 날 수 있다)."""
    path = Path(path)
    if not path.exists():
        return NvdCache()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("version") != CACHE_VERSION:
            raise ValueError("unsupported cache version")
        entries = {}
        for cve_id, item in data["entries"].items():
            if normalize_cve_id(cve_id) != cve_id:
                raise ValueError("invalid CVE id")
            fetched_at = datetime.fromisoformat(item["fetched_at"])
            if fetched_at.utcoffset() is None:
                raise ValueError("fetched_at needs a time zone")
            cve = item["cve"]
            if cve is not None and (not isinstance(cve, dict) or cve.get("id") != cve_id):
                raise ValueError("cached CVE does not match its key")
            entries[cve_id] = CacheEntry(fetched_at.astimezone(UTC), cve)
        return NvdCache(entries)
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        raise CacheError(f"Invalid or unreadable NVD cache at {path}") from exc


def save_cache(cache: NvdCache, path: str | Path) -> None:
    """같은 폴더의 임시 파일에 쓴 뒤 바꾼다. CVE 하나가 한 줄."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = []
    for cve_id in sorted(cache.entries):
        entry = cache.entries[cve_id]
        item = {"fetched_at": entry.fetched_at.astimezone(UTC).isoformat(), "cve": entry.cve}
        lines.append(f"    {json.dumps(cve_id)}: {json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(',', ':'))}")
    body = ",\n".join(lines)
    text = f'{{\n  "version": {CACHE_VERSION},\n  "entries": {{\n{body}\n  }}\n}}\n' if lines else \
        f'{{\n  "version": {CACHE_VERSION},\n  "entries": {{}}\n}}\n'
    temporary = None
    try:
        with NamedTemporaryFile("w", encoding="utf-8", newline="\n", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(text)
        replace_file(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
