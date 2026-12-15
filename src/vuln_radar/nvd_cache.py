"""KEV 이름 일치 건의 NVD CVE ID 재조회 결과 저장(nvd_cache.json, bot-state 브랜치에 state.json과 함께 둔다).

- CVE마다 조회 시각과 NVD 원본 응답(vulnerabilities[].cve)을 저장한다. NVD에 없거나 Rejected면 cve는 null.
- 저장 결과가 있으면 다시 조회하지 않는다. config.yaml ``nvd_requery.cache_days``(30일)가 지난 결과는,
  기록에 없는 새 (CVE, 자산) 조합이 그 CVE를 필요로 할 때 다시 조회한다.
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

    def record(self, cve_id: str) -> VulnRecord | None:
        """저장된 원본을 수집기와 같은 방식(nvd.parse)으로 VulnRecord로 바꾼다. 없으면 None."""
        entry = self.entries.get(cve_id)
        if entry is None or entry.cve is None:
            return None
        records = nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": entry.cve}]})
        return records[0] if records else None


def load_cache_days(config_path: str | Path) -> int:
    """config.yaml의 nvd_requery.cache_days. 절이 없으면 기본 30일."""
    with Path(config_path).open(encoding="utf-8") as stream:
        data = yaml.safe_load(stream) or {}
    section = data.get("nvd_requery")
    if section is None:
        return DEFAULT_CACHE_DAYS
    if not isinstance(section, dict) or set(section) - {"cache_days"}:
        raise ValueError("nvd_requery: cache_days만 둘 수 있습니다")
    days = section.get("cache_days", DEFAULT_CACHE_DAYS)
    if isinstance(days, bool) or not isinstance(days, int) or days < 0:
        raise ValueError("nvd_requery.cache_days: 0 이상의 정수여야 합니다")
    return days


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
