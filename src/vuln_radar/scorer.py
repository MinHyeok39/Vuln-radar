"""수집 레코드를 CVE별로 합쳐 대응 우선순위를 계산한다."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

import yaml

from .models import (
    PRIORITY_HIGH,
    PRIORITY_LOW,
    PRIORITY_MEDIUM,
    PRIORITY_UNSCORED,
    PRIORITY_URGENT,
    PriorityResult,
    VulnRecord,
    normalize_cve_id,
)


@dataclass(frozen=True)
class ScoringConfig:
    high_epss_min: float = 0.1
    high_cvss_min: float = 9.0
    medium_cvss_min: float = 7.0


def _check_keys(value: object, path: str, expected: set[str]) -> dict:
    if not isinstance(value, dict):
        raise ValueError(f"{path}: 설정 항목을 매핑으로 지정해야 합니다")
    for key in value:
        if key not in expected:
            raise ValueError(f"{path}.{key}: 알 수 없는 설정 항목입니다")
    missing = expected - value.keys()
    if missing:
        key = min(missing)
        raise ValueError(f"{path}.{key}: 필수 설정 항목입니다")
    return value


def _threshold(value: object, path: str, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{path}: 숫자여야 합니다")
    if not 0 <= value <= maximum:
        raise ValueError(f"{path}: 0 이상 {maximum} 이하여야 합니다")
    return float(value)


def load_config(path: str | Path) -> ScoringConfig:
    with Path(path).open(encoding="utf-8") as stream:
        data = yaml.safe_load(stream)
    if not isinstance(data, dict) or "priority" not in data:
        raise ValueError("priority: 필수 설정 항목입니다")
    priority = _check_keys(data["priority"], "priority", {"high", "medium"})
    high = _check_keys(priority["high"], "priority.high", {"epss_min", "cvss_min"})
    medium = _check_keys(priority["medium"], "priority.medium", {"cvss_min"})
    return ScoringConfig(
        high_epss_min=_threshold(high["epss_min"], "priority.high.epss_min", 1),
        high_cvss_min=_threshold(high["cvss_min"], "priority.high.cvss_min", 10),
        medium_cvss_min=_threshold(medium["cvss_min"], "priority.medium.cvss_min", 10),
    )


def _priority_reasons(
    in_kev: bool,
    ransomware: bool,
    epss: float | None,
    cvss: float | None,
    config: ScoringConfig,
) -> tuple[str, list[str]]:
    if in_kev:
        reasons = ["KEV 포함"]
        if ransomware:
            reasons.append("랜섬웨어 캠페인 사용 Known")
        return PRIORITY_URGENT, reasons

    reasons = []
    if epss is not None and epss >= config.high_epss_min:
        reasons.append(f"EPSS {epss} >= {config.high_epss_min}")
    if cvss is not None and cvss >= config.high_cvss_min:
        reasons.append(f"CVSS {cvss} >= {config.high_cvss_min}")
    if reasons:
        return PRIORITY_HIGH, reasons
    if cvss is not None and cvss >= config.medium_cvss_min:
        return PRIORITY_MEDIUM, [f"CVSS {cvss} >= {config.medium_cvss_min}"]
    if epss is None and cvss is None:
        return PRIORITY_UNSCORED, ["EPSS·CVSS 모두 없음"]

    values = [
        f"{name} {value}"
        for name, value in (("CVSS", cvss), ("EPSS", epss))
        if value is not None
    ]
    return PRIORITY_LOW, [", ".join(values)]


def score_cve(
    cve_id: str, records: Iterable[VulnRecord], config: ScoringConfig
) -> PriorityResult:
    records = list(records)
    in_kev = any(record.in_kev is True for record in records)
    ransomware = in_kev and any(record.kev_known_ransomware is True for record in records)
    epss = max(
        (record.epss_score for record in records if record.epss_score is not None),
        default=None,
    )
    cvss = max(
        (record.cvss_score for record in records if record.cvss_score is not None),
        default=None,
    )
    priority, reasons = _priority_reasons(in_kev, ransomware, epss, cvss, config)
    return PriorityResult(
        cve_id=cve_id,
        priority=priority,
        reasons=reasons,
        ransomware=ransomware,
        in_kev=in_kev,
        epss_score=epss,
        cvss_score=cvss,
    )


def score(
    records: Iterable[VulnRecord], config: ScoringConfig
) -> dict[str, PriorityResult]:
    by_cve: dict[str, list[VulnRecord]] = defaultdict(list)
    for record in records:
        by_cve[normalize_cve_id(record.cve_id)].append(record)
    return {cve_id: score_cve(cve_id, group, config) for cve_id, group in by_cve.items()}
