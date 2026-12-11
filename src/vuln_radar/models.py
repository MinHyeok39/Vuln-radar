"""수집기가 공통으로 돌려주는 데이터 모델.

모든 수집기(KEV, NVD, EPSS)는 ``list[VulnRecord]``를 돌려준다. 레코드 하나는
"소스 하나가 CVE 하나에 대해 알려 준 내용"이다. 소스별 레코드를 cve_id로 합치는 일은
다음 단계(매칭·우선순위)에서 한다.

원칙
- 소스가 모르는 값은 None(목록이면 빈 목록)으로 둔다. 다른 소스 값을 짐작해 채우지 않는다.
- 2026-04-15부터 NVD는 대부분의 CVE에 CPE를 붙이지 않는다. 그래서 ``cpe_matches``가
  비어 있어도 vendor/product/description/assigner/references/raw로 원문 정보를 남긴다.
  매칭 단계는 CPE가 없으면 이 필드들로 대신 판단한다.
- 시각은 UTC 기준 timezone-aware ``datetime``, 날짜만 있는 값은 ``date``로 둔다.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import date, datetime
from typing import Any

SOURCE_KEV = "kev"
SOURCE_NVD = "nvd"
SOURCE_EPSS = "epss"
SOURCES = frozenset({SOURCE_KEV, SOURCE_NVD, SOURCE_EPSS})

_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def normalize_cve_id(value: str) -> str:
    """앞뒤 공백을 지우고 대문자로 바꾼다. 형식이 틀리면 ValueError."""
    cve_id = str(value).strip().upper()
    if not _CVE_ID_RE.match(cve_id):
        raise ValueError(f"invalid CVE id: {value!r}")
    return cve_id


@dataclass(slots=True)
class CpeMatch:
    """NVD configurations의 cpeMatch 한 건. 버전 범위를 NVD 표기 그대로 담는다.

    ``version``은 CPE 문자열의 version 칸이다. ``*``(전체)나 ``-``(해당 없음)이면 None이고,
    그때는 version_start_*/version_end_* 범위를 본다. 범위 값도 없으면 "모든 버전"이다.
    """

    criteria: str
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    version_start_including: str | None = None
    version_start_excluding: str | None = None
    version_end_including: str | None = None
    version_end_excluding: str | None = None
    vulnerable: bool = True
    match_criteria_id: str | None = None


@dataclass(slots=True)
class Reference:
    """참고 링크. tags는 NVD 태그(Patch, Vendor Advisory 등)이며 없으면 빈 목록."""

    url: str
    source: str | None = None
    tags: list[str] = field(default_factory=list)


@dataclass(slots=True)
class VulnRecord:
    """수집기 공통 출력 단위.

    필드별로 값을 채우는 소스
    - vendor, product: KEV(vendorProject, product), NVD(취약 CPE에서 추출. CPE가 없으면 None)
    - title: KEV vulnerabilityName
    - description: NVD 영어 설명, KEV shortDescription
    - published, last_modified: NVD
    - cvss_*: NVD(cvssMetricV31 > V30 > V40 > V2 순, 같은 버전이면 Primary 우선)
    - cpe_matches: NVD configurations. 없으면 빈 목록
    - cwes: NVD weaknesses, KEV cwes
    - in_kev, kev_*: KEV. NVD 레코드도 cisaExploitAdd가 있으면 in_kev=True와 kev_date_added를 채운다
    - epss_*: EPSS
    - assigner: NVD sourceIdentifier(CVE를 발급한 CNA). CPE가 없을 때 벤더 단서가 된다
    - vuln_status: NVD vulnStatus(Analyzed, Awaiting Analysis, Deferred 등)
    - raw: 소스가 준 원본 항목 그대로(NVD는 vulnerabilities[].cve, KEV는 vulnerabilities[],
      EPSS는 data[]). 위 필드로 옮기지 못한 정보도 여기에 남는다
    """

    cve_id: str
    source: str
    vendor: str | None = None
    product: str | None = None
    title: str | None = None
    description: str | None = None
    published: datetime | None = None
    last_modified: datetime | None = None
    cvss_score: float | None = None
    cvss_severity: str | None = None
    cvss_version: str | None = None
    cvss_vector: str | None = None
    cpe_matches: list[CpeMatch] = field(default_factory=list)
    cwes: list[str] = field(default_factory=list)
    in_kev: bool = False
    kev_date_added: date | None = None
    kev_due_date: date | None = None
    kev_known_ransomware: bool | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    epss_date: date | None = None
    references: list[Reference] = field(default_factory=list)
    assigner: str | None = None
    vuln_status: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.cve_id = normalize_cve_id(self.cve_id)
        if self.source not in SOURCES:
            raise ValueError(f"unknown source: {self.source!r}")

    @property
    def has_cpe(self) -> bool:
        return bool(self.cpe_matches)

    def to_dict(self) -> dict[str, Any]:
        """JSON으로 바로 직렬화할 수 있는 dict. 날짜·시각은 ISO 8601 문자열로 바꾼다."""
        return _jsonable(asdict(self))


def _jsonable(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value
