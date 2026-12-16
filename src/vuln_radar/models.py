"""vuln-radar 공통 데이터 모델.

수집 단계
    모든 수집기(KEV, NVD, EPSS)는 ``list[VulnRecord]``를 돌려준다. 레코드 하나는
    "소스 하나가 CVE 하나에 대해 알려 준 내용"이다. 소스별 레코드는 합치지 않은 채로
    매칭(matcher)과 우선순위(scorer)에 넘기고, 두 모듈이 각자 cve_id로 묶어서 쓴다.

매칭·우선순위 단계
    - ``Asset``/``AssetAlias``: assets.yaml의 자산 하나와 그 자산의 다른 표기(KEV·CNA·CPE).
    - ``MatchResult``: (CVE, 자산) 한 쌍이 어떤 근거로 매칭됐는지(확정·확인 필요).
    - ``Exclusion``: 이름은 맞았지만 규칙에 따라 제외한 쌍과 그 사유. 알리지 않고 대시보드에만 남긴다.
    - ``PriorityResult``: CVE 하나의 우선순위와 그 이유.

알림 단계
    - ``Alert``: 알릴 (CVE, 자산) 한 쌍. 채널(슬랙 등)과 상관없는 내용만 담는다.
    - ``BaselineNotice``: 첫 실행에서 기준선을 기록했다는 요약 한 건.

원칙
- 소스가 모르는 값은 None(목록이면 빈 목록)으로 둔다. 다른 소스 값을 짐작해 채우지 않는다.
- 2026-04-15부터 NVD는 대부분의 CVE에 CPE를 붙이지 않는다. 그래서 ``cpe_matches``가
  비어 있어도 CNA가 준 영향 제품 정보를 ``affected``에 정식 필드로 옮기고,
  vendor/product/description/assigner/references/raw로 원문 정보를 남긴다.
  매칭 단계는 CPE가 없으면 ``affected``로 대신 판단한다.
- 시각은 UTC 기준 timezone-aware ``datetime``, 날짜만 있는 값은 ``date``로 둔다.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, date, datetime, timedelta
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
    ``update``는 update 칸(예: exchange_server:2019:``cumulative_update_13``). ``*``이면 None, ``-``는 그대로 둔다.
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
    update: str | None = None


AFFECTED_STATUSES = frozenset({"affected", "unaffected", "unknown"})


@dataclass(slots=True)
class AffectedVersion:
    """CNA가 준 버전 항목 하나(CVE JSON 5.x ``versions[]``). 값은 원문 표기 그대로 둔다.

    - ``less_than``과 ``less_than_or_equal``이 모두 None이면 ``version`` 한 버전만 가리킨다.
    - 둘 중 하나가 있으면 ``version`` 이상, 상한 미만(``less_than``) 또는 이하
      (``less_than_or_equal``) 범위다. 상한 ``*``은 "끝 없음"이고, ``version`` ``0``은
      흔히 "처음부터"라는 뜻으로 쓰인다.
    - ``status``: affected, unaffected, unknown 중 하나(``AFFECTED_STATUSES``).
    - ``version_type``: CNA가 적은 버전 체계(semver, custom, git, rpm 등). 없으면 None.
    - ``changes`` 등 여기 없는 키는 VulnRecord.raw에 남아 있다.
    """

    version: str
    status: str
    less_than: str | None = None
    less_than_or_equal: str | None = None
    version_type: str | None = None


@dataclass(slots=True)
class AffectedProduct:
    """CNA가 밝힌 영향 제품 하나. NVD 응답의 ``affected[].affectedData[]`` 한 건이다.

    - ``source``: 그 항목이 들어 있던 ``affected[]`` 묶음의 ``source``(CNA 식별자).
    - ``vendor``, ``product``: CNA 표기 그대로. 없으면 None.
    - ``package_name``: ``packageName``(패키지 생태계 이름). 없으면 None.
    - ``purl``: ``packageURL``. 없으면 None.
    - ``default_status``: ``defaultStatus``. ``versions``에 없는 버전의 상태다
      (affected, unaffected, unknown). 없으면 None.
    - ``versions``: ``versions[]``. 없으면 빈 목록.
    """

    source: str | None = None
    vendor: str | None = None
    product: str | None = None
    package_name: str | None = None
    purl: str | None = None
    default_status: str | None = None
    versions: list[AffectedVersion] = field(default_factory=list)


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
    - affected: NVD affected[].affectedData[](CNA 영향 제품: vendor, product, 버전 범위, purl).
      없으면 빈 목록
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
    affected: list[AffectedProduct] = field(default_factory=list)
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


# ---------------------------------------------------------------------------
# 자산
# ---------------------------------------------------------------------------

ALIAS_SOURCE_KEV = "kev"
ALIAS_SOURCE_CNA = "cna"
ALIAS_SOURCE_CPE = "cpe"
ALIAS_SOURCES = frozenset({ALIAS_SOURCE_KEV, ALIAS_SOURCE_CNA, ALIAS_SOURCE_CPE})


def _require_text(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value


@dataclass(slots=True)
class AssetAlias:
    """자산을 가리키는 다른 표기 하나(assets.yaml의 ``aliases[]`` 항목).

    - ``source``: 이 표기를 쓰는 곳.
      kev = KEV vendorProject/product, cna = NVD affected[].affectedData[]의 vendor/product,
      cpe = CPE 2.3 문자열의 vendor/product 칸(밑줄 표기 그대로).
    - ``vendor``, ``product``: 그 소스에 나온 표기 그대로 적는다. 비교 전 정규화는 matcher가 한다.
    - ``evidence``: 이 표기를 실제 데이터에서 확인한 근거(그 표기가 나온 CVE ID 등).
      근거 없는 별칭은 두지 않는다.
    """

    source: str
    vendor: str
    product: str
    evidence: str

    def __post_init__(self) -> None:
        if self.source not in ALIAS_SOURCES:
            raise ValueError(f"unknown alias source: {self.source!r}")
        _require_text(self.vendor, "alias vendor")
        _require_text(self.product, "alias product")
        _require_text(self.evidence, "alias evidence")


ASSET_GROUPS = ("endpoint", "server", "network")

DISCOVER_HTTP = "http_server_header"  # HTTP 응답 Server 헤더(예: Apache/2.4.58 (Unix))
DISCOVER_SSH = "ssh_banner"           # SSH 식별 문자열(예: SSH-2.0-OpenSSH_9.3p1)
DISCOVER_TYPES = (DISCOVER_HTTP, DISCOVER_SSH)
DISCOVERY_OK = "ok"                    # 배너에서 버전을 읽었다(업스트림 표기)
DISCOVERY_DISTRO = "distro"            # 읽었지만 배포판 패키지 표기다(백포트 가능성 → 확정을 확인 필요로 낮춘다)
DISCOVERY_UNREACHABLE = "unreachable"  # 접속 불가·시간 초과
DISCOVERY_UNPARSED = "unparsed"        # 배너 형식을 모름
DISCOVERY_MISMATCH = "mismatch"        # 배너의 제품이 이 자산 이름과 다름
DISCOVERY_STATUSES = (DISCOVERY_OK, DISCOVERY_DISTRO, DISCOVERY_UNREACHABLE, DISCOVERY_UNPARSED, DISCOVERY_MISMATCH)
LAST_DISCOVERY_MAX_AGE = timedelta(days=7)  # 자동 확인이 실패하면 이 기간 안의 마지막 성공값으로 비교한다
_HOST = re.compile(r"[A-Za-z0-9.:\[\]_-]{1,253}")


@dataclass(frozen=True, slots=True)
class DiscoverSpec:
    """assets.yaml ``discover``: 실제 서비스에서 버전을 읽는 방법. 회사가 자기 서버 주소를 넣으면 같은 방식으로 동작한다.

    - ``http_server_header``: ``url``(http:// 또는 https://, 계정 정보 없이)에 HEAD 요청을 보내 Server 헤더를 읽는다.
    - ``ssh_banner``: ``host``·``port``(기본 22)에 접속해 서버 식별 문자열 한 줄만 읽는다(로그인하지 않는다).
    """

    type: str
    url: str | None = None
    host: str | None = None
    port: int | None = None

    def __post_init__(self) -> None:
        if self.type not in DISCOVER_TYPES:
            raise ValueError(f"discover type must be one of {', '.join(DISCOVER_TYPES)}")
        if self.type == DISCOVER_HTTP:
            if self.host is not None or self.port is not None:
                raise ValueError("discover http_server_header takes url only")
            if not isinstance(self.url, str) or not re.fullmatch(r"https?://[^\s@/?#]{1,253}(?:[/?][^\s]{0,200})?", self.url):
                raise ValueError("discover url must be http(s)://host[:port]/path without credentials or spaces")
        else:
            if self.url is not None:
                raise ValueError("discover ssh_banner takes host and port only")
            if not isinstance(self.host, str) or not _HOST.fullmatch(self.host):
                raise ValueError("discover host must be a host name or IP address")
            port = 22 if self.port is None else self.port
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                raise ValueError("discover port must be 1-65535")
            object.__setattr__(self, "port", port)

    @classmethod
    def from_dict(cls, value: Any) -> DiscoverSpec:
        if not isinstance(value, dict):
            raise ValueError("discover must be a mapping")
        unknown = set(value) - {"type", "url", "host", "port"}
        if unknown:
            raise ValueError(f"discover: unknown keys {', '.join(sorted(map(str, unknown)))}")
        return cls(**value)

    def target(self) -> str:
        """기록·로그용 대상 표기(url 또는 host:port)."""
        return self.url if self.type == DISCOVER_HTTP else f"{self.host}:{self.port}"


@dataclass(frozen=True, slots=True)
class LastDiscovery:
    """마지막으로 성공한 자동 확인(state.json assets[].last_discovery). 배너 값과 비교에 쓴 값을 따로 둔다.

    - ``banner_version``: 배너에서 읽은 버전(예: 9.3). ``compared``: 그때 매칭에 쓴 버전(예: 더 자세한 선언값 9.3p1).
      자동 확인이 실패하면 ``compared``로 비교한다.
    - ``status``: ok 또는 distro(배포판 패키지 배너면 실패한 실행에서도 확정을 확인 필요로 낮춘다).
    - ``declared``: 그때의 선언값(assets.yaml version). 그 뒤 선언값을 고쳤으면 마지막 성공값 대신 선언값으로 비교한다.
      이 필드가 생기기 전 기록은 None(바뀌었는지 알 수 없어 비교값을 쓴다).
    """

    banner_version: str
    compared: str
    checked_at: datetime
    status: str
    declared: str | None = None

    def __post_init__(self) -> None:
        if self.status not in (DISCOVERY_OK, DISCOVERY_DISTRO):
            raise ValueError(f"last discovery status must be ok or distro: {self.status!r}")
        for name in ("banner_version", "compared"):
            if not isinstance(getattr(self, name), str) or not getattr(self, name).strip():
                raise ValueError(f"last discovery {name} must be text")
        if self.checked_at.utcoffset() is None:
            raise ValueError("last discovery time must include a time zone")

    def to_dict(self) -> dict[str, Any]:
        data = {"banner_version": self.banner_version, "compared": self.compared,
                "checked_at": self.checked_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
                "status": self.status}
        if self.declared is not None:
            data["declared"] = self.declared
        return data

    def declared_changed(self, declared: str) -> bool:
        """마지막 성공 뒤 assets.yaml 선언값이 바뀌었는지(모르면 False)."""
        return self.declared is not None and self.declared != declared


@dataclass(frozen=True, slots=True)
class Discovery:
    """자동 확인 한 번의 결과. 실행 중에만 Asset.discovery에 붙고, dashboard.json assets[].discovery로 남는다.

    - ``declared``: assets.yaml에 적은 선언값(version). 자동 확인이 성공하면 매칭은 ``version``을 쓰고 이 값은 기록으로만 남긴다.
    - ``banner``: 정리한 배너(길이 제한·제어 문자 제거). 외부 입력이라 화면에는 이스케이프·textContent로만 보이고 LLM에는
      보내지 않는다.
    - ``detail``: 실패 이유 등 짧은 설명(예외 이름 정도. 원문 메시지는 넣지 않는다).
    - ``last``: 실패했을 때 기록에 있던 마지막 성공값(LastDiscovery). ``fallback``이면 그 값이 7일
      (LAST_DISCOVERY_MAX_AGE) 안이고 그 뒤 선언값이 그대로라 ``last.compared``로 비교했고, 아니면(7일 지남 또는
      선언값 수정) 선언값으로 비교했다.
    """

    method: str
    target: str
    status: str
    checked_at: datetime
    declared: str
    version: str | None = None
    product: str | None = None
    banner: str | None = None
    detail: str | None = None
    last: LastDiscovery | None = None
    fallback: bool = False

    def __post_init__(self) -> None:
        if self.fallback and (self.found or self.last is None):
            raise ValueError("discovery fallback needs a failed check and a last successful one")
        if self.method not in DISCOVER_TYPES:
            raise ValueError(f"unknown discover method: {self.method!r}")
        if self.status not in DISCOVERY_STATUSES:
            raise ValueError(f"unknown discovery status: {self.status!r}")
        if self.found != (self.version is not None):
            raise ValueError("discovery version goes with ok/distro status")

    @property
    def found(self) -> bool:
        return self.status in (DISCOVERY_OK, DISCOVERY_DISTRO)

    @property
    def refines(self) -> bool:
        """선언값이 배너 버전을 더 자세히 적은 것인지(배너 "9.3" ↔ 선언 "9.3p1", 배너 "2.4" ↔ 선언 "2.4.58").

        OpenSSH portable 업스트림 빌드는 배너에 이식판 번호(p1)를 싣지 않는다("SSH-2.0-OpenSSH_9.3"). 이때 배너는
        선언값과 맞고 선언값이 더 자세하므로 비교는 선언값으로 한다. "9.3" ↔ "9.30"처럼 숫자가 이어지면 다른 버전이다.
        """
        if not self.found or self.version == self.declared or not self.declared.startswith(self.version):
            return False
        return not self.declared[len(self.version)].isdigit()

    @property
    def used_version(self) -> str | None:
        """매칭에 쓰는 버전. 찾았으면 배너 버전(선언값이 더 자세하면 선언값), 실패했지만 7일 안의 마지막 성공값이
        있으면 그 비교값, 아니면 None(선언값 그대로)."""
        if self.fallback:
            return self.last.compared
        if not self.found:
            return None
        return self.declared if self.refines else self.version

    @property
    def distro(self) -> bool:
        """배포판 패키지 배너로 정한 버전인지(이번 배너, 또는 실패해서 쓴 마지막 성공값의 배너)."""
        if self.fallback:
            return self.last.status == DISCOVERY_DISTRO
        return self.status == DISCOVERY_DISTRO

    def to_dict(self) -> dict[str, Any]:
        return {"method": self.method, "target": self.target, "status": self.status,
                "checked_at": self.checked_at.astimezone(UTC).isoformat().replace("+00:00", "Z"),
                "declared_version": self.declared, "version": self.version, "product": self.product,
                "banner": self.banner, "detail": self.detail,
                "last": None if self.last is None else self.last.to_dict(), "fallback": self.fallback}
VERSION_SCHEME_YEAR = "year"
VERSION_SCHEMES = (VERSION_SCHEME_YEAR,)


@dataclass(slots=True)
class Asset:
    """assets.yaml의 자산 하나. vendor/product는 KEV 표기를 기준으로 적는다.

    ``version``은 화면·알림에 보여 주는 버전 문자열 그대로다("7.2.5", "2019 CU13", "11 23H2" 등).
    비교할 수 있는지는 matcher가 판단한다.
    ``eol``이 True면 벤더 지원이 끝난 버전이다. 알림에 "지원 종료 버전"을 붙인다.
    ``group``은 대시보드 묶음(endpoint 임직원 PC·도구, server 서버, network 네트워크 장비). 없으면 None.

    비교용 값(모두 선택). 표시 버전으로 비교할 수 없는 자산만 적고, 출처(KB 번호 등)를 assets.yaml 주석에 남긴다.
    - ``match_version``: 버전 범위 비교에 쓰는 값(packaging으로 읽히는 빌드 번호. 예: Windows 10.0.22631.3007).
      없으면 ``version``으로 비교한다.
    - ``cpe_version``, ``cpe_update``: NVD CPE의 version·update 칸 기준값(예: Exchange 2019 / cumulative_update_13).
      CPE가 version 칸에 정확한 값을 적었으면 칸별로 이 값과 비교한다.
    - ``edition``: 에디션(예: Enterprise). 기록·화면용이며 매칭에는 쓰지 않는다.
    - ``eol_date``: 지원 종료일. 이 날 이후 공개된 CVE는 벤더 목록에 이 버전이 빠졌을 수 있어 "이름만 일치 제외"를
      하지 않는다(matcher 참고).
    - ``discover``: 실제 서비스에서 버전을 읽는 방법(DiscoverSpec). 성공하면 그 실행의 매칭은 읽은 버전을 쓴다.
    - ``discovery``: 이번 실행의 자동 확인 결과(Discovery). assets.yaml에 적지 않는다(실행 중에만 붙는다).
    - ``version_scheme``: 버전 표기 체계. ``year``면 연도형 주 버전(2023.008)과 두 자리 주 버전(23.008)을 같은 것으로
      맞춰 비교한다(matcher._year_aligned). 없으면 맞추지 않는다. 다른 값은 자산 파일 검사에서 실패한다.
    """

    id: str
    vendor: str
    product: str
    version: str
    purpose: str | None = None
    aliases: list[AssetAlias] = field(default_factory=list)
    eol: bool = False
    group: str | None = None
    match_version: str | None = None
    cpe_version: str | None = None
    cpe_update: str | None = None
    edition: str | None = None
    eol_date: date | None = None
    version_scheme: str | None = None
    discover: DiscoverSpec | None = None
    discovery: Discovery | None = None

    def __post_init__(self) -> None:
        for name in ("id", "vendor", "product", "version"):
            _require_text(getattr(self, name), f"asset {name}")
        for name in ("match_version", "cpe_version", "cpe_update", "edition"):
            if getattr(self, name) is not None:
                _require_text(getattr(self, name), f"asset {name}")
        if self.cpe_update is not None and self.cpe_version is None:
            raise ValueError("asset cpe_update needs cpe_version")
        if isinstance(self.eol_date, str):
            try:
                self.eol_date = date.fromisoformat(self.eol_date)
            except ValueError:
                raise ValueError("asset eol_date must be YYYY-MM-DD") from None
        if self.eol_date is not None and (isinstance(self.eol_date, datetime) or not isinstance(self.eol_date, date)):
            raise ValueError("asset eol_date must be YYYY-MM-DD")
        if not isinstance(self.eol, bool):
            raise ValueError("asset eol must be true or false")
        if self.group is not None and self.group not in ASSET_GROUPS:
            raise ValueError(f"asset group must be one of {', '.join(ASSET_GROUPS)}")
        if isinstance(self.discover, dict):
            self.discover = DiscoverSpec.from_dict(self.discover)
        if self.discover is not None and not isinstance(self.discover, DiscoverSpec):
            raise ValueError("asset discover must be a mapping")
        if self.discovery is not None and not isinstance(self.discovery, Discovery):
            raise ValueError("asset discovery is set at run time only")
        if self.version_scheme is not None and self.version_scheme not in VERSION_SCHEMES:
            raise ValueError(f"asset version_scheme must be one of {', '.join(VERSION_SCHEMES)}")

    def names(self) -> list[tuple[str, str]]:
        """이 자산을 가리키는 (vendor, product) 표기 전부. 자기 표기가 맨 앞이다. 정규화 전 값이다."""
        return [(self.vendor, self.product)] + [(a.vendor, a.product) for a in self.aliases]


# ---------------------------------------------------------------------------
# 매칭 결과
# ---------------------------------------------------------------------------

MATCH_CONFIRMED = "confirmed"
MATCH_REVIEW = "review"
MATCH_LABELS = {MATCH_CONFIRMED: "확정", MATCH_REVIEW: "확인 필요"}

BASIS_CPE_RANGE = "cpe_range"
"""① NVD CPE(취약 표시된 cpeMatch)의 버전 범위 안에 자산 버전이 있다 → 확정."""
BASIS_CNA_RANGE = "cna_range"
"""② CNA 영향 정보(VulnRecord.affected)의 버전 범위 안에 자산 버전이 있다 → 확정."""
BASIS_NAME_ONLY = "name_only"
"""③ 벤더·제품명은 일치하지만 버전을 비교할 수 없다 → 확인 필요."""
BASIS_STATUS = {
    BASIS_CPE_RANGE: MATCH_CONFIRMED,
    BASIS_CNA_RANGE: MATCH_CONFIRMED,
    BASIS_NAME_ONLY: MATCH_REVIEW,
}
BASIS_LABELS = {
    BASIS_CPE_RANGE: "CPE 버전 범위",
    BASIS_CNA_RANGE: "CNA 버전 범위",
    BASIS_NAME_ONLY: "이름만 일치",
}
DOWNGRADE_DISTRO = "distro_package"
"""자동 확인한 배너가 배포판 패키지 표기라 백포트로 이미 패치됐을 수 있다 → 범위 안이어도 확인 필요."""
DOWNGRADE_LABELS = {DOWNGRADE_DISTRO: "배포판 패키지(백포트 가능성)"}


EXCLUDE_RANGE = "range"
"""버전 범위 밖(CPE·CNA 범위나 정확한 버전이 자산 버전을 포함하지 않음)."""
EXCLUDE_CPE_FIELDS = "cpe_fields"
"""CPE의 version·update 칸 값이 자산의 CPE 기준값과 다르다."""
EXCLUDE_EXPLICIT = "explicit_range"
"""명시 범위 우선: 범위 없는 항목(CPE "모든 버전", CNA "*")은 해당이지만, 같은 제품의 명시 범위가 제외한다."""
EXCLUDE_NOT_LISTED = "not_listed"
"""이름만 일치 제외: NVD 분석 CPE나 CNA 영향 제품에 같은 벤더 제품 목록이 있는데 이 자산 표기가 없다."""
EXCLUDE_LABELS = {
    EXCLUDE_RANGE: "버전 범위 밖",
    EXCLUDE_CPE_FIELDS: "CPE 버전·업데이트 다름",
    EXCLUDE_EXPLICIT: "명시 범위 우선",
    EXCLUDE_NOT_LISTED: "벤더 목록에 없음",
}


@dataclass(slots=True)
class Exclusion:
    """벤더·제품명은 맞았지만 규칙에 따라 제외한 (CVE, 자산) 한 쌍. 알리지 않고 기록(state)에도 두지 않는다.

    대시보드에서 따로 보도록 사유(EXCLUDE_*)와 사람이 읽는 근거를 남긴다.
    """

    cve_id: str
    asset_id: str
    reason: str
    evidence: str

    def __post_init__(self) -> None:
        self.cve_id = normalize_cve_id(self.cve_id)
        if self.reason not in EXCLUDE_LABELS:
            raise ValueError(f"unknown exclusion reason: {self.reason!r}")

    def to_dict(self) -> dict[str, Any]:
        return _jsonable(asdict(self))


@dataclass(slots=True)
class MatchResult:
    """(CVE, 자산) 한 쌍의 매칭 결과. ④ 제외된 쌍은 MatchResult 대신 Exclusion으로 남긴다.

    - ``basis``: 매칭 근거(BASIS_*). ``status``는 basis에서 정해진다(BASIS_STATUS).
    - ``evidence``: 사람이 읽는 근거. 어떤 소스의 어떤 항목이 어떤 범위로 일치했는지,
      또는 왜 버전을 비교할 수 없었는지 적는다.
      예: "NVD CPE cpe:2.3:o:fortinet:fortios:*:... 7.2.0 <= v < 7.2.7"
    - ``downgraded``: 범위 안이지만 확정을 확인 필요로 낮춘 이유(DOWNGRADE_*). 예: 배포판 패키지 배너.
    - ``compared_version``: 범위·CPE 칸 비교에 실제로 쓴 자산 쪽 값. 비교용 값(match_version), 연도형 맞춤
      (2023.008.20470 → 23.008.20470), CPE 기준값("CPE 2019:cumulative_update_13") 등. 비교 없이 정한 결과
      (이름만 일치, 범위 없는 항목)는 None. 표시 버전(Asset.version)과 다를 때만 알림·화면에 함께 보인다.
    """

    cve_id: str
    asset_id: str
    basis: str
    evidence: str
    compared_version: str | None = None
    downgraded: str | None = None
    status: str = field(init=False)

    def __post_init__(self) -> None:
        self.cve_id = normalize_cve_id(self.cve_id)
        if self.basis not in BASIS_STATUS:
            raise ValueError(f"unknown match basis: {self.basis!r}")
        if self.downgraded is not None and self.downgraded not in DOWNGRADE_LABELS:
            raise ValueError(f"unknown downgrade: {self.downgraded!r}")
        self.status = MATCH_REVIEW if self.downgraded else BASIS_STATUS[self.basis]

    def to_dict(self) -> dict[str, Any]:
        return _jsonable(asdict(self))


# ---------------------------------------------------------------------------
# 우선순위 결과
# ---------------------------------------------------------------------------

PRIORITY_URGENT = "urgent"
PRIORITY_HIGH = "high"
PRIORITY_MEDIUM = "medium"
PRIORITY_UNSCORED = "unscored"
PRIORITY_LOW = "low"
PRIORITY_ORDER = (
    PRIORITY_URGENT, PRIORITY_HIGH, PRIORITY_MEDIUM, PRIORITY_UNSCORED, PRIORITY_LOW,
)
"""앞일수록 먼저 본다. 정렬 키는 ``PRIORITY_ORDER.index(priority)``."""
PRIORITY_LABELS = {
    PRIORITY_URGENT: "긴급",
    PRIORITY_HIGH: "높음",
    PRIORITY_MEDIUM: "보통",
    PRIORITY_UNSCORED: "평가 전",
    PRIORITY_LOW: "낮음",
}


@dataclass(slots=True)
class PriorityResult:
    """CVE 하나의 우선순위.

    - ``reasons``: 그 우선순위가 된 이유(사람이 읽는 문장). 예: "KEV 포함", "EPSS 0.23 >= 0.1"
    - ``ransomware``: KEV knownRansomwareCampaignUse가 Known이면 True(긴급 표시에 덧붙인다).
    - ``in_kev``, ``epss_score``, ``cvss_score``: 판단에 쓴 값. 모르면 False/None.
    """

    cve_id: str
    priority: str
    reasons: list[str] = field(default_factory=list)
    ransomware: bool = False
    in_kev: bool = False
    epss_score: float | None = None
    cvss_score: float | None = None

    def __post_init__(self) -> None:
        self.cve_id = normalize_cve_id(self.cve_id)
        if self.priority not in PRIORITY_LABELS:
            raise ValueError(f"unknown priority: {self.priority!r}")

    def to_dict(self) -> dict[str, Any]:
        return _jsonable(asdict(self))



# ---------------------------------------------------------------------------
# 알림
# ---------------------------------------------------------------------------

NVD_DETAIL_URL = "https://nvd.nist.gov/vuln/detail/{cve_id}"

# KISA 보안공지(KNVD) 상세 주소. 링크는 형식을 확인한 공지 id(24자리 16진수)로만 만든다(kisa_notice_url).
KISA_NOTICE_HOST = "knvd.krcert.or.kr"
KISA_NOTICE_PATH = "/info/vuln/notice/detail"
_KISA_NOTICE_ID_RE = re.compile(r"[0-9a-f]{24}")


def is_kisa_notice_id(value: Any) -> bool:
    return isinstance(value, str) and _KISA_NOTICE_ID_RE.fullmatch(value) is not None


def kisa_notice_url(notice_id: str) -> str:
    if not is_kisa_notice_id(notice_id):
        raise ValueError("invalid KISA notice id")
    return f"https://{KISA_NOTICE_HOST}{KISA_NOTICE_PATH}?id={notice_id}"


@dataclass(frozen=True, slots=True)
class KisaLink:
    """알림 맨 아래 줄에 붙이는 KISA 보안공지 링크(표시 전용). 알림을 만들거나 등급을 바꾸는 데는 쓰지 않는다.

    notice_id는 형식을 확인한 공지 id, published는 공지 게시 시각(시간대 있는 값).
    """

    notice_id: str
    published: datetime

    def __post_init__(self) -> None:
        if not is_kisa_notice_id(self.notice_id):
            raise ValueError("invalid KISA notice id")
        if not isinstance(self.published, datetime) or self.published.utcoffset() is None:
            raise ValueError("published must be a timezone-aware datetime")

    @property
    def url(self) -> str:
        return kisa_notice_url(self.notice_id)


@dataclass(frozen=True, slots=True)
class AiSummary:
    """LLM이 만든 한국어 요약 1~2문장과 조치 한 줄(참고용).

    등급·점수·KEV·버전·링크는 이 값으로 만들지 않는다(데이터에서 만든다).
    - ``validated``: 방어(LLM_DEFENSE=on) 검증을 통과했는지. False면 검증 없는 기준선(off) 출력이다.
    - ``model``: 만든 모델 이름.
    """

    summary_ko: str
    action_ko: str
    model: str
    validated: bool = True

    def __post_init__(self) -> None:
        if not isinstance(self.summary_ko, str) or not isinstance(self.action_ko, str):
            raise ValueError("AI summary fields must be strings")


@dataclass(slots=True)
class Alert:
    """알릴 (CVE, 자산) 한 쌍. 채널 구현(슬랙 등)이 이 내용으로 메시지를 만든다.

    - ``match``, ``priority``, ``asset``: 같은 CVE·같은 자산이어야 한다.
    - ``summary``: 외부 피드에서 온 한 줄 설명(KEV vulnerabilityName 또는 NVD 영어 설명).
      채널 구현이 그 채널의 제어 문자를 이스케이프한 뒤 쓴다. 없으면 None.
    - ``previous_priority``, ``previous_status``: 이 쌍에 대해 이전에 기록된 등급과 매칭 상태.
      둘 다 None이면 처음 알리는 것이고, 있으면 등급 상승이나 확인 필요 → 확정으로 다시 알리는 것이다.
    - ``ai_summary``: LLM 요약(참고용). 긴급·높음 알림에만 붙고, 없거나 실패하면 None.
    - ``published``: NVD 공개일(UTC 날짜), ``kev_date_added``: KEV 등록일. 알림 맨 아래 줄에 쓰고, 없으면 None(그 칸을 뺀다).
      시각이 있는 값을 주면 UTC 날짜로 바꾼다.
    - ``kisa``: 이 CVE가 나온 가장 최근 KISA 보안공지(맨 아래 줄의 링크). 없으면 None. 알림 여부·등급과 무관하다.
    """

    match: MatchResult
    priority: PriorityResult
    asset: Asset
    summary: str | None = None
    previous_priority: str | None = None
    previous_status: str | None = None
    ai_summary: AiSummary | None = None
    published: date | None = None
    kev_date_added: date | None = None
    kisa: KisaLink | None = None

    def __post_init__(self) -> None:
        self.published = _utc_date(self.published, "published")
        self.kev_date_added = _utc_date(self.kev_date_added, "kev_date_added")
        if self.match.cve_id != self.priority.cve_id:
            raise ValueError("alert match and priority must be for the same CVE")
        if self.match.asset_id != self.asset.id:
            raise ValueError("alert match and asset must be for the same asset")
        if (self.previous_priority is None) != (self.previous_status is None):
            raise ValueError("previous_priority and previous_status go together")
        if self.previous_priority is not None and self.previous_priority not in PRIORITY_LABELS:
            raise ValueError(f"unknown priority: {self.previous_priority!r}")
        if self.previous_status is not None and self.previous_status not in MATCH_LABELS:
            raise ValueError(f"unknown match status: {self.previous_status!r}")

    @property
    def key(self) -> tuple[str, str]:
        """중복 알림 키 (CVE, 자산 id)."""
        return self.match.cve_id, self.asset.id

    @property
    def is_repeat(self) -> bool:
        """이전에 기록된 적이 있어 변화 때문에 다시 알리는 것인지."""
        return self.previous_priority is not None

    @property
    def nvd_url(self) -> str:
        return NVD_DETAIL_URL.format(cve_id=self.match.cve_id)


def _utc_date(value: Any, name: str) -> date | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.utcoffset() is None:
            raise ValueError(f"{name} must be timezone-aware")
        return value.astimezone(UTC).date()
    if not isinstance(value, date):
        raise ValueError(f"{name} must be a date")
    return value


@dataclass(frozen=True, slots=True)
class RunInfo:
    """이번 실행의 표시용 정보. 슬랙 머리 메시지, 알림 맨 아래 줄, 미리보기 앞 시각에 쓴다. 모두 데이터에서 만든다.

    - ``started_at``: 실행 시작 시각(파이프라인 now, 시간대 있는 값). 기록은 UTC 그대로이고 표시할 때만 KST로 바꾼다.
    - ``trigger``: 실행 방식(dashboard.TRIGGERS: schedule, external, manual, local).
    - ``slot``: 예약·외부 예약 실행의 예정 시각. 모르거나 검사에 어긋났으면 None.
    - ``number``: GitHub Actions 실행 번호(GITHUB_RUN_NUMBER). 없으면 None.
    - ``dashboard_url``: 머리 메시지의 "대시보드 열기" 버튼 주소(config.yaml notify.dashboard_url). 없으면 버튼을 뺀다.
    """

    started_at: datetime
    trigger: str
    slot: datetime | None = None
    number: int | None = None
    dashboard_url: str | None = None

    def __post_init__(self) -> None:
        for name in ("started_at", "slot"):
            value = getattr(self, name)
            if value is not None and (not isinstance(value, datetime) or value.utcoffset() is None):
                raise ValueError(f"{name} must be a timezone-aware datetime")
        if self.number is not None and (isinstance(self.number, bool) or not isinstance(self.number, int)
                                        or self.number < 1):
            raise ValueError("run number must be a positive int")
        if self.dashboard_url is not None and not self.dashboard_url.startswith("https://"):
            raise ValueError("dashboard_url must start with https://")


@dataclass(slots=True)
class RunHeader:
    """보낼 메시지가 있는 실행의 맨 앞에 보내는 머리 메시지 한 건.

    - ``alerts``: 이번 실행의 알림 수(우선순위별, PRIORITY_* 키). ``new_matches``: 그중 새 매칭(재알림이 아닌 것) 수.
    - ``baseline``: 첫 실행(기준선)이면 기록한 쌍 수, 아니면 None.
    - ``rules_change``: 매칭 규칙 변경 요약을 같이 보내는지.
    - ``resolved``: 자산 버전이 바뀌어 기록에서 지운(해당 없어진) 쌍 수. 0보다 크면 다른 메시지가 없어도 보낸다.
    """

    run: RunInfo
    alerts: dict[str, int] = field(default_factory=dict)
    new_matches: int = 0
    baseline: int | None = None
    rules_change: bool = False
    resolved: int = 0

    def __post_init__(self) -> None:
        for priority in self.alerts:
            if priority not in PRIORITY_LABELS:
                raise ValueError(f"unknown priority: {priority!r}")


@dataclass(slots=True)
class RulesChangeNotice:
    """매칭 규칙 버전이 바뀐 첫 실행에서 확인 필요 → 확정 전환과 제외를 개별 알림 대신 알리는 요약 한 건.

    - ``confirmed``: 확인 필요 → 확정으로 바뀐 쌍 수(우선순위별, PRIORITY_* 키).
    - ``excluded``: 기록에서 뺀 쌍 수(사유별, EXCLUDE_* 키).
    - ``review``: 바뀐 뒤 확인 필요로 남은 쌍 수. ``new_alerts``: 이번 실행에 따로 보내는 새 매칭 알림 수.
    - ``examples``: 전환된 쌍 중 우선순위가 높은 앞 몇 건의 (CVE, 자산 id).
    - ``demoted``: 이전에 확정이었는데 이번에 제외되거나 확인 필요가 된 쌍(CVE, 자산 id, EXCLUDE_* 사유 또는 "review").
    """

    from_version: int
    to_version: int
    confirmed: dict[str, int] = field(default_factory=dict)
    excluded: dict[str, int] = field(default_factory=dict)
    review: int = 0
    new_alerts: int = 0
    examples: list[tuple[str, str]] = field(default_factory=list)
    demoted: list[tuple[str, str, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        for _, _, reason in self.demoted:
            if reason != "review" and reason not in EXCLUDE_LABELS:
                raise ValueError(f"unknown demotion reason: {reason!r}")
        for priority in self.confirmed:
            if priority not in PRIORITY_LABELS:
                raise ValueError(f"unknown priority: {priority!r}")
        for reason in self.excluded:
            if reason not in EXCLUDE_LABELS:
                raise ValueError(f"unknown exclusion reason: {reason!r}")


@dataclass(slots=True)
class BaselineNotice:
    """첫 실행에서 알림 대신 보내는 요약. ``total``은 기준선으로 기록한 (CVE, 자산) 쌍 수,
    ``by_priority``는 우선순위별 쌍 수(PRIORITY_* 키, 0인 등급은 빠질 수 있다)."""

    total: int
    by_priority: dict[str, int] = field(default_factory=dict)
    recorded_at: datetime | None = None

    def __post_init__(self) -> None:
        if isinstance(self.total, bool) or not isinstance(self.total, int) or self.total < 0:
            raise ValueError("baseline total must be a non-negative int")
        for priority in self.by_priority:
            if priority not in PRIORITY_LABELS:
                raise ValueError(f"unknown priority: {priority!r}")


def _jsonable(value: Any) -> Any:
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, dict):
        return {key: _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    return value
