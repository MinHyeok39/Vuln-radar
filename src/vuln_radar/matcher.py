"""Match collected vulnerability records against an asset inventory.

(CVE, 자산) 한 쌍마다 벤더·제품명이 맞는 근거(NVD CPE, CNA 영향 제품, KEV 이름)를 모아 셋 중 하나로 판정한다.

- 확정(MatchResult, cpe_range·cna_range): 읽을 수 있는 범위·정확한 버전 안에 자산 버전이 있다.
- 확인 필요(MatchResult, name_only): 이름은 맞지만 버전을 비교할 수 없다.
- 제외(Exclusion): 이름은 맞지만 규칙에 따라 해당하지 않는다. 알리지 않고 대시보드에만 사유를 남긴다.

판정 순서(MATCH_RULES_VERSION 2)
1. 명시 범위(경계가 있는 CPE·CNA 범위, CPE의 정확한 version·update 칸) 안이면 확정.
2. 범위 없는 항목(CPE "모든 버전")만 해당하면 확정. 단 같은 쌍에 명시 범위가 있고 제외하면 그쪽을 따른다(명시 범위 우선).
   예: CVE-2023-36025는 CPE windows_11_23h2:-(모든 버전)이지만 Microsoft CNA가 < 10.0.22631.2715라 제외.
3. 비교할 수 없는 범위·버전이 있으면 확인 필요. CNA "*"(범위 없음)도 확인 필요지만 명시 범위가 제외하면 제외.
4. 명시 범위가 모두 제외하면 제외(버전 범위 밖, CPE 칸 다름).
5. 이름만 일치 제외: 버전 근거가 없거나 CNA가 버전 대신 제품 표기만 적었을 때(옛 Microsoft CNA의 "Windows" /
   "10 Version 1607 for x64-based Systems"), NVD 분석(Analyzed·Modified) CPE나 CNA 영향 제품에 같은 벤더 제품
   목록이 있는데 자산 표기(별칭 포함)가 하나도 없으면 제외. 자료가 없으면(분석 대기, configurations·affected 없음)
   확인 필요로 둔다.
6. 지원 종료 예외: 5에 해당해도 자산 지원 종료일(eol_date) 이후 공개된 CVE이고 같은 제품 계열(예: windows_11_*,
   "Windows 11 Version *")의 다른 버전이 영향을 받으면 벤더 목록에 이 버전이 빠졌을 수 있어 확인 필요로 둔다.

버전 비교: 자산은 match_version(없으면 version)을 쓴다. 자주 나오는 표기는 정규화한다(OpenSSH "9.3p1",
연도형·두 자리 주 버전(Adobe 2023.008.20470 = 23.008.20470),
CNA "< 8.0.0"·">=10.5, <13.6.7"·"before 6.0.48"·"7.0.0 to 7.0.79"·"X and earlier, Y"·"제품명 2.4 2.4.49").
못 읽는 표기는 억지로 맞추지 않고 확인 필요로 둔다.
"""

from __future__ import annotations

import operator
import re
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from enum import Enum, auto
from pathlib import Path

import yaml
from packaging.version import InvalidVersion, Version

from .models import (
    BASIS_CNA_RANGE,
    BASIS_CPE_RANGE,
    BASIS_NAME_ONLY,
    EXCLUDE_CPE_FIELDS,
    EXCLUDE_EXPLICIT,
    EXCLUDE_NOT_LISTED,
    EXCLUDE_RANGE,
    DISCOVERY_DISTRO,
    DOWNGRADE_DISTRO,
    MATCH_CONFIRMED,
    VERSION_SCHEME_YEAR,
    AffectedProduct,
    AffectedVersion,
    Asset,
    AssetAlias,
    CpeMatch,
    Exclusion,
    MatchResult,
    VulnRecord,
)

MATCH_RULES_VERSION = 2
EXPLICIT_EVIDENCE = 3  # 제외 근거에 적는 명시 범위 수
"""매칭 규칙 버전. state.json match_rules와 다르면 그 첫 실행의 전환·제외를 요약 1건으로 알린다(pipeline)."""
ANALYZED_STATUSES = frozenset({"Analyzed", "Modified"})
EOL_NOTE = "지원 종료 후 공개 — 벤더 목록에 이 버전이 빠졌을 수 있음"


def normalize_name(value: str) -> str:
    return re.sub(r"[\s_-]+", " ", value.casefold()).strip()


def load_assets(path: str | Path) -> list[Asset]:
    """Read and validate the YAML asset inventory."""
    try:
        document = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid asset YAML: {exc}") from exc
    if not isinstance(document, dict) or document.keys() != {"assets"}:
        raise ValueError("expected a top-level assets key")
    if not isinstance(document["assets"], list):
        raise ValueError("assets must be a list")

    assets = []
    seen_ids = set()
    for index, entry in enumerate(document["assets"], start=1):
        if not isinstance(entry, dict):
            raise ValueError(f"asset item {index} must be a mapping")
        asset_id = entry.get("id", f"item {index}")
        try:
            fields = entry.copy()
            aliases = fields.pop("aliases", [])
            if not isinstance(aliases, list):
                raise ValueError("aliases must be a list")
            purpose = fields.get("purpose")
            if purpose is not None and not isinstance(purpose, str):
                raise ValueError("purpose must be a string")
            asset = Asset(**fields, aliases=[AssetAlias(**alias) for alias in aliases])
            if asset.id in seen_ids:
                raise ValueError("duplicate id")
        except (TypeError, ValueError) as exc:
            raise ValueError(f"asset {asset_id!r}: {exc}") from exc
        seen_ids.add(asset.id)
        assets.append(asset)
    return assets


# ---------------------------------------------------------------- 버전 표기

_PORTABLE = re.compile(r"(\d+(?:\.\d+)*)p(\d+)", re.IGNORECASE)  # OpenSSH 이식판 "9.3p1"


def parse_version(text: str | None) -> Version | None:
    """packaging Version. 못 읽으면 None. OpenSSH "9.3p1"은 9.3.post1로 읽는다(경계 "9.8p1"도 같은 방식)."""
    if text is None:
        return None
    text = text.strip()
    try:
        return Version(text)
    except InvalidVersion:
        pass
    found = _PORTABLE.fullmatch(text)
    if found:
        return Version(f"{found[1]}.post{found[2]}")
    return None


_OPERATOR = re.compile(r"\s*(<=|>=|==|=|<|>)\s*([^\s,<>=]+)\s*")
_BEFORE = re.compile(r"(?:before|prior to|earlier than)\s+(\S+)", re.IGNORECASE)
_AND_EARLIER = re.compile(r"(\S+)\s+and\s+(?:earlier|prior)(?:\s+versions?)?", re.IGNORECASE)
_RANGE_TO = re.compile(r"(\S+)\s+(?:to|through)\s+(\S+)", re.IGNORECASE)
_DIGIT = re.compile(r"\d")

type _Bounds = list[tuple[str, str]]


def _operator_bounds(text: str) -> _Bounds | None:
    """"< 8.0.0", ">=10.5, <13.6.7" 같은 비교식."""
    bounds = []
    for part in text.split(","):
        found = _OPERATOR.fullmatch(part)
        if not found:
            return None
        bounds.append(("==" if found[1] in ("=", "==") else found[1], found[2]))
    return bounds or None


def _single_bounds(text: str) -> _Bounds | None:
    text = text.strip()
    if not text:
        return None
    if parse_version(text) is not None:
        return [("==", text)]
    if (bounds := _operator_bounds(text)) is not None:
        return bounds
    for pattern, relations in ((_BEFORE, ("<",)), (_AND_EARLIER, ("<=",)), (_RANGE_TO, (">=", "<="))):
        found = pattern.fullmatch(text)
        if found and all(_DIGIT.search(value) for value in found.groups()):
            return list(zip(relations, found.groups(), strict=True))
    return None


def _strip_product(text: str, product: str | None) -> str | None:
    """"Apache HTTP Server 2.4 2.4.49"처럼 제품명 뒤에 계열과 버전을 적은 표기 → "2.4.49"."""
    if not product or not text.casefold().startswith(product.casefold() + " "):
        return None
    tokens = text[len(product):].split()
    if not tokens or any(parse_version(token) is None for token in tokens):
        return None
    last = parse_version(tokens[-1]).release
    if all(parse_version(token).release == last[: len(parse_version(token).release)] for token in tokens[:-1]):
        return tokens[-1]
    return None


def _version_alternatives(item: AffectedVersion, product: AffectedProduct) -> tuple[str, list[_Bounds]]:
    """CNA 버전 항목 하나를 범위 목록(하나라도 맞으면 해당)으로. 종류: bounds, wildcard(범위 없음), label(표기만), unknown."""
    upper = [(rel, value) for rel, value in (("<", item.less_than), ("<=", item.less_than_or_equal))
             if value is not None and value != "*"]
    if item.less_than is not None or item.less_than_or_equal is not None:
        lower = [] if item.version in ("*", "0") else [(">=", item.version)]
        return "bounds", [lower + upper]
    text = item.version.strip()
    if text == "*":
        return "wildcard", []
    if (bounds := _single_bounds(text)) is not None:
        return "bounds", [bounds]
    if (stripped := _strip_product(text, product.product)) is not None:
        return "bounds", [[("==", stripped)]]
    if "," in text:
        parts = [re.sub(r"^and\s+", "", part.strip(), flags=re.IGNORECASE) for part in text.split(",")]
        alternatives = [_single_bounds(part) for part in parts]
        if all(alternatives):
            return "bounds", alternatives
    return ("label" if " " in text else "unknown"), []


# ---------------------------------------------------------------- 판정


class _Verdict(Enum):
    IN = auto()
    OUT = auto()
    UNKNOWN = auto()


_COMPARISONS = {
    "==": operator.eq,
    ">=": operator.ge,
    ">": operator.gt,
    "<=": operator.le,
    "<": operator.lt,
}


@dataclass(frozen=True)
class _Check:
    """근거 하나(CPE 한 건, CNA 제품 한 건)의 판정."""

    basis: str
    verdict: _Verdict
    evidence: str
    explicit: bool = False  # 읽을 수 있는 경계·정확한 값으로 낸 판정인지
    unbounded: bool = False  # 범위 없는 항목(CPE "모든 버전", CNA "*")인지
    labels: tuple[str, ...] = ()  # 버전 대신 제품·에디션 표기만 있어 UNKNOWN일 때 그 표기들
    reason: str = EXCLUDE_RANGE
    compared: str | None = None  # IN일 때 비교에 쓴 자산 쪽 값(MatchResult.compared_version)


@dataclass(frozen=True)
class _Target:
    asset: Asset
    names: frozenset[tuple[str, str]]
    vendors: frozenset[str]
    version: Version | None
    raw_version: str
    families: tuple[str, ...]  # 지원 종료 예외용 제품 계열 접두어(정규화 이름)


def _target(asset: Asset) -> _Target:
    names = frozenset((normalize_name(vendor), normalize_name(product)) for vendor, product in asset.names())
    raw = asset.match_version or asset.version
    families: list[str] = []
    if asset.eol_date is not None:
        for alias in asset.aliases:
            if alias.source in ("cpe", "cna"):
                stem = normalize_name(alias.product).rsplit(" ", 1)[0]
                if stem and stem != normalize_name(alias.product):
                    families.append(stem + " ")
    return _Target(asset, names, frozenset(vendor for vendor, _ in names), parse_version(raw), raw,
                   tuple(dict.fromkeys(families)))


def _year_aligned(left: Version, right: Version, enabled: bool = True) -> tuple[Version, Version]:
    """연도형 주 버전(2023.008.20470)과 두 자리 주 버전(23.008.20470)을 같은 체계로 맞춘다.

    Adobe는 같은 제품에 두 표기를 섞어 쓴다(NVD CPE 23.006.20320, CNA "2020.009.20074 and earlier"). 둘 다 세 칸
    이상이고 한쪽 주 버전이 2000~2099, 다른 쪽이 10~99일 때만 연도형에서 2000을 뺀다.
    enabled가 False면(자산에 version_scheme: year가 없으면) 맞추지 않는다. 연월형(2012 = 2020년 12월)처럼 다른 체계를
    섞는 제품에서 순서가 뒤집히지 않도록 자산이 명시한 경우에만 쓴다.
    """
    if not enabled:
        return left, right
    def shift(version: Version) -> Version:
        return Version(".".join(str(part) for part in (version.major - 2000, *version.release[1:])))

    if len(left.release) >= 3 and len(right.release) >= 3:
        if 2000 <= left.major <= 2099 and 10 <= right.major <= 99:
            return shift(left), right
        if 2000 <= right.major <= 2099 and 10 <= left.major <= 99:
            return left, shift(right)
    return left, right


def _evaluate(target: _Target, bounds: _Bounds, evidence: str, *, allow_prefix_upper: bool = False
              ) -> tuple[_Verdict, str]:
    if target.version is None:
        return _Verdict.UNKNOWN, f"자산 버전 {target.raw_version!r}은 packaging으로 비교할 수 없음; {evidence}"
    invalid_boundary = None
    for relation, value in bounds:
        if allow_prefix_upper and relation in {"<", "<="} and value.endswith(".*"):
            prefix = parse_version(value[:-2])
            if prefix is not None:
                width = len(prefix.release)
                release = (target.version.release + (0,) * width)[:width]
                if not _COMPARISONS[relation](release, prefix.release):
                    return _Verdict.OUT, evidence
                continue
        boundary = parse_version(value)
        if boundary is None:
            if invalid_boundary is None:
                invalid_boundary = value
            continue
        if not _COMPARISONS[relation](*_year_aligned(target.version, boundary, _year_scheme(target))):
            return _Verdict.OUT, evidence
    if invalid_boundary is not None:
        return _Verdict.UNKNOWN, f"버전 경계 {invalid_boundary!r}은 packaging으로 비교할 수 없음; {evidence}"
    return _Verdict.IN, evidence


def _year_scheme(target: _Target) -> bool:
    return target.asset.version_scheme == VERSION_SCHEME_YEAR


_YEAR_MAJOR = re.compile(r"^(\s*)20(\d{2})(?=\.)")


def _compared(target: _Target, bounds: _Bounds) -> str | None:
    """범위 비교에 쓴 자산 쪽 값(원래 표기). 연도형 맞춤으로 자산 쪽을 바꿨으면 바꾼 표기(2023.008 → 23.008)."""
    if target.version is None or not bounds:
        return None
    for _, value in bounds:
        boundary = None if value.endswith(".*") else parse_version(value)  # 접두 비교(.*)는 연도형 맞춤을 하지 않는다
        if boundary is not None and _year_aligned(target.version, boundary, _year_scheme(target))[0] != target.version:
            return _YEAR_MAJOR.sub(r"\1\2", target.raw_version)
    return target.raw_version


def _range_text(bounds: _Bounds) -> str:
    return ", ".join(f"v {relation} {value}" for relation, value in bounds) or "모든 버전"


def _same(left: str, right: str) -> bool:
    return left.strip().casefold() == right.strip().casefold()


def _cpe_check(cpe: CpeMatch, target: _Target) -> _Check:
    asset = target.asset
    if cpe.version is not None and asset.cpe_version is not None:
        # CPE가 version 칸에 정확한 값을 적었고 자산에 CPE 기준값이 있으면 칸별로 비교한다.
        base = f"NVD CPE {cpe.criteria}"
        if not _same(cpe.version, asset.cpe_version):
            return _Check(BASIS_CPE_RANGE, _Verdict.OUT, f"{base} (version 칸 {cpe.version} ≠ 자산 {asset.cpe_version})",
                          explicit=True, reason=EXCLUDE_CPE_FIELDS)
        if cpe.update is None:
            return _Check(BASIS_CPE_RANGE, _Verdict.IN, f"{base} (version 칸 {cpe.version} 일치, update 전체)",
                          explicit=True, compared=f"CPE {asset.cpe_version}")
        if asset.cpe_update is None:
            return _Check(BASIS_CPE_RANGE, _Verdict.UNKNOWN,
                          f"{base} (update 칸 {cpe.update}, 자산 CPE update 기준값 없음)")
        if not _same(cpe.update, asset.cpe_update):
            return _Check(BASIS_CPE_RANGE, _Verdict.OUT, f"{base} (update 칸 {cpe.update} ≠ 자산 {asset.cpe_update})",
                          explicit=True, reason=EXCLUDE_CPE_FIELDS)
        return _Check(BASIS_CPE_RANGE, _Verdict.IN, f"{base} (version·update 칸 일치: {cpe.version} {cpe.update})",
                      explicit=True, compared=f"CPE {asset.cpe_version}:{asset.cpe_update}")
    if cpe.version is not None:
        bounds = [("==", cpe.version)]
    else:
        bounds = [
            (relation, value)
            for relation, value in (
                (">=", cpe.version_start_including),
                (">", cpe.version_start_excluding),
                ("<=", cpe.version_end_including),
                ("<", cpe.version_end_excluding),
            )
            if value is not None
        ]
    verdict, evidence = _evaluate(target, bounds, f"NVD CPE {cpe.criteria} ({_range_text(bounds)})")
    return _Check(BASIS_CPE_RANGE, verdict, evidence, explicit=bool(bounds) and verdict is not _Verdict.UNKNOWN,
                  unbounded=not bounds, compared=_compared(target, bounds) if verdict is _Verdict.IN else None)


def _cna_check(product: AffectedProduct, target: _Target) -> _Check:
    source = f" {product.source}" if product.source else ""
    name = f"CNA{source} {product.vendor} {product.product}"
    covering: dict[str, str] = {}
    covering_compared: dict[str, str | None] = {}
    unknown = None
    wildcard = None
    labels: list[str] = []
    listed: list[str] = []
    has_versions = explicit = False
    parsed = [(item, *_version_alternatives(item, product)) for item in product.versions if item.version_type != "git"]
    # Atlassian 등은 ">= 1.0.0 affected", ">= 8.5.3 unaffected"처럼 분기별 수정 버전을 하한만으로 누적해 적는다.
    # 어느 항목이 어느 분기에 걸리는지 알 수 없으므로 이런 항목이 둘 이상이면 읽지 않는다(확인 필요).
    lower_only = [
        item for item, kind, alternatives in parsed
        if kind == "bounds" and item.less_than is None and item.less_than_or_equal is None
        and len(alternatives) == 1 and alternatives[0] and all(rel in (">=", ">") for rel, _ in alternatives[0])
    ]
    cumulative = len(lower_only) >= 2
    if cumulative:
        unknown = (f"하한만 적은 누적 표기({', '.join(repr(i.version) for i in lower_only[:3])} 등 {len(lower_only)}개)는 "
                   f"분기를 알 수 없어 비교하지 않음; {name}")
    for item, kind, alternatives in parsed:
        has_versions = True
        if cumulative and item in lower_only:
            continue
        if kind == "wildcard":
            if item.status == "affected" and wildcard is None:
                wildcard = f"{name} (v == *, 범위 없음, status={item.status})"
            continue
        if kind in ("label", "unknown"):
            if kind == "label":
                labels.append(item.version)
            elif unknown is None:
                unknown = f"버전 표기 {item.version!r}은 비교할 수 없음; {name} (status={item.status})"
            continue
        evidence = f"{name} ({' 또는 '.join(_range_text(b) for b in alternatives)}, status={item.status})"
        if item.status == "affected":
            listed.append(" 또는 ".join(_range_text(b) for b in alternatives))
        verdicts = [_evaluate(target, bounds, evidence, allow_prefix_upper=True) for bounds in alternatives]
        if any(verdict is _Verdict.IN for verdict, _ in verdicts):
            explicit = True
            covering.setdefault(item.status, evidence)
            inside = next(bounds for bounds, (verdict, _) in zip(alternatives, verdicts) if verdict is _Verdict.IN)
            covering_compared.setdefault(item.status, _compared(target, inside))
        elif all(verdict is _Verdict.OUT for verdict, _ in verdicts):
            explicit = True
        elif unknown is None:
            unknown = next(text for verdict, text in verdicts if verdict is _Verdict.UNKNOWN)

    if "affected" in covering:
        return _Check(BASIS_CNA_RANGE, _Verdict.IN, covering["affected"], explicit=True,
                      compared=covering_compared.get("affected"))
    if "unaffected" in covering:
        return _Check(BASIS_CNA_RANGE, _Verdict.OUT, covering["unaffected"], explicit=True)
    if unknown is not None:
        return _Check(BASIS_CNA_RANGE, _Verdict.UNKNOWN, unknown)
    if "unknown" in covering:
        return _Check(BASIS_CNA_RANGE, _Verdict.UNKNOWN, covering["unknown"])
    if wildcard is not None:
        return _Check(BASIS_CNA_RANGE, _Verdict.UNKNOWN, wildcard, unbounded=True)
    if labels:
        return _Check(BASIS_CNA_RANGE, _Verdict.UNKNOWN,
                      f"{name}, 버전 대신 제품 표기만 있음(예: {labels[0]!r})", labels=tuple(labels))
    if product.default_status == "affected":
        verdict, evidence = _evaluate(target, [], f"{name} (defaultStatus=affected)")
        return _Check(BASIS_CNA_RANGE, verdict, evidence, unbounded=True)
    if not has_versions and product.default_status != "unaffected":
        return _Check(BASIS_CNA_RANGE, _Verdict.UNKNOWN, f"{name}, 버전 정보 없음")
    if listed:
        shown = "; ".join(listed[:3]) + (f" 외 {len(listed) - 3}개" if len(listed) > 3 else "")
        name = f"{name} (영향 범위 {shown}에 자산 {target.raw_version} 없음)"
    return _Check(BASIS_CNA_RANGE, _Verdict.OUT, name, explicit=explicit)


def _name_matches(vendor: str | None, product: str | None, names: Iterable[tuple[str, str]]) -> bool:
    return (
        vendor is not None
        and product is not None
        and (normalize_name(vendor), normalize_name(product)) in names
    )


def _vendor_products(records: list[VulnRecord], target: _Target) -> tuple[list[str], list[str], str | None]:
    """같은 벤더의 영향 제품 목록: (NVD 분석 CPE 제품, CNA 제품, NVD 상태). 자산 표기가 있으면 빈 목록."""
    cpe_products: list[str] = []
    cna_products: list[str] = []
    status = None
    for record in records:
        if record.source != "nvd":
            continue
        status = status or record.vuln_status
        if record.vuln_status in ANALYZED_STATUSES:
            for cpe in record.cpe_matches:
                if cpe.vulnerable and cpe.vendor and cpe.product and normalize_name(cpe.vendor) in target.vendors:
                    cpe_products.append(cpe.product)
        for product in record.affected:
            if product.vendor and product.product and normalize_name(product.vendor) in target.vendors:
                cna_products.append(product.product)
    return list(dict.fromkeys(cpe_products)), list(dict.fromkeys(cna_products)), status


def _published(records: list[VulnRecord]):
    dates = [record.published for record in records if record.source == "nvd" and record.published is not None]
    return min(dates).date() if dates else None


def _not_listed(records: list[VulnRecord], target: _Target, labels: tuple[str, ...]
                ) -> tuple[str, str] | None:
    """이름만 일치 제외(5)와 지원 종료 예외(6). 제외면 ("exclude", 근거), 예외면 ("review", 근거), 해당 없음 None."""
    tokens = target.asset.version.casefold().split()
    if any(all(token in label.casefold() for token in tokens) for label in labels):
        return None  # 제품 표기에 자산 버전이 보이면 사람이 본다
    cpe_products, cna_products, status = _vendor_products(records, target)
    vendor = target.asset.vendor
    evidence = None
    if cpe_products and not any(_name_matches(vendor, p, target.names) for p in cpe_products):
        sample = ", ".join(cpe_products[:3]) + (f" 외 {len(cpe_products) - 3}개" if len(cpe_products) > 3 else "")
        evidence = f"NVD 분석({status}) CPE에 {vendor} 제품 {len(cpe_products)}개({sample})가 있으나 이 자산 표기는 없음"
    elif cna_products and not any(_name_matches(vendor, p, target.names) for p in cna_products):
        sample = ", ".join(cna_products[:3]) + (f" 외 {len(cna_products) - 3}개" if len(cna_products) > 3 else "")
        evidence = f"CNA 영향 제품에 {vendor} 제품 {len(cna_products)}개({sample})가 있으나 이 자산 표기는 없음"
    if evidence is None:
        return None
    published = _published(records)
    eol = target.asset.eol_date
    if eol is not None and published is not None and published > eol:
        family = [p for p in cpe_products + cna_products
                  if any(normalize_name(p).startswith(prefix) for prefix in target.families)]
        if family:
            return "review", (f"{EOL_NOTE} (공개 {published}, 지원 종료 {eol}; 같은 계열 "
                              f"{', '.join(dict.fromkeys(family[:3]))} 영향)")
    return "exclude", evidence


@dataclass(frozen=True)
class Evaluation:
    """match_all 결과: 확정·확인 필요 매칭과 제외. 둘 다 CVE, 자산 목록 순서."""

    matches: list[MatchResult]
    excluded: list[Exclusion]


def _decide(records: list[VulnRecord], target: _Target) -> MatchResult | Exclusion | None:
    cve_id, asset_id = records[0].cve_id, target.asset.id
    checks = [
        _cpe_check(cpe, target)
        for record in records for cpe in record.cpe_matches
        if cpe.vulnerable and _name_matches(cpe.vendor, cpe.product, target.names)
    ] + [
        _cna_check(product, target)
        for record in records for product in record.affected
        if _name_matches(product.vendor, product.product, target.names)
    ]

    def first(predicate) -> _Check | None:
        return next((check for check in checks if predicate(check)), None)

    explicit_outs = sorted((c for c in checks if c.verdict is _Verdict.OUT and c.explicit),
                           key=lambda c: c.basis != BASIS_CNA_RANGE)  # 벤더 CNA 먼저
    explicit_out = explicit_outs[0] if explicit_outs else None
    # 근거에는 명시 범위를 여러 개(최대 EXPLICIT_EVIDENCE개) 적는다. 첫 범위만 보면 관련 없는 판(예: classic)만 보일 수 있다.
    out_evidence = "; ".join(dict.fromkeys(c.evidence for c in explicit_outs[:EXPLICIT_EVIDENCE]))
    if (found := first(lambda c: c.verdict is _Verdict.IN and c.explicit)) is not None:
        return MatchResult(cve_id, asset_id, found.basis, found.evidence, found.compared)
    if (found := first(lambda c: c.verdict is _Verdict.IN)) is not None:  # 범위 없는 항목만 해당
        if explicit_out is not None:
            return Exclusion(cve_id, asset_id, EXCLUDE_EXPLICIT,
                             f"{out_evidence}; 범위 없는 {found.evidence}보다 명시 범위를 따름")
        return MatchResult(cve_id, asset_id, found.basis, found.evidence)
    if (found := first(lambda c: c.verdict is _Verdict.UNKNOWN and not c.unbounded and not c.labels)) is not None:
        return MatchResult(cve_id, asset_id, BASIS_NAME_ONLY, found.evidence)
    if (found := first(lambda c: c.verdict is _Verdict.UNKNOWN and c.unbounded)) is not None:
        if explicit_out is not None:
            return Exclusion(cve_id, asset_id, EXCLUDE_EXPLICIT,
                             f"{out_evidence}; 범위 없는 {found.evidence}보다 명시 범위를 따름")
        return MatchResult(cve_id, asset_id, BASIS_NAME_ONLY, found.evidence)
    if explicit_out is not None:
        return Exclusion(cve_id, asset_id, explicit_out.reason, out_evidence)
    if (found := first(lambda c: c.verdict is _Verdict.OUT)) is not None:
        return Exclusion(cve_id, asset_id, found.reason, found.evidence)

    labelled = first(lambda c: bool(c.labels))
    if labelled is not None:
        fallback = labelled.evidence
    else:
        named = next((r for r in records if _name_matches(r.vendor, r.product, target.names)), None)
        if named is None:
            return None
        fallback = f"{named.source.upper()} 이름 일치 ({named.vendor} / {named.product}), 버전 정보 없음"
    decision = _not_listed(records, target, labelled.labels if labelled else ())
    if decision is None:
        return MatchResult(cve_id, asset_id, BASIS_NAME_ONLY, fallback)
    kind, evidence = decision
    if kind == "review":
        return MatchResult(cve_id, asset_id, BASIS_NAME_ONLY, evidence)
    return Exclusion(cve_id, asset_id, EXCLUDE_NOT_LISTED, evidence)


def match_all(records: Iterable[VulnRecord], assets: Iterable[Asset]) -> Evaluation:
    """확정·확인 필요 매칭과 제외를 CVE, 자산 목록 순서로 돌려준다."""
    grouped: dict[str, list[VulnRecord]] = defaultdict(list)
    for record in records:
        grouped[record.cve_id].append(record)
    targets = [_target(asset) for asset in assets]
    matches: list[MatchResult] = []
    excluded: list[Exclusion] = []
    for cve_id in sorted(grouped):
        for target in targets:
            decision = _decide(grouped[cve_id], target)
            if isinstance(decision, MatchResult):
                matches.append(_distro_downgrade(decision, target.asset))
            elif isinstance(decision, Exclusion):
                excluded.append(decision)
    return Evaluation(matches, excluded)


DISTRO_NOTE = "자동 확인 배너가 배포판 패키지 표기라 백포트로 이미 패치됐을 수 있음: 확정 → 확인 필요"


def _distro_downgrade(result: MatchResult, asset: Asset) -> MatchResult:
    """배포판 패키지 배너로 확인한 자산은 범위 안이어도 확인 필요로 둔다(버전 문자열과 실제 패치 수준이 다를 수 있다)."""
    discovery = asset.discovery
    if discovery is None or discovery.status != DISCOVERY_DISTRO or result.status != MATCH_CONFIRMED:
        return result
    return MatchResult(result.cve_id, result.asset_id, result.basis, f"{result.evidence}; {DISTRO_NOTE}",
                       result.compared_version, downgraded=DOWNGRADE_DISTRO)


def match(records: Iterable[VulnRecord], assets: Iterable[Asset]) -> list[MatchResult]:
    """Return confirmed and review matches in CVE and inventory order."""
    return match_all(records, assets).matches
