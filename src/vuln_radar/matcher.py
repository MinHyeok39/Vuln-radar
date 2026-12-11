"""Match collected vulnerability records against an asset inventory."""

from __future__ import annotations

import operator
import re
from collections import defaultdict
from collections.abc import Iterable
from enum import Enum, auto
from pathlib import Path

import yaml
from packaging.version import InvalidVersion, Version

from .models import (
    BASIS_CNA_RANGE,
    BASIS_CPE_RANGE,
    BASIS_NAME_ONLY,
    AffectedProduct,
    Asset,
    AssetAlias,
    CpeMatch,
    MatchResult,
    VulnRecord,
)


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


def _evaluate(
    asset_version: Version | None,
    raw_version: str,
    bounds: list[tuple[str, str]],
    evidence: str,
    *,
    allow_prefix_upper: bool = False,
) -> tuple[_Verdict, str]:
    if asset_version is None:
        return (
            _Verdict.UNKNOWN,
            f"자산 버전 {raw_version!r}은 packaging으로 비교할 수 없음; {evidence}",
        )
    invalid_boundary = None
    for relation, value in bounds:
        try:
            if allow_prefix_upper and relation in {"<", "<="} and value.endswith(".*"):
                prefix = Version(value[:-2]).release
                width = len(prefix)
                release = (asset_version.release + (0,) * width)[:width]
                within = _COMPARISONS[relation](release, prefix)
            else:
                within = _COMPARISONS[relation](asset_version, Version(value))
        except InvalidVersion:
            if invalid_boundary is None:
                invalid_boundary = value
            continue
        if not within:
            return _Verdict.OUT, evidence
    if invalid_boundary is not None:
        return (
            _Verdict.UNKNOWN,
            f"버전 경계 {invalid_boundary!r}은 packaging으로 비교할 수 없음; {evidence}",
        )
    return _Verdict.IN, evidence


def _range_text(bounds: list[tuple[str, str]]) -> str:
    return ", ".join(f"v {relation} {value}" for relation, value in bounds) or "모든 버전"


def _cpe_verdict(
    cpe: CpeMatch, version: Version | None, raw_version: str
) -> tuple[_Verdict, str]:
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
    evidence = f"NVD CPE {cpe.criteria} ({_range_text(bounds)})"
    return _evaluate(version, raw_version, bounds, evidence)


def _cna_verdict(
    product: AffectedProduct, version: Version | None, raw_version: str
) -> tuple[_Verdict, str]:
    source = f" {product.source}" if product.source else ""
    name = f"CNA{source} {product.vendor} {product.product}"
    covering = {}
    unknown = None
    has_versions = False
    for item in product.versions:
        if item.version_type == "git":
            continue
        has_versions = True
        if item.less_than is None and item.less_than_or_equal is None:
            bounds = [("==", item.version)]
        else:
            bounds = [(">=", item.version)]
            if item.less_than is not None and item.less_than != "*":
                bounds.append(("<", item.less_than))
            if item.less_than_or_equal is not None and item.less_than_or_equal != "*":
                bounds.append(("<=", item.less_than_or_equal))
        evidence = f"{name} ({_range_text(bounds)}, status={item.status})"
        verdict, evidence = _evaluate(
            version, raw_version, bounds, evidence, allow_prefix_upper=True
        )
        if verdict is _Verdict.IN:
            covering.setdefault(item.status, evidence)
        elif verdict is _Verdict.UNKNOWN and unknown is None:
            unknown = evidence

    if "affected" in covering:
        return _Verdict.IN, covering["affected"]
    if "unaffected" in covering:
        return _Verdict.OUT, covering["unaffected"]
    if unknown is not None:
        return _Verdict.UNKNOWN, unknown
    if "unknown" in covering:
        return _Verdict.UNKNOWN, covering["unknown"]
    if product.default_status == "affected":
        evidence = f"{name} (defaultStatus=affected)"
        return _evaluate(version, raw_version, [], evidence)
    if not has_versions and product.default_status != "unaffected":
        return _Verdict.UNKNOWN, f"{name}, 버전 정보 없음"
    return _Verdict.OUT, name


def _name_matches(
    vendor: str | None, product: str | None, names: set[tuple[str, str]]
) -> bool:
    return (
        vendor is not None
        and product is not None
        and (normalize_name(vendor), normalize_name(product)) in names
    )


def _match_asset(
    records: list[VulnRecord],
    names: set[tuple[str, str]],
    version: Version | None,
    raw_version: str,
) -> tuple[str, str] | None:
    cpes = (
        cpe for record in records for cpe in record.cpe_matches
        if cpe.vulnerable and _name_matches(cpe.vendor, cpe.product, names)
    )
    products = (
        product for record in records for product in record.affected
        if _name_matches(product.vendor, product.product, names)
    )
    has_candidates = False
    unknown = None
    candidate_groups = (
        (BASIS_CPE_RANGE, (_cpe_verdict(cpe, version, raw_version) for cpe in cpes)),
        (BASIS_CNA_RANGE, (_cna_verdict(product, version, raw_version) for product in products)),
    )
    for basis, candidates in candidate_groups:
        for verdict, evidence in candidates:
            has_candidates = True
            if verdict is _Verdict.IN:
                return basis, evidence
            if verdict is _Verdict.UNKNOWN and unknown is None:
                unknown = evidence
    if unknown is not None:
        return BASIS_NAME_ONLY, unknown
    if not has_candidates:
        for record in records:
            if _name_matches(record.vendor, record.product, names):
                return (
                    BASIS_NAME_ONLY,
                    f"{record.source.upper()} 이름 일치 ({record.vendor} / {record.product}), 버전 정보 없음",
                )
    return None


def match(records: Iterable[VulnRecord], assets: Iterable[Asset]) -> list[MatchResult]:
    """Return confirmed and review matches in CVE and inventory order."""
    grouped = defaultdict(list)
    for record in records:
        grouped[record.cve_id].append(record)

    inventory = []
    for asset in assets:
        names = {(normalize_name(vendor), normalize_name(product)) for vendor, product in asset.names()}
        try:
            version = Version(asset.version)
        except InvalidVersion:
            version = None
        inventory.append((asset, names, version))

    results = []
    for cve_id in sorted(grouped):
        for asset, names, version in inventory:
            decision = _match_asset(grouped[cve_id], names, version, asset.version)
            if decision is not None:
                basis, evidence = decision
                results.append(MatchResult(cve_id, asset.id, basis, evidence))
    return results
