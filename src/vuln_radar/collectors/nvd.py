"""Collect CVE updates from the NVD CVE API 2.0, including CNA affected products."""

from __future__ import annotations

import logging
import os
import re
import time
from collections.abc import Callable, Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from vuln_radar.models import (
    AFFECTED_STATUSES,
    SOURCE_NVD,
    AffectedProduct,
    AffectedVersion,
    CpeMatch,
    Reference,
    VulnRecord,
    normalize_cve_id,
)

from ._common import (
    RETRY_STATUSES,
    CollectorError,
    HttpSession,
    Sleep,
    get_json,
    new_session,
    parse_date,
    parse_datetime,
    to_float,
)

SOURCE = SOURCE_NVD
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PUBLIC_DELAY = 6.0
KEYED_DELAY = 0.6
MAX_HOURS = 120 * 24
_METRIC_KEYS = ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2")
_CPE_COMPONENT = re.compile(r"(?:\\.|[^:\\])*")
_CPE_ESCAPE = re.compile(r"\\(.)")
logger = logging.getLogger(__name__)


def _cpe_match(match: dict[str, Any]) -> CpeMatch:
    criteria = match["criteria"]
    vulnerable = match["vulnerable"]
    if not isinstance(vulnerable, bool):
        raise ValueError("invalid CPE vulnerable flag")
    components = []
    offset = 0
    while True:
        component = _CPE_COMPONENT.match(criteria, offset)
        components.append(component.group())
        offset = component.end()
        if offset == len(criteria):
            break
        if criteria[offset] != ":":
            raise ValueError("invalid CPE escape")
        offset += 1
    if len(components) != 13 or not all(components) or components[:2] != ["cpe", "2.3"]:
        raise ValueError("invalid CPE 2.3 criteria")

    vendor, product, version = (
        None if value in ("*", "-") else _CPE_ESCAPE.sub(r"\1", value)
        for value in components[3:6]
    )
    update = None if components[6] == "*" else _CPE_ESCAPE.sub(r"\1", components[6])
    return CpeMatch(
        criteria=criteria,
        vendor=vendor,
        product=product,
        version=version,
        version_start_including=match.get("versionStartIncluding"),
        version_start_excluding=match.get("versionStartExcluding"),
        version_end_including=match.get("versionEndIncluding"),
        version_end_excluding=match.get("versionEndExcluding"),
        vulnerable=vulnerable,
        match_criteria_id=match.get("matchCriteriaId"),
        update=update,
    )


def _array(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def _objects(value: Any) -> list[dict[str, Any]]:
    return [item for item in _array(value) if isinstance(item, dict)]


def _parse_cpe_matches(cve: dict[str, Any], cve_id: str) -> list[CpeMatch]:
    matches = []
    for configuration in _objects(cve.get("configurations")):
        for node in _objects(configuration.get("nodes")):
            for match in _array(node.get("cpeMatch")):
                try:
                    matches.append(_cpe_match(match))
                except (KeyError, TypeError, ValueError):
                    logger.warning("Skipping malformed NVD CPE match for %s", cve_id)
    return matches


def _text(value: Any) -> str | None:
    return (value.strip() or None) if isinstance(value, str) else None


def _parse_affected_versions(value: Any, cve_id: str) -> list[AffectedVersion]:
    versions = []
    for entry in _array(value):
        if isinstance(entry, dict):
            version = _text(entry.get("version"))
            status = _text(entry.get("status"))
            if version is not None and status in AFFECTED_STATUSES:
                versions.append(AffectedVersion(
                    version=version,
                    status=status,
                    less_than=_text(entry.get("lessThan")),
                    less_than_or_equal=_text(entry.get("lessThanOrEqual")),
                    version_type=_text(entry.get("versionType")),
                ))
                continue
        logger.warning("Skipping malformed NVD affected version for %s", cve_id)
    return versions


def _parse_affected(value: Any, cve_id: str) -> list[AffectedProduct]:
    products = []
    for group in _objects(value):
        source = _text(group.get("source"))
        for entry in _objects(group.get("affectedData")):
            vendor = _text(entry.get("vendor"))
            product = _text(entry.get("product"))
            package_name = _text(entry.get("packageName"))
            purl = _text(entry.get("packageURL"))
            if not any((vendor, product, package_name, purl)):
                continue
            default_status = _text(entry.get("defaultStatus"))
            products.append(AffectedProduct(
                source=source,
                vendor=vendor,
                product=product,
                package_name=package_name,
                purl=purl,
                default_status=default_status if default_status in AFFECTED_STATUSES else None,
                versions=_parse_affected_versions(entry.get("versions"), cve_id),
            ))
    return products


def _parse_cve(cve: dict[str, Any], cve_id: str) -> VulnRecord:
    metrics = cve.get("metrics")
    if not isinstance(metrics, dict):
        metrics = {}
    metric = {}
    for key in _METRIC_KEYS:
        entries = _objects(metrics.get(key))
        if entries:
            metric = next((entry for entry in entries if entry.get("type") == "Primary"), entries[0])
            break
    cvss = metric.get("cvssData")
    if not isinstance(cvss, dict):
        cvss = {}
    severity = metric.get("baseSeverity") if key == "cvssMetricV2" else cvss.get("baseSeverity")

    matches = _parse_cpe_matches(cve, cve_id)
    vulnerable = next((match for match in matches if match.vulnerable), None)
    vendor = vulnerable.vendor if vulnerable else None
    product = vulnerable.product if vulnerable else None
    if not matches:
        # NVD affected[].affectedData[] carries structured vendor and product names.
        affected = next(
            (
                entry
                for group in _objects(cve.get("affected"))
                for entry in _objects(group.get("affectedData"))
                if entry.get("vendor") and entry.get("product")
            ),
            {},
        )
        vendor, product = affected.get("vendor"), affected.get("product")

    in_kev = "cisaExploitAdd" in cve
    return VulnRecord(
        cve_id=cve_id,
        source=SOURCE,
        vendor=vendor,
        product=product,
        title=cve.get("cisaVulnerabilityName") if in_kev else None,
        description=next(
            (d["value"] for d in _objects(cve.get("descriptions"))
             if d.get("lang") == "en" and isinstance(d.get("value"), str)),
            None,
        ),
        published=parse_datetime(cve.get("published")),
        last_modified=parse_datetime(cve.get("lastModified")),
        assigner=cve.get("sourceIdentifier"),
        vuln_status=cve.get("vulnStatus"),
        cvss_score=to_float(cvss.get("baseScore")),
        cvss_severity=severity.upper() if isinstance(severity, str) and severity else None,
        cvss_version=cvss.get("version"),
        cvss_vector=cvss.get("vectorString"),
        cwes=list(dict.fromkeys(
            item["value"]
            for weakness in _objects(cve.get("weaknesses"))
            for item in _objects(weakness.get("description"))
            if isinstance(item.get("value"), str) and item["value"].startswith("CWE-")
        )),
        cpe_matches=matches,
        affected=_parse_affected(cve.get("affected"), cve_id),
        in_kev=in_kev,
        kev_date_added=parse_date(cve.get("cisaExploitAdd")),
        kev_due_date=parse_date(cve.get("cisaActionDue")) if in_kev else None,
        references=[
            Reference(ref["url"], ref.get("source"), _array(ref.get("tags")))
            for ref in _objects(cve.get("references"))
            if isinstance(ref.get("url"), str)
        ],
        raw=cve,
    )


def _validate_page(payload: Any) -> None:
    if not isinstance(payload, dict) or not isinstance(payload.get("vulnerabilities"), list):
        raise CollectorError("Invalid NVD response: vulnerabilities must be a list")
    total = payload.get("totalResults")
    if type(total) is not int or total < 0:
        raise CollectorError("Invalid NVD response: totalResults must be a non-negative integer")


def parse(payload: dict[str, Any]) -> list[VulnRecord]:
    """Convert one NVD response page to records."""
    _validate_page(payload)
    records = []
    for index, item in enumerate(payload["vulnerabilities"]):
        try:
            cve = item["cve"]
            if cve.get("vulnStatus") == "Rejected":
                logger.debug("Skipping rejected NVD CVE at index %d", index)
                continue
            cve_id = normalize_cve_id(cve["id"])
        except (AttributeError, KeyError, TypeError, ValueError):
            logger.warning("Skipping malformed NVD CVE at index %d", index)
            continue
        records.append(_parse_cve(cve, cve_id))
    return records


def _resolve_api_key(api_key: str | None) -> tuple[dict[str, str] | None, float, bool]:
    key = os.environ.get("NVD_API_KEY") if api_key is None else api_key
    headers = {"apiKey": key} if key else None
    delay = KEYED_DELAY if key else PUBLIC_DELAY
    return headers, delay, bool(key)


def _fetch_nvd(
    session: HttpSession,
    params: dict[str, Any],
    *,
    headers: dict[str, str] | None,
    delay: float,
    has_key: bool,
    sleep: Sleep,
) -> Any:
    def retry_sleep(seconds: float) -> None:
        sleep(max(delay, seconds))

    try:
        return get_json(
            session,
            NVD_URL,
            params=params,
            headers=headers,
            retry_statuses=RETRY_STATUSES | {403},
            sleep=retry_sleep,
        )
    except CollectorError as exc:
        if not has_key or exc.__cause__ is None:
            raise
        # Request failures may carry a PreparedRequest with the API header.
        message = str(exc).partition(" failed:")[0]
        if message == f"GET {NVD_URL}":
            message += " failed"
        safe_error = CollectorError(message)
    raise safe_error


def collect(
    *,
    hours: int = 24,
    now: datetime | None = None,
    since: datetime | None = None,
    api_key: str | None = None,
    results_per_page: int = 2000,
    session: HttpSession | None = None,
    sleep: Sleep = time.sleep,
) -> list[VulnRecord]:
    """Fetch CVEs modified during the requested UTC window.

    The window ends at ``now`` (default: current time). It starts at ``since`` when given,
    otherwise ``hours`` before the end. The NVD API allows at most 120 days per window.
    """
    if not 0 <= hours <= MAX_HOURS:
        raise ValueError("hours must be between 0 and 2880 (120 days)")
    if not 1 <= results_per_page <= 2000:
        raise ValueError("results_per_page must be between 1 and 2000")
    if session is None:
        with new_session() as owned_session:
            return collect(
                hours=hours, now=now, since=since, api_key=api_key,
                results_per_page=results_per_page, session=owned_session, sleep=sleep,
            )

    if now is None:
        end = datetime.now(UTC)
    elif now.tzinfo is None:
        end = now.replace(tzinfo=UTC)
    else:
        end = now.astimezone(UTC)
    if since is None:
        start = end - timedelta(hours=hours)
    else:
        start = since.replace(tzinfo=UTC) if since.tzinfo is None else since.astimezone(UTC)
        if not timedelta(0) <= end - start <= timedelta(hours=MAX_HOURS):
            raise ValueError("since must be at most 120 days before the end of the window")
    params = {
        "lastModStartDate": start.isoformat(timespec="milliseconds"),
        "lastModEndDate": end.isoformat(timespec="milliseconds"),
        "resultsPerPage": results_per_page,
    }
    headers, delay, has_key = _resolve_api_key(api_key)

    records: dict[str, VulnRecord] = {}
    start_index = 0
    while True:
        payload = _fetch_nvd(
            session,
            {**params, "startIndex": start_index},
            headers=headers,
            delay=delay,
            has_key=has_key,
            sleep=sleep,
        )

        page_records = parse(payload)
        if not payload["vulnerabilities"]:
            break
        for record in page_records:
            previous = records.get(record.cve_id)
            if previous is None or (
                record.last_modified is not None
                and (previous.last_modified is None or record.last_modified > previous.last_modified)
            ):
                records[record.cve_id] = record
        start_index += results_per_page
        if start_index >= payload["totalResults"]:
            break
        sleep(delay)
    return list(records.values())


def collect_cve(
    cve_id: str,
    *,
    api_key: str | None = None,
    session: HttpSession | None = None,
    sleep: Sleep = time.sleep,
) -> VulnRecord | None:
    """Fetch a single CVE by ID from the NVD API."""
    normalized = normalize_cve_id(cve_id)
    if session is None:
        with new_session() as owned_session:
            return collect_cve(
                normalized, api_key=api_key, session=owned_session, sleep=sleep,
            )

    headers, delay, has_key = _resolve_api_key(api_key)
    payload = _fetch_nvd(
        session,
        {"cveId": normalized},
        headers=headers,
        delay=delay,
        has_key=has_key,
        sleep=sleep,
    )
    records = parse(payload)
    if payload["totalResults"] == 0 or not records:
        return None
    return records[0]


def collect_cves(
    cve_ids: Iterable[str],
    *,
    api_key: str | None = None,
    session: HttpSession | None = None,
    sleep: Sleep = time.sleep,
    on_result: Callable[[str, VulnRecord | None], None] | None = None,
) -> list[VulnRecord]:
    """Fetch multiple CVEs by ID, preserving input order for found records.

    ``on_result(cve_id, record_or_none)`` is called after each request, so callers can
    save progress before a later request fails or the process is stopped.
    """
    unique_ids: dict[str, None] = {}
    for index, cve_id in enumerate(cve_ids):
        try:
            unique_ids[normalize_cve_id(cve_id)] = None
        except ValueError:
            logger.warning("Skipping invalid CVE ID at index %d", index)
    if not unique_ids:
        return []

    if session is None:
        with new_session() as owned_session:
            return _collect_cve_list(
                list(unique_ids), api_key=api_key, session=owned_session, sleep=sleep,
                on_result=on_result,
            )
    return _collect_cve_list(
        list(unique_ids), api_key=api_key, session=session, sleep=sleep, on_result=on_result,
    )


def _collect_cve_list(
    cve_ids: list[str],
    *,
    api_key: str | None,
    session: HttpSession,
    sleep: Sleep,
    on_result: Callable[[str, VulnRecord | None], None] | None = None,
) -> list[VulnRecord]:
    _, delay, _ = _resolve_api_key(api_key)
    records: list[VulnRecord] = []
    for index, cve_id in enumerate(cve_ids):
        if index > 0:
            sleep(delay)
        record = collect_cve(cve_id, api_key=api_key, session=session, sleep=sleep)
        if on_result is not None:
            on_result(cve_id, record)
        if record is not None:
            records.append(record)
    return records
