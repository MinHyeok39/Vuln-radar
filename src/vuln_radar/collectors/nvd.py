"""Collect CVE updates from the NVD CVE API 2.0."""

from __future__ import annotations

import logging
import os
import re
import time
from datetime import UTC, datetime, timedelta
from typing import Any

from vuln_radar.models import SOURCE_NVD, CpeMatch, Reference, VulnRecord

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
    if len(components) != 13 or components[:2] != ["cpe", "2.3"]:
        raise ValueError("invalid CPE 2.3 criteria")

    vendor, product, version = (
        None if value in ("*", "-") else _CPE_ESCAPE.sub(r"\1", value)
        for value in components[3:6]
    )
    return CpeMatch(
        criteria=criteria,
        vendor=vendor,
        product=product,
        version=version,
        version_start_including=match.get("versionStartIncluding"),
        version_start_excluding=match.get("versionStartExcluding"),
        version_end_including=match.get("versionEndIncluding"),
        version_end_excluding=match.get("versionEndExcluding"),
        vulnerable=match["vulnerable"],
        match_criteria_id=match.get("matchCriteriaId"),
    )


def _parse_cve(cve: dict[str, Any]) -> VulnRecord:
    metrics = cve.get("metrics", {})
    metric = {}
    for key in _METRIC_KEYS:
        entries = metrics.get(key, [])
        if entries:
            metric = next((entry for entry in entries if entry.get("type") == "Primary"), entries[0])
            break
    cvss = metric.get("cvssData", {})
    severity = metric.get("baseSeverity") if key == "cvssMetricV2" else cvss.get("baseSeverity")

    matches = [
        _cpe_match(match)
        for configuration in cve.get("configurations", [])
        for node in configuration["nodes"]
        for match in node["cpeMatch"]
    ]
    vulnerable = next((match for match in matches if match.vulnerable), None)
    vendor = vulnerable.vendor if vulnerable else None
    product = vulnerable.product if vulnerable else None
    if not matches:
        # NVD affected[].affectedData[] carries structured vendor and product names.
        affected = next(
            (
                entry
                for group in cve.get("affected", [])
                for entry in group.get("affectedData", [])
                if entry.get("vendor") and entry.get("product")
            ),
            {},
        )
        vendor, product = affected.get("vendor"), affected.get("product")

    in_kev = "cisaExploitAdd" in cve
    return VulnRecord(
        cve_id=cve["id"],
        source=SOURCE,
        vendor=vendor,
        product=product,
        title=cve.get("cisaVulnerabilityName") if in_kev else None,
        description=next((d["value"] for d in cve.get("descriptions", []) if d["lang"] == "en"), None),
        published=parse_datetime(cve.get("published")),
        last_modified=parse_datetime(cve.get("lastModified")),
        assigner=cve.get("sourceIdentifier"),
        vuln_status=cve.get("vulnStatus"),
        cvss_score=to_float(cvss.get("baseScore")),
        cvss_severity=severity.upper() if severity else None,
        cvss_version=cvss.get("version"),
        cvss_vector=cvss.get("vectorString"),
        cwes=list(dict.fromkeys(
            item["value"]
            for weakness in cve.get("weaknesses", [])
            for item in weakness["description"]
            if item["value"].startswith("CWE-")
        )),
        cpe_matches=matches,
        in_kev=in_kev,
        kev_date_added=parse_date(cve.get("cisaExploitAdd")),
        kev_due_date=parse_date(cve.get("cisaActionDue")) if in_kev else None,
        references=[
            Reference(ref["url"], ref.get("source"), ref.get("tags", []))
            for ref in cve.get("references", [])
        ],
        raw=cve,
    )


def parse(payload: dict[str, Any]) -> list[VulnRecord]:
    """Convert one NVD response page to records."""
    records = []
    for index, item in enumerate(payload.get("vulnerabilities", [])):
        try:
            cve = item["cve"]
            if cve.get("vulnStatus") == "Rejected":
                logger.debug("Skipping rejected NVD CVE at index %d", index)
                continue
            records.append(_parse_cve(cve))
        except (AttributeError, KeyError, TypeError, ValueError):
            logger.warning("Skipping malformed NVD CVE at index %d", index)
    return records


def collect(
    *,
    hours: int = 24,
    now: datetime | None = None,
    api_key: str | None = None,
    results_per_page: int = 2000,
    session: HttpSession | None = None,
    sleep: Sleep = time.sleep,
) -> list[VulnRecord]:
    """Fetch CVEs modified during the requested UTC window."""
    if not 0 <= hours <= MAX_HOURS:
        raise ValueError("hours must be between 0 and 2880 (120 days)")
    if not 1 <= results_per_page <= 2000:
        raise ValueError("results_per_page must be between 1 and 2000")
    if session is None:
        with new_session() as owned_session:
            return collect(
                hours=hours, now=now, api_key=api_key, results_per_page=results_per_page,
                session=owned_session, sleep=sleep,
            )

    if now is None:
        end = datetime.now(UTC)
    elif now.tzinfo is None:
        end = now.replace(tzinfo=UTC)
    else:
        end = now.astimezone(UTC)
    start = end - timedelta(hours=hours)
    params = {
        "lastModStartDate": start.isoformat(timespec="milliseconds"),
        "lastModEndDate": end.isoformat(timespec="milliseconds"),
        "resultsPerPage": results_per_page,
    }
    key = os.environ.get("NVD_API_KEY") if api_key is None else api_key
    headers = {"apiKey": key} if key else None
    delay = KEYED_DELAY if key else PUBLIC_DELAY

    def retry_sleep(seconds: float) -> None:
        sleep(max(delay, seconds))

    records: dict[str, VulnRecord] = {}
    start_index = 0
    while True:
        try:
            payload = get_json(
                session, NVD_URL,
                params={**params, "startIndex": start_index},
                headers=headers, retry_statuses=RETRY_STATUSES | {403}, sleep=retry_sleep,
            )
        except CollectorError as exc:
            if not key or exc.__cause__ is None:
                raise
            # Request failures may carry a PreparedRequest with the API header.
            message = str(exc).partition(" failed:")[0]
            if message == f"GET {NVD_URL}":
                message += " failed"
            safe_error = CollectorError(message)
        else:
            safe_error = None
        if safe_error is not None:
            raise safe_error

        if not payload.get("vulnerabilities"):
            break
        for record in parse(payload):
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
