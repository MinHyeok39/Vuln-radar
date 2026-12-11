"""Collect records from the CISA KEV catalog."""

from __future__ import annotations

import logging
import re
import time
from datetime import date
from typing import Any

from vuln_radar.models import SOURCE_KEV, Reference, VulnRecord

from ._common import HttpSession, Sleep, get_json, new_session, parse_date

SOURCE = SOURCE_KEV
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

logger = logging.getLogger(__name__)
_NOTE_URL = re.compile(r"""https?://[^\s<>"';]+""", re.IGNORECASE)


def parse(payload: dict[str, Any]) -> list[VulnRecord]:
    records = []
    for index, item in enumerate(payload["vulnerabilities"]):
        try:
            record = VulnRecord(
                cve_id=item["cveID"],
                source=SOURCE,
                vendor=(item.get("vendorProject") or "").strip() or None,
                product=(item.get("product") or "").strip() or None,
                title=item.get("vulnerabilityName"),
                description=item.get("shortDescription"),
                in_kev=True,
                kev_date_added=parse_date(item.get("dateAdded")),
                kev_due_date=parse_date(item.get("dueDate")),
                kev_known_ransomware={"Known": True, "Unknown": False}.get(
                    item.get("knownRansomwareCampaignUse")
                ),
                cwes=list(item.get("cwes") or []),
                references=[
                    Reference(url=url.rstrip(".,)"))
                    for url in _NOTE_URL.findall(item.get("notes") or "")
                ],
                raw=item,
            )
        except (AttributeError, KeyError, TypeError, ValueError):
            logger.warning("Skipping malformed KEV entry at index %d", index)
            continue
        records.append(record)
    return records


def collect(
    *,
    since: date | None = None,
    session: HttpSession | None = None,
    sleep: Sleep = time.sleep,
) -> list[VulnRecord]:
    if session is None:
        with new_session() as owned_session:
            return collect(since=since, session=owned_session, sleep=sleep)

    records = parse(get_json(session, KEV_URL, sleep=sleep))
    if since is None:
        return records
    return [
        record for record in records
        if record.kev_date_added is not None and record.kev_date_added >= since
    ]
