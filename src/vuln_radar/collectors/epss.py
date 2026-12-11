"""Collect EPSS scores from FIRST for a set of CVEs."""

from __future__ import annotations

import logging
import time
from collections.abc import Iterable
from typing import Any

from vuln_radar.models import SOURCE_EPSS, VulnRecord, normalize_cve_id

from ._common import CollectorError, HttpSession, Sleep, get_json, new_session, parse_date, to_float

SOURCE = SOURCE_EPSS
EPSS_URL = "https://api.first.org/data/v1/epss"

logger = logging.getLogger(__name__)


def parse(payload: dict[str, Any]) -> list[VulnRecord]:
    if payload.get("status-code") not in (200, "200"):
        raise CollectorError("EPSS response did not report status-code 200")

    records = []
    for index, row in enumerate(payload["data"]):
        try:
            record = VulnRecord(
                cve_id=row["cve"],
                source=SOURCE,
                epss_score=to_float(row.get("epss")),
                epss_percentile=to_float(row.get("percentile")),
                epss_date=parse_date(row.get("date")),
                raw=row,
            )
        except (KeyError, TypeError, ValueError):
            logger.warning("Skipping malformed EPSS row at index %d", index)
            continue
        records.append(record)
    return records


def collect(
    cve_ids: Iterable[str],
    *,
    batch_size: int = 100,
    session: HttpSession | None = None,
    sleep: Sleep = time.sleep,
) -> list[VulnRecord]:
    if batch_size <= 0:
        raise ValueError("batch_size must be positive")

    unique_ids: dict[str, None] = {}
    for index, cve_id in enumerate(cve_ids):
        try:
            unique_ids[normalize_cve_id(cve_id)] = None
        except ValueError:
            logger.warning("Skipping invalid CVE ID at index %d", index)
    if not unique_ids:
        return []

    ids = list(unique_ids)
    if session is None:
        with new_session() as owned_session:
            return _collect_batches(ids, batch_size, owned_session, sleep)
    return _collect_batches(ids, batch_size, session, sleep)


def _collect_batches(
    ids: list[str], batch_size: int, session: HttpSession, sleep: Sleep
) -> list[VulnRecord]:
    records = []
    for start in range(0, len(ids), batch_size):
        batch = ids[start:start + batch_size]
        cve_query = ",".join(batch)
        offset = 0
        while True:
            payload = get_json(
                session,
                EPSS_URL,
                params={"cve": cve_query, "limit": len(batch), "offset": offset},
                sleep=sleep,
            )
            records.extend(parse(payload))
            # Pagination counts source rows, including any malformed rows skipped by parse.
            row_count = len(payload["data"])
            offset += row_count
            if offset >= payload.get("total", offset):
                break
            if row_count == 0:
                raise CollectorError("EPSS returned an empty page before reaching its total")
    return records
