import json
from datetime import date, datetime, timezone

import pytest

from vuln_radar.models import SOURCE_NVD, CpeMatch, Reference, VulnRecord, normalize_cve_id


def test_defaults_keep_cpe_less_record_usable():
    record = VulnRecord(
        cve_id=" cve-2026-12345 ",
        source=SOURCE_NVD,
        description="Example product has an example flaw.",
        assigner="psirt@example.invalid",
        raw={"id": "CVE-2026-12345"},
    )
    assert record.cve_id == "CVE-2026-12345"
    assert record.cpe_matches == []
    assert record.has_cpe is False
    assert record.references == []
    assert record.in_kev is False
    assert record.epss_score is None
    assert record.raw == {"id": "CVE-2026-12345"}


def test_mutable_defaults_are_not_shared():
    a = VulnRecord(cve_id="CVE-2026-0001", source="kev")
    b = VulnRecord(cve_id="CVE-2026-0002", source="kev")
    a.references.append(Reference(url="https://example.invalid"))
    assert b.references == []


@pytest.mark.parametrize("bad", ["", "CVE-26-1", "GHSA-xxxx-yyyy-zzzz", "CVE-2026-12"])
def test_invalid_cve_id_rejected(bad):
    with pytest.raises(ValueError):
        normalize_cve_id(bad)


def test_unknown_source_rejected():
    with pytest.raises(ValueError):
        VulnRecord(cve_id="CVE-2026-0001", source="osv")


def test_to_dict_is_json_serializable():
    record = VulnRecord(
        cve_id="CVE-2026-0001",
        source=SOURCE_NVD,
        published=datetime(2026, 12, 10, 3, 0, tzinfo=timezone.utc),
        kev_date_added=date(2026, 12, 9),
        cpe_matches=[
            CpeMatch(
                criteria="cpe:2.3:a:example:widget:*:*:*:*:*:*:*:*",
                vendor="example",
                product="widget",
                version_end_excluding="2.4.1",
            )
        ],
        references=[Reference(url="https://example.invalid/advisory", tags=["Vendor Advisory"])],
    )
    data = record.to_dict()
    json.dumps(data)
    assert data["published"] == "2026-12-10T03:00:00+00:00"
    assert data["kev_date_added"] == "2026-12-09"
    assert data["cpe_matches"][0]["version_end_excluding"] == "2.4.1"
    assert data["references"][0]["tags"] == ["Vendor Advisory"]
