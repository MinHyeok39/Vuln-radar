from datetime import date

import pytest

from vuln_radar.collectors import kev
from vuln_radar.collectors._common import CollectorError
from vuln_radar.models import Reference


def test_parse_maps_catalog_fields(load_fixture):
    payload = load_fixture("kev_catalog.json")
    records = kev.parse(payload)
    assert len(records) == 6
    record = records[0]
    assert record.cve_id == "CVE-2026-136858"
    assert record.source == kev.SOURCE == "kev"
    assert (record.vendor, record.product) == ("JetBrains", "TeamCity")
    assert record.title == payload["vulnerabilities"][0]["vulnerabilityName"]
    assert record.description == payload["vulnerabilities"][0]["shortDescription"]
    assert record.in_kev is True
    assert record.kev_date_added == date(2026, 12, 10)
    assert record.kev_due_date == date(2026, 12, 13)
    assert record.kev_known_ransomware is False
    assert records[-1].kev_known_ransomware is True
    assert record.cwes == ["CWE-639"]
    assert record.references == [
        Reference(url="https://blog.jetbrains.com/teamcity/2026/12/cve-2026-136858"),
        Reference(url="https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk"),
        Reference(url="https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk"),
        Reference(url="https://nvd.nist.gov/vuln/detail/CVE-2026-136858"),
    ]
    assert record.raw is payload["vulnerabilities"][0]


def test_parse_skips_broken_entries_and_handles_optional_fields(load_fixture, caplog):
    payload = load_fixture("kev_catalog.json")
    good = {**payload["vulnerabilities"][0], "vendorProject": " JetBrains ", "product": " TeamCity "}
    good.pop("cwes")
    good["knownRansomwareCampaignUse"] = "Unspecified"
    payload["vulnerabilities"] = [{}, {"cveID": "bad"}, None, good]
    record, = kev.parse(payload)
    assert len(caplog.records) == 3
    assert (record.vendor, record.product) == ("JetBrains", "TeamCity")
    assert record.cwes == []
    assert record.kev_known_ransomware is None


def test_collect_filters_since_inclusively(load_fixture, fake_session):
    payload = load_fixture("kev_catalog.json")
    session = fake_session(payload)
    records = kev.collect(since=date(2026, 12, 10), session=session)
    assert [record.cve_id for record in records] == [
        item["cveID"] for item in payload["vulnerabilities"] if item["dateAdded"] == "2026-12-10"
    ]
    assert len(session.calls) == 1
    assert session.calls[0]["url"] == kev.KEV_URL


def test_collect_raises_on_http_error(fake_session, fake_response):
    session = fake_session(fake_response(status_code=404))
    with pytest.raises(CollectorError, match="HTTP 404"):
        kev.collect(session=session)
