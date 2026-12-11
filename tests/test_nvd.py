from datetime import UTC, date, datetime, timedelta, timezone
import logging
import traceback

import pytest
import requests

from vuln_radar.collectors import nvd
from vuln_radar.collectors._common import CollectorError
from vuln_radar.models import AffectedProduct, AffectedVersion


@pytest.fixture
def pages(load_fixture):
    return [load_fixture(f"nvd_page_{number}.json") for number in (1, 2)]


@pytest.mark.parametrize("key_source", ["none", "environment", "argument"])
def test_collect_pages(pages, fake_session, sleep_recorder, monkeypatch, key_source):
    key = None if key_source == "none" else "test-api-secret"
    options = {}
    if key_source != "none":
        monkeypatch.setenv("NVD_API_KEY", key if key_source == "environment" else "ignored")
    if key_source == "argument":
        options["api_key"] = key

    def first_page(url, params, headers):
        assert sleep_recorder.calls == []
        return pages[0]

    session = fake_session(first_page, pages[1])
    now = datetime(2026, 12, 11, 12, tzinfo=timezone(timedelta(hours=9)))
    records = nvd.collect(
        hours=25, now=now, results_per_page=2, session=session, sleep=sleep_recorder, **options
    )
    assert len(records) == 3
    assert len(session.calls) == 2
    assert sleep_recorder.calls == [0.6 if key else 6.0]
    for index, call in enumerate(session.calls):
        assert call["url"] == nvd.NVD_URL
        assert call["headers"] == ({"apiKey": key} if key else {})
        assert call["params"] == {
            "lastModStartDate": "2026-12-10T02:00:00.000+00:00",
            "lastModEndDate": "2026-12-11T03:00:00.000+00:00",
            "resultsPerPage": 2,
            "startIndex": index * 2,
        }


def test_collect_retries_403_and_stops_on_empty_page(fake_session, fake_response, sleep_recorder):
    session = fake_session(
        fake_response(status_code=403, headers={"Retry-After": "1"}),
        {"totalResults": 2001, "vulnerabilities": []},
    )
    assert nvd.collect(session=session, sleep=sleep_recorder) == []
    assert [call["params"]["startIndex"] for call in session.calls] == [0, 0]
    assert sleep_recorder.calls == [6.0]


def test_collect_hides_key_in_request_failure(fake_session, sleep_recorder, caplog):
    key = "test-api-secret"
    request = requests.Request("GET", nvd.NVD_URL, headers={"apiKey": key}).prepare()
    session = fake_session(*[requests.ConnectionError(key, request=request) for _ in range(4)])
    with pytest.raises(CollectorError) as error:
        nvd.collect(api_key=key, session=session, sleep=sleep_recorder)
    assert key not in repr(error.value)
    assert key not in "".join(traceback.format_exception(error.value))
    assert error.value.__cause__ is None
    assert error.value.__context__ is None
    assert key not in caplog.text


def test_collect_rejects_window_over_120_days(fake_session):
    with pytest.raises(ValueError, match="120 days"):
        nvd.collect(hours=2881, session=fake_session())


@pytest.mark.parametrize("newest_first", [True, False])
def test_collect_keeps_latest_duplicate(pages, fake_session, sleep_recorder, newest_first):
    older = pages[0]["vulnerabilities"][0]["cve"]
    newer = {**older, "lastModified": "2026-12-11T03:00:00.000"}
    first, second = (newer, older) if newest_first else (older, newer)
    session = fake_session(
        *({"totalResults": 2, "vulnerabilities": [{"cve": cve}]} for cve in (first, second))
    )
    result = nvd.collect(results_per_page=1, session=session, sleep=sleep_recorder)
    assert len(result) == 1
    assert result[0].last_modified == datetime(2026, 12, 11, 3, tzinfo=UTC)


def test_parse_live_records_and_skip_rejected(pages, caplog):
    first, second = pages
    with caplog.at_level(logging.DEBUG, logger=nvd.__name__):
        cpe_free, with_cpe = nvd.parse(first)
        kev, = nvd.parse(second)
    assert "Skipping rejected" in caplog.text
    raw = first["vulnerabilities"][0]["cve"]
    assert cpe_free.raw is raw
    assert cpe_free.source == nvd.SOURCE
    assert cpe_free.cpe_matches == []
    assert (cpe_free.vendor, cpe_free.product) == ("Zimbra", "Zimbra Collaboration Suite (ZCS)")
    assert cpe_free.description == next(d["value"] for d in raw["descriptions"] if d["lang"] == "en")
    assert cpe_free.assigner == raw["sourceIdentifier"]
    assert cpe_free.references[0].url == raw["references"][0]["url"]
    assert cpe_free.published.tzinfo is UTC
    assert cpe_free.vuln_status == raw["vulnStatus"]
    assert cpe_free.cvss_score == 9.8
    assert (with_cpe.vendor, with_cpe.product) == ("perl", "perl")
    assert with_cpe.cpe_matches[0].version is None
    assert with_cpe.cpe_matches[0].version_end_including == "5.40.4"
    assert with_cpe.cpe_matches[1].version_start_including == "5.41.0"
    assert with_cpe.cpe_matches[2].version_end_excluding == "5.43.10"
    assert any(not match.vulnerable for match in with_cpe.cpe_matches)
    assert kev.in_kev
    assert kev.kev_date_added == date(2026, 12, 9)
    assert kev.kev_due_date == date(2026, 12, 12)
    assert kev.title == kev.raw["cisaVulnerabilityName"]


def test_parse_affected_from_existing_pages(pages):
    zimbra, perl = nvd.parse(pages[0])
    second_page_record, = nvd.parse(pages[1])

    zimbra_product, = zimbra.affected
    assert zimbra_product.source == "cve@rapid7.com"
    assert zimbra_product.versions == [
        AffectedVersion("10.1.16", "affected", less_than_or_equal="10.1.21", version_type="semver")
    ]
    perl_package = perl.affected[0]
    assert (perl_package.package_name, perl_package.purl) == ("perl", "pkg:cpan/perl")
    assert perl_package.default_status == "unaffected"
    assert perl_package.versions[0] == AffectedVersion(
        "0", "affected", less_than="5.40.5-RC1", version_type="custom"
    )
    siemens_product = next(
        product for product in second_page_record.affected if product.vendor == "Siemens"
    )
    assert siemens_product.versions == [
        AffectedVersion("V3.1.6", "affected", less_than="*", version_type="custom")
    ]


def test_parse_affected_ranges_and_malformed_entries(load_fixture, caplog):
    page = load_fixture("nvd_affected.json")
    record, missing, malformed = nvd.parse(page)

    assert record.raw is page["vulnerabilities"][0]["cve"]
    assert (record.vendor, record.product) == ("Linux", "Linux")
    assert record.affected == [
        AffectedProduct(
            source="packages@example.org",
            package_name="Example-Package",
            purl="pkg:pypi/example-package",
            versions=[
                AffectedVersion("2.0", "unknown"),
                AffectedVersion("3.0", "affected", less_than="*", version_type="custom"),
            ],
        ),
        AffectedProduct(
            source="kernel@example.org",
            vendor="Linux",
            product="Linux",
            default_status="affected",
            versions=[
                AffectedVersion("0", "unaffected", less_than="4.5", version_type="semver"),
                AffectedVersion(
                    "6.1.176", "unaffected", less_than_or_equal="6.1.*", version_type="semver"
                ),
                AffectedVersion(
                    "538950a1b7527a0a52ccd9337e3fcd304f027f13",
                    "affected",
                    less_than="08264d5bba0bdd3a79bc2984fee09286aba0c4eb",
                    version_type="git",
                ),
            ],
        ),
    ]
    assert missing.affected == malformed.affected == []
    assert [(entry.levelno, entry.getMessage()) for entry in caplog.records] == [
        (logging.WARNING, f"Skipping malformed NVD affected version for {record.cve_id}")
    ] * 3


def test_parse_escaped_cpe_and_skip_malformed(pages, caplog):
    raw = pages[0]["vulnerabilities"][0]["cve"]
    match = {
        "criteria": r"cpe:2.3:a:ven\\dor:prod\:uct:\*:*:*:*:*:*:*:*",
        "versionStartExcluding": "1.0",
        "matchCriteriaId": "match-id",
        "vulnerable": True,
    }
    cve = {**raw, "configurations": [{"nodes": [{"cpeMatch": [match]}]}]}
    record, = nvd.parse({"totalResults": 2, "vulnerabilities": [{"cve": {"id": "bad"}}, {"cve": cve}]})
    result, = record.cpe_matches
    assert "Skipping malformed" in caplog.text
    assert (record.vendor, record.product, result.version) == (r"ven\dor", "prod:uct", "*")
    assert result.criteria == match["criteria"]
    assert result.version_start_excluding == "1.0"
    assert result.match_criteria_id == "match-id"


def test_parse_cvss_priority_and_missing_fields(pages):
    raw = pages[0]["vulnerabilities"][0]["cve"]
    versions = {"V2": "2.0", "V40": "4.0", "V30": "3.0", "V31": "3.1"}
    metrics = {}
    for key, version in versions.items():
        metric = {
            "type": "Primary",
            "baseSeverity": "medium",
            "cvssData": {"version": version, "baseScore": 5, "vectorString": "primary"},
        }
        if key != "V2":
            metric["cvssData"]["baseSeverity"] = "high"
        metrics[f"cvssMetric{key}"] = [
            {"type": "Secondary", "cvssData": {"baseScore": 1}}, metric
        ]
        cve = {**raw, "metrics": metrics}
        record, = nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": cve}]})
        assert record.cvss_version == version
        assert record.cvss_score == 5
        assert record.cvss_vector == "primary"
        assert record.cvss_severity == ("MEDIUM" if key == "V2" else "HIGH")

    cve = {**raw, "metrics": {}, "affected": []}
    record, = nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": cve}]})
    assert record.vendor is record.product is None
    assert record.cvss_version is record.cvss_score is record.cvss_vector is record.cvss_severity is None


@pytest.mark.parametrize("configurations", [[{}], [{"nodes": [{}]}]])
def test_parse_preserves_cve_with_empty_configuration(pages, configurations, caplog):
    page = pages[0]
    original, _ = nvd.parse(page)
    raw = {**original.raw, "configurations": configurations}
    page["vulnerabilities"][0]["cve"] = raw

    record, _ = nvd.parse(page)

    assert record.to_dict() == {**original.to_dict(), "raw": raw}
    assert record.raw is raw
    assert not caplog.records


def test_parse_skips_only_malformed_cpe_matches(pages, caplog):
    page = pages[0]
    _, original = nvd.parse(page)
    raw = original.raw
    matches = raw["configurations"][0]["nodes"][0]["cpeMatch"]
    matches[:0] = [
        {"criteria": "invalid", "vulnerable": True},
        {"vulnerable": True},
        {"criteria": matches[0]["criteria"]},
    ]

    _, record = nvd.parse(page)

    assert record.to_dict() == original.to_dict()
    assert record.raw is raw
    assert [entry.getMessage() for entry in caplog.records] == [
        f"Skipping malformed NVD CPE match for {record.cve_id}"
    ] * 3


def test_parse_preserves_valid_optional_data_alongside_malformed_entries(pages):
    page = pages[0]
    original, _ = nvd.parse(page)
    raw = {
        **original.raw,
        "descriptions": [None, {"lang": "en"}, *original.raw["descriptions"]],
        "references": [{}, *original.raw["references"]],
        "weaknesses": [{"description": [{"value": None}]}, *original.raw["weaknesses"]],
    }
    page["vulnerabilities"][0]["cve"] = raw

    record, _ = nvd.parse(page)

    assert record.to_dict() == {**original.to_dict(), "raw": raw}


@pytest.mark.parametrize(
    ("payload", "field"),
    [
        ([], "vulnerabilities"),
        ({"totalResults": 1}, "vulnerabilities"),
        ({"vulnerabilities": {}, "totalResults": 1}, "vulnerabilities"),
        ({"vulnerabilities": []}, "totalResults"),
        ({"vulnerabilities": [], "totalResults": "1"}, "totalResults"),
    ],
)
def test_invalid_page_raises_collector_error(payload, field, fake_session):
    with pytest.raises(CollectorError, match=field):
        nvd.parse(payload)
    with pytest.raises(CollectorError, match=field):
        nvd.collect(session=fake_session(payload))
