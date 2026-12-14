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
    with pytest.raises(CollectorError, match=field):
        nvd.collect_cve("CVE-2026-8376", session=fake_session(payload))


@pytest.mark.parametrize("key_source", ["none", "environment", "argument"])
def test_collect_cve_parses_single_record_and_headers(
    load_fixture, fake_session, sleep_recorder, monkeypatch, key_source
):
    payload = load_fixture("nvd_cve_single.json")
    key = None if key_source == "none" else "test-api-secret"
    options = {}
    if key_source != "none":
        monkeypatch.setenv("NVD_API_KEY", key if key_source == "environment" else "ignored")
    if key_source == "argument":
        options["api_key"] = key

    session = fake_session(payload)
    record = nvd.collect_cve(" cve-2026-8376 ", session=session, sleep=sleep_recorder, **options)

    assert record is not None
    assert record.cve_id == "CVE-2026-8376"
    assert (record.vendor, record.product) == ("perl", "perl")
    assert len(record.cpe_matches) == 4
    assert record.cpe_matches[0].version_end_including == "5.40.4"
    assert any(not match.vulnerable for match in record.cpe_matches)
    assert len(record.affected) == 2
    assert record.affected[0].package_name == "perl"
    assert record.affected[0].versions == [
        AffectedVersion("0", "affected", less_than="5.40.5-RC1", version_type="custom"),
        AffectedVersion("5.41.0", "affected", less_than="5.42.3-RC1", version_type="custom"),
    ]
    assert record.affected[1].vendor == "Siemens"
    assert sleep_recorder.calls == []
    assert session.calls == [
        {
            "url": nvd.NVD_URL,
            "params": {"cveId": "CVE-2026-8376"},
            "headers": {"apiKey": key} if key else {},
            "timeout": 30.0,
        }
    ]


def test_collect_cve_returns_none_when_missing_or_rejected(load_fixture, fake_session, sleep_recorder):
    payload = load_fixture("nvd_cve_single.json")
    rejected_cve = {**payload["vulnerabilities"][0]["cve"], "vulnStatus": "Rejected"}
    session = fake_session(
        {"totalResults": 0, "vulnerabilities": []},
        {"totalResults": 1, "vulnerabilities": [{"cve": rejected_cve}]},
    )

    assert nvd.collect_cve("CVE-2026-99999", session=session, sleep=sleep_recorder) is None
    assert nvd.collect_cve("CVE-2026-8376", session=session, sleep=sleep_recorder) is None
    assert len(session.calls) == 2


@pytest.mark.parametrize("bad_id", ["", "CVE-2026", "2026-8376", "not-a-cve"])
def test_collect_cve_rejects_invalid_id(bad_id, fake_session):
    session = fake_session()
    with pytest.raises(ValueError, match="invalid CVE id"):
        nvd.collect_cve(bad_id, session=session)
    assert session.calls == []


@pytest.mark.parametrize(
    ("status_code", "retry_after", "api_key", "expected_sleep"),
    [
        (403, "1", None, 6.0),
        (429, "10", None, 10.0),
        (403, "0.1", "test-api-secret", 0.6),
        (429, "3", "test-api-secret", 3.0),
    ],
)
def test_collect_cve_retries_403_and_429(
    load_fixture, fake_session, fake_response, sleep_recorder,
    status_code, retry_after, api_key, expected_sleep,
):
    payload = load_fixture("nvd_cve_single.json")
    session = fake_session(
        fake_response(status_code=status_code, headers={"Retry-After": retry_after}),
        payload,
    )

    record = nvd.collect_cve(
        "CVE-2026-8376", api_key=api_key, session=session, sleep=sleep_recorder
    )

    assert record is not None
    assert record.cve_id == "CVE-2026-8376"
    assert sleep_recorder.calls == [expected_sleep]
    assert len(session.calls) == 2


def test_collect_cve_hides_key_in_request_failure(fake_session, sleep_recorder, caplog):
    key = "test-api-secret"
    request = requests.Request("GET", nvd.NVD_URL, headers={"apiKey": key}).prepare()
    session = fake_session(*[requests.ConnectionError(key, request=request) for _ in range(4)])

    with pytest.raises(CollectorError) as error:
        nvd.collect_cve("CVE-2026-8376", api_key=key, session=session, sleep=sleep_recorder)

    assert key not in repr(error.value)
    assert key not in "".join(traceback.format_exception(error.value))
    assert error.value.__cause__ is None
    assert error.value.__context__ is None
    assert key not in caplog.text


def _single_cve_response(base_payload, cve_id, *, status="Analyzed"):
    cve = {**base_payload["vulnerabilities"][0]["cve"], "id": cve_id, "vulnStatus": status}
    return {**base_payload, "vulnerabilities": [{"cve": cve}]}


@pytest.mark.parametrize("key_source", ["none", "environment", "argument"])
def test_collect_cves_deduplicates_skips_invalid_and_sleeps_between_requests(
    load_fixture, fake_session, sleep_recorder, monkeypatch, caplog, key_source
):
    base = load_fixture("nvd_cve_single.json")
    key = None if key_source == "none" else "test-api-secret"
    options = {}
    if key_source != "none":
        monkeypatch.setenv("NVD_API_KEY", key if key_source == "environment" else "ignored")
    if key_source == "argument":
        options["api_key"] = key
    expected_delay = 0.6 if key else 6.0
    responses = [
        _single_cve_response(base, "CVE-2026-0001"),
        {"totalResults": 0, "vulnerabilities": []},
        _single_cve_response(base, "CVE-2026-0003"),
    ]

    def first_call(url, params, headers):
        assert sleep_recorder.calls == []
        return responses[0]

    session = fake_session(first_call, responses[1], responses[2])
    inputs = [
        " cve-2026-0001 ",
        "bad-id",
        "CVE-2026-0002",
        "CVE-2026-0001",
        "CVE-2026-0003",
    ]
    with caplog.at_level(logging.WARNING, logger=nvd.__name__):
        records = nvd.collect_cves(
            inputs, session=session, sleep=sleep_recorder, **options
        )

    assert [r.cve_id for r in records] == ["CVE-2026-0001", "CVE-2026-0003"]
    assert [call["params"] for call in session.calls] == [
        {"cveId": "CVE-2026-0001"},
        {"cveId": "CVE-2026-0002"},
        {"cveId": "CVE-2026-0003"},
    ]
    assert all(call["headers"] == ({"apiKey": key} if key else {}) for call in session.calls)
    assert sleep_recorder.calls == [expected_delay, expected_delay]
    assert "Skipping invalid CVE ID" in caplog.text


def test_collect_cves_empty_or_all_invalid_does_not_request(fake_session, sleep_recorder, caplog):
    session = fake_session()
    with caplog.at_level(logging.WARNING, logger=nvd.__name__):
        assert nvd.collect_cves([], session=session, sleep=sleep_recorder) == []
        assert nvd.collect_cves(["bad", "123"], session=session, sleep=sleep_recorder) == []
    assert session.calls == []
    assert sleep_recorder.calls == []
    assert caplog.text.count("Skipping invalid CVE ID") == 2


def test_collect_cves_reuses_one_owned_session(load_fixture, fake_session, sleep_recorder, monkeypatch):
    base = load_fixture("nvd_cve_single.json")
    created = []

    class OwnedFakeSession:
        def __init__(self) -> None:
            self.inner = fake_session(
                _single_cve_response(base, "CVE-2026-0001"),
                _single_cve_response(base, "CVE-2026-0002"),
            )
            self.closed = False

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.closed = True

        def get(self, url, *, params=None, headers=None, timeout=None, **kwargs):
            return self.inner.get(url, params=params, headers=headers, timeout=timeout, **kwargs)

    def make_session():
        s = OwnedFakeSession()
        created.append(s)
        return s

    monkeypatch.setattr(nvd, "new_session", make_session)
    records = nvd.collect_cves(["CVE-2026-0001", "CVE-2026-0002"], sleep=sleep_recorder)

    assert len(created) == 1
    assert created[0].closed is True
    assert len(created[0].inner.calls) == 2
    assert [r.cve_id for r in records] == ["CVE-2026-0001", "CVE-2026-0002"]


def test_collect_cves_propagates_collector_error_and_hides_key(
    load_fixture, fake_session, sleep_recorder, caplog
):
    base = load_fixture("nvd_cve_single.json")
    key = "test-api-secret"
    request = requests.Request("GET", nvd.NVD_URL, headers={"apiKey": key}).prepare()
    session = fake_session(
        _single_cve_response(base, "CVE-2026-0001"),
        *[requests.ConnectionError(key, request=request) for _ in range(4)],
    )

    with pytest.raises(CollectorError) as error:
        nvd.collect_cves(
            ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"],
            api_key=key,
            session=session,
            sleep=sleep_recorder,
        )

    assert len(session.calls) == 5
    assert key not in repr(error.value)
    assert key not in "".join(traceback.format_exception(error.value))
    assert error.value.__cause__ is None
    assert error.value.__context__ is None
    assert key not in caplog.text


def test_collect_cves_reports_each_result_before_a_later_failure(load_fixture, fake_session, sleep_recorder):
    base = load_fixture("nvd_cve_single.json")
    session = fake_session(
        _single_cve_response(base, "CVE-2026-0001"),
        {"totalResults": 0, "vulnerabilities": []},
        *[requests.ConnectionError("down") for _ in range(4)],
    )
    seen = []
    with pytest.raises(CollectorError):
        nvd.collect_cves(
            ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"],
            session=session, sleep=sleep_recorder,
            on_result=lambda cve_id, record: seen.append((cve_id, None if record is None else record.cve_id)),
        )
    assert seen == [("CVE-2026-0001", "CVE-2026-0001"), ("CVE-2026-0002", None)]



def test_collect_since_sets_window_start(load_fixture, fake_session, sleep_recorder):
    from datetime import UTC, datetime, timedelta, timezone
    end = datetime(2026, 12, 14, 0, 17, tzinfo=UTC)
    session = fake_session({"totalResults": 0, "vulnerabilities": []})
    since = (end - timedelta(hours=7)).astimezone(timezone(timedelta(hours=9)))
    assert nvd.collect(since=since, now=end, session=session, sleep=sleep_recorder) == []
    params = session.calls[0]["params"]
    assert params["lastModStartDate"] == "2026-12-13T17:17:00.000+00:00"
    assert params["lastModEndDate"] == "2026-12-14T00:17:00.000+00:00"


@pytest.mark.parametrize("offset", [-1, 120 * 24 * 3600 + 1])
def test_collect_since_rejects_window_outside_nvd_limit(fake_session, sleep_recorder, offset):
    from datetime import UTC, datetime, timedelta
    end = datetime(2026, 12, 14, tzinfo=UTC)
    session = fake_session()
    with pytest.raises(ValueError, match="120 days"):
        nvd.collect(since=end - timedelta(seconds=offset), now=end, session=session, sleep=sleep_recorder)
    assert session.calls == []
