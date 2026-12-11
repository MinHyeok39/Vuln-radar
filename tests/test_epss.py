from datetime import date

import pytest

from vuln_radar.collectors import epss
from vuln_radar.collectors._common import CollectorError


def test_parse_maps_scores(load_fixture):
    payload = load_fixture("epss_scores.json")
    records = epss.parse(payload)
    assert len(records) == 3
    record = records[0]
    assert record.cve_id == "CVE-2021-44228"
    assert record.source == epss.SOURCE == "epss"
    assert isinstance(record.epss_score, float)
    assert isinstance(record.epss_percentile, float)
    assert record.epss_score == pytest.approx(0.99999)
    assert record.epss_percentile == pytest.approx(1.0)
    assert record.epss_date == date(2026, 12, 10)
    assert record.raw is payload["data"][0]


def test_collect_splits_batches(load_fixture, fake_session):
    payload = load_fixture("epss_scores.json")
    cve_ids = [f"CVE-2020-{index:04d}" for index in range(1, 251)]
    empty = {**payload, "data": [], "total": 0}
    session = fake_session(empty, empty, empty)
    assert epss.collect(iter(cve_ids), session=session) == []
    assert len(session.calls) == 3
    assert all(call["url"] == epss.EPSS_URL for call in session.calls)
    batches = [call["params"]["cve"].split(",") for call in session.calls]
    assert batches == [cve_ids[:100], cve_ids[100:200], cve_ids[200:]]


def test_collect_normalizes_deduplicates_and_omits_missing(load_fixture, fake_session, caplog):
    payload = load_fixture("epss_scores.json")
    session = fake_session(payload)
    cve_ids = [" cve-2021-44228 ", "bad", "CVE-2017-0144", "CVE-2021-44228",
               "CVE-2014-0160", "CVE-2020-0001"]
    records = epss.collect(cve_ids, session=session)
    assert session.calls[0]["params"]["cve"] == (
        "CVE-2021-44228,CVE-2017-0144,CVE-2014-0160,CVE-2020-0001"
    )
    assert [record.cve_id for record in records] == [row["cve"] for row in payload["data"]]
    assert "Skipping invalid CVE ID" in caplog.text


def test_collect_fetches_remaining_pages(load_fixture, fake_session, caplog):
    payload = load_fixture("epss_scores.json")
    rows = payload["data"]
    session = fake_session(
        {**payload, "data": [rows[0], {}]},
        {**payload, "data": rows[2:], "offset": 2},
    )
    records = epss.collect([row["cve"] for row in rows], session=session)
    assert [record.cve_id for record in records] == [rows[0]["cve"], rows[2]["cve"]]
    assert [call["params"]["offset"] for call in session.calls] == [0, 2]
    assert "Skipping malformed EPSS row" in caplog.text


def test_collect_empty_input_does_not_request(fake_session):
    session = fake_session()
    assert epss.collect([], session=session) == []
    assert session.calls == []


def test_collect_raises_on_http_error(fake_session, fake_response):
    session = fake_session(fake_response(status_code=400))
    with pytest.raises(CollectorError, match="HTTP 400"):
        epss.collect(["CVE-2021-44228"], session=session)


def test_parse_rejects_error_status(load_fixture):
    payload = load_fixture("epss_scores.json")
    with pytest.raises(CollectorError, match="status-code"):
        epss.parse({**payload, "status-code": 400})
