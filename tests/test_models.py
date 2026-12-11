import json
from datetime import date, datetime, timezone

import pytest

from vuln_radar.models import (
    BASIS_CNA_RANGE,
    BASIS_CPE_RANGE,
    BASIS_NAME_ONLY,
    MATCH_CONFIRMED,
    MATCH_REVIEW,
    PRIORITY_LABELS,
    PRIORITY_ORDER,
    PRIORITY_URGENT,
    SOURCE_NVD,
    AffectedProduct,
    AffectedVersion,
    Asset,
    AssetAlias,
    CpeMatch,
    MatchResult,
    PriorityResult,
    Reference,
    VulnRecord,
    normalize_cve_id,
)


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


def test_affected_products_are_a_formal_field():
    record = VulnRecord(
        cve_id="CVE-2026-0003",
        source=SOURCE_NVD,
        affected=[
            AffectedProduct(
                source="psirt@example.invalid",
                vendor="Example",
                product="Widget Server",
                purl="pkg:generic/widget",
                default_status="unaffected",
                versions=[
                    AffectedVersion(
                        version="2.0.0", less_than="2.4.1", version_type="semver", status="affected"
                    )
                ],
            )
        ],
    )
    assert VulnRecord(cve_id="CVE-2026-0004", source=SOURCE_NVD).affected == []
    data = record.to_dict()
    json.dumps(data)
    assert data["affected"][0]["purl"] == "pkg:generic/widget"
    assert data["affected"][0]["versions"][0] == {
        "version": "2.0.0",
        "status": "affected",
        "less_than": "2.4.1",
        "less_than_or_equal": None,
        "version_type": "semver",
    }


def test_asset_names_include_own_name_first():
    asset = Asset(
        id="fw-01",
        vendor="Fortinet",
        product="FortiOS",
        version="7.2.5",
        aliases=[AssetAlias(source="cpe", vendor="fortinet", product="fortios", evidence="CVE-2024-21762")],
    )
    assert asset.names() == [("Fortinet", "FortiOS"), ("fortinet", "fortios")]


@pytest.mark.parametrize(
    "kwargs",
    [
        {"source": "osv", "vendor": "a", "product": "b", "evidence": "CVE-2026-0001"},
        {"source": "kev", "vendor": "", "product": "b", "evidence": "CVE-2026-0001"},
        {"source": "kev", "vendor": "a", "product": "b", "evidence": " "},
    ],
)
def test_asset_alias_requires_known_source_and_evidence(kwargs):
    with pytest.raises(ValueError):
        AssetAlias(**kwargs)


def test_asset_requires_version_text():
    with pytest.raises(ValueError):
        Asset(id="x", vendor="a", product="b", version=None)


@pytest.mark.parametrize(
    "basis, status",
    [(BASIS_CPE_RANGE, MATCH_CONFIRMED), (BASIS_CNA_RANGE, MATCH_CONFIRMED), (BASIS_NAME_ONLY, MATCH_REVIEW)],
)
def test_match_status_follows_basis(basis, status):
    result = MatchResult(cve_id="cve-2026-0001", asset_id="fw-01", basis=basis, evidence="e")
    assert result.cve_id == "CVE-2026-0001"
    assert result.status == status
    assert result.to_dict()["status"] == status


def test_match_rejects_unknown_basis():
    with pytest.raises(ValueError):
        MatchResult(cve_id="CVE-2026-0001", asset_id="fw-01", basis="purl", evidence="e")


def test_priority_result_validates_priority():
    assert set(PRIORITY_ORDER) == set(PRIORITY_LABELS)
    result = PriorityResult(cve_id="CVE-2026-0001", priority=PRIORITY_URGENT, ransomware=True)
    assert result.to_dict()["ransomware"] is True
    with pytest.raises(ValueError):
        PriorityResult(cve_id="CVE-2026-0001", priority="critical")
