from pathlib import Path

import pytest

from vuln_radar.matcher import load_assets, match, normalize_name
from vuln_radar.models import (
    BASIS_CNA_RANGE,
    BASIS_CPE_RANGE,
    BASIS_NAME_ONLY,
    MATCH_CONFIRMED,
    MATCH_REVIEW,
    AffectedProduct,
    AffectedVersion,
    Asset,
    CpeMatch,
    VulnRecord,
)

CVE = "CVE-2024-21762"


@pytest.fixture
def assets():
    return load_assets(Path(__file__).parent / "fixtures" / "matcher_assets.yaml")


@pytest.mark.parametrize("name", ["HTTP_Server", "http-server", " Http  Server ", "HTTP_-\tServer"])
def test_normalize_name(name):
    assert normalize_name(name) == "http server"
    assert normalize_name("Straße") == "strasse"


def test_load_assets(assets):
    firewall, *other_assets = assets
    assert firewall.purpose == "Firewall"
    assert firewall.aliases[0].evidence == CVE
    assert [asset.version for asset in other_assets] == ["2019 CU13", "11 23H2", "9.3p1"]
    assert all(asset.aliases == [] for asset in other_assets)


@pytest.mark.parametrize(
    "change",
    [
        {"extra": "unknown"},
        {"vendor": False},
        {"product": None},
        {"version": 7.2},
        {"purpose": 123},
        {"aliases": None},
        {"aliases": ["not a mapping"]},
        {"aliases": [{"source": "other", "vendor": "V", "product": "P", "evidence": CVE}]},
        {"aliases": [{"source": "cpe", "vendor": "V", "product": "P"}]},
        {"aliases": [{"source": "cpe", "vendor": "V", "product": "P", "evidence": " "}]},
        {"aliases": [{"source": "cpe", "vendor": "V", "product": "P", "evidence": CVE, "extra": 1}]},
    ],
)
def test_invalid_asset_reports_id(tmp_path, change):
    import yaml

    path = tmp_path / "assets.yaml"
    entry = {"id": "test-id", "vendor": "V", "product": "P", "version": "7.2"}
    path.write_text(yaml.safe_dump({"assets": [entry | change]}), encoding="utf-8")
    with pytest.raises(ValueError, match="test-id"):
        load_assets(path)


def test_duplicate_asset_id(tmp_path):
    path = tmp_path / "assets.yaml"
    path.write_text(
        'assets:\n  - &asset {id: duplicate, vendor: V, product: P, version: "1"}\n  - *asset\n',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="duplicate"):
        load_assets(path)


@pytest.mark.parametrize("document", ["[]", "assets: {}", "assets: [", "assets: [2]"])
def test_invalid_inventory(tmp_path, document):
    path = tmp_path / "assets.yaml"
    path.write_text(document, encoding="utf-8")
    with pytest.raises(ValueError):
        load_assets(path)


@pytest.mark.parametrize(
    ("bounds", "basis"),
    [
        ({"version": "7.2.5.0"}, BASIS_CPE_RANGE),
        ({"version": "7.2.6"}, None),
        ({"version_start_including": "7.2.0", "version_end_excluding": "7.2.7"}, BASIS_CPE_RANGE),
        ({"version_start_including": "7.2.5"}, BASIS_CPE_RANGE),
        ({"version_start_excluding": "7.2.5"}, None),
        ({"version_end_including": "7.2.5"}, BASIS_CPE_RANGE),
        ({"version_end_excluding": "7.2.5"}, None),
        ({}, BASIS_CPE_RANGE),
        ({"vulnerable": False}, None),
        ({"version_start_including": "8", "version_end_excluding": "custom"}, None),
        ({"version_start_including": "custom", "version_end_excluding": "7"}, None),
        ({"version_start_including": "7", "version_end_excluding": "custom"}, BASIS_NAME_ONLY),
    ],
)
def test_cpe_bounds_and_alias(assets, bounds, basis):
    cpe = CpeMatch("cpe:forti_os", "FORTINET", "forti_os", **bounds)
    results = match([VulnRecord(CVE, "nvd", cpe_matches=[cpe])], assets)
    assert [result.basis for result in results] == ([basis] if basis else [])
    if results:
        result, = results
        assert cpe.criteria in result.evidence
        if basis == BASIS_NAME_ONLY:
            assert "custom" in result.evidence
            assert result.status == MATCH_REVIEW
        else:
            assert result.status == MATCH_CONFIRMED


@pytest.mark.parametrize(
    ("versions", "default", "basis"),
    [
        ([AffectedVersion("7.2.0", "affected", less_than="7.2.6")], None, BASIS_CNA_RANGE),
        ([AffectedVersion("7.2.0", "affected", less_than="7.2.5")], None, None),
        ([AffectedVersion("7.2.0", "affected", less_than_or_equal="7.2.5")], None, BASIS_CNA_RANGE),
        ([AffectedVersion("7.2.0", "affected", less_than_or_equal="7.2.*")], None, BASIS_CNA_RANGE),
        ([AffectedVersion("7.2.0", "affected", less_than="7.2.*")], None, None),
        ([AffectedVersion("7.2.0", "affected", less_than="7.3.*")], None, BASIS_CNA_RANGE),
        ([AffectedVersion("7.2.0", "affected", less_than="custom.*")], None, BASIS_NAME_ONLY),
        ([AffectedVersion("8", "unaffected", less_than="custom.*")], "affected", BASIS_CNA_RANGE),
        ([AffectedVersion("7.2.5", "affected")], None, BASIS_CNA_RANGE),
        ([AffectedVersion("7.2.0", "affected", less_than="*")], None, BASIS_CNA_RANGE),
        ([AffectedVersion("7.2.0", "affected", less_than_or_equal="*")], None, BASIS_CNA_RANGE),
        ([AffectedVersion("7.2.0", "unaffected", less_than="7.2.6")], "affected", None),
        ([AffectedVersion("7.2.0", "unaffected", less_than="7.2.5")], "affected", BASIS_CNA_RANGE),
        ([AffectedVersion("abcd", "affected", version_type="git")], "unaffected", None),
        ([AffectedVersion("abcd", "affected", version_type="git")], None, BASIS_NAME_ONLY),
        ([AffectedVersion("7.2.5", "unknown")], "affected", BASIS_NAME_ONLY),
        ([AffectedVersion("broken", "affected")], "affected", BASIS_NAME_ONLY),
        ([AffectedVersion("7.2.5", "unaffected"), AffectedVersion("7.2.5", "affected")], None, BASIS_CNA_RANGE),
        ([AffectedVersion("broken", "affected"), AffectedVersion("7.2.5", "unaffected")], None, None),
    ],
)
def test_cna_versions(assets, versions, default, basis):
    product = AffectedProduct("psirt@example.test", "Fortinet", "FortiOS", default_status=default, versions=versions)
    results = match([VulnRecord(CVE, "nvd", affected=[product])], assets)
    assert [result.basis for result in results] == ([basis] if basis else [])
    if results:
        assert "CNA psirt@example.test Fortinet FortiOS" in results[0].evidence


def test_linux_kernel_cna_with_wildcard_unaffected_ranges():
    product = AffectedProduct(
        vendor="Linux",
        product="Linux",
        default_status="affected",
        versions=[
            AffectedVersion("5.15", "affected", version_type="semver"),
            AffectedVersion("0", "unaffected", less_than="5.15", version_type="semver"),
            AffectedVersion("6.1.176", "unaffected", less_than_or_equal="6.1.*", version_type="semver"),
            AffectedVersion("6.6.100", "unaffected", less_than_or_equal="6.6.*", version_type="semver"),
            AffectedVersion("6.12", "unaffected", less_than_or_equal="*", version_type="original_commit_for_fix"),
            AffectedVersion("abc123", "unaffected", less_than="def456", version_type="git"),
        ],
    )
    versions = ["6.1.0", "6.1.200", "6.6.50", "5.10.0", "6.13"]
    assets = [Asset(version, "Linux", "Linux", version) for version in versions]
    results = match([VulnRecord(CVE, "nvd", affected=[product])], assets)
    assert [(result.asset_id, result.basis) for result in results] == [
        ("6.1.0", BASIS_CNA_RANGE),
        ("6.6.50", BASIS_CNA_RANGE),
    ]
    assert all("defaultStatus=affected" in result.evidence for result in results)


def test_cna_wildcard_evidence_preserves_original_bound():
    product = AffectedProduct(
        vendor="Linux",
        product="Linux",
        versions=[AffectedVersion("6.1.176", "affected", less_than_or_equal="6.1.*")],
    )
    assets = [Asset(version, "Linux", "Linux", version) for version in ["6.1.200", "6.2.0"]]
    result, = match([VulnRecord(CVE, "nvd", affected=[product])], assets)
    assert result.asset_id == "6.1.200"
    assert "v <= 6.1.*" in result.evidence


def test_invalid_asset_versions_require_review(assets):
    record = VulnRecord(
        CVE,
        "nvd",
        cpe_matches=[CpeMatch("exchange_cpe", "Microsoft", "Exchange_Server")],
        affected=[
            AffectedProduct(vendor="Microsoft", product="Windows", versions=[AffectedVersion("11", "affected")]),
            AffectedProduct(vendor="OpenBSD", product="OpenSSH", default_status="affected"),
        ],
    )
    results = match([record], assets)
    # "2019 CU13", "11 23H2"는 비교용 값(match_version)이 없으면 비교할 수 없다. OpenSSH "9.3p1"은 9.3.post1로 읽는다.
    unreadable = [asset for asset in assets[1:] if asset.id != "ssh"]
    assert [(r.asset_id, r.status) for r in results if r.asset_id != "ssh"] == [
        (asset.id, MATCH_REVIEW) for asset in unreadable
    ]
    for result, asset in zip([r for r in results if r.asset_id != "ssh"], unreadable, strict=True):
        assert asset.version in result.evidence
    ssh, = [r for r in results if r.asset_id == "ssh"]
    assert ssh.status == MATCH_CONFIRMED and "defaultStatus=affected" in ssh.evidence


def test_name_only_and_version_candidate_precedence(assets):
    kev = VulnRecord(CVE, "kev", vendor="fortinet", product="fortios")
    nvd = VulnRecord(
        CVE, "nvd", cpe_matches=[CpeMatch("firewall_cpe", "fortinet", "fortios", version="8")]
    )
    result, = match([kev], assets)
    assert result.basis == BASIS_NAME_ONLY
    assert "KEV 이름 일치" in result.evidence
    assert match([kev, nvd], assets) == []
    nvd.cpe_matches[0].vulnerable = False
    assert match([kev, nvd], assets) == [result]
    assert match([VulnRecord(CVE, "kev", vendor=None, product="fortios")], assets) == []
    assert match([VulnRecord(CVE, "kev", vendor="other", product="fortios")], assets) == []


def test_cpe_and_cna_precedence(assets):
    product = AffectedProduct(
        vendor="Fortinet", product="FortiOS", versions=[AffectedVersion("7.2.5", "affected")]
    )
    cpe = CpeMatch("firewall_cpe", "Fortinet", "FortiOS", version="broken")
    record = VulnRecord(CVE, "nvd", cpe_matches=[cpe], affected=[product])
    assert match([record], assets)[0].basis == BASIS_CNA_RANGE
    cpe.version = "7.2.5"
    assert match([record], assets)[0].basis == BASIS_CPE_RANGE


def test_merges_sources_and_keeps_cve_then_asset_order(assets):
    earlier = "CVE-2024-1000"
    records = [
        VulnRecord(CVE, "kev", vendor="Fortinet", product="FortiOS"),
        VulnRecord(CVE, "nvd", cpe_matches=[CpeMatch("firewall_cpe", "Fortinet", "FortiOS")]),
        VulnRecord(CVE, "epss", epss_score=0.4),
        VulnRecord(earlier, "kev", vendor="Microsoft", product="Windows"),
        VulnRecord(earlier, "kev", vendor="Microsoft", product="Exchange Server"),
    ]
    results = match(iter(records), iter(assets))
    assert [(result.cve_id, result.asset_id, result.basis) for result in results] == [
        (earlier, "mail", BASIS_NAME_ONLY),
        (earlier, "desktop", BASIS_NAME_ONLY),
        (CVE, "firewall", BASIS_CPE_RANGE),
    ]


def test_load_assets_reads_eol(tmp_path):
    path = tmp_path / "assets.yaml"
    path.write_text(
        "assets:\n"
        "  - {id: a, vendor: V, product: P, version: '1', eol: true}\n"
        "  - {id: b, vendor: V, product: Q, version: '2'}\n",
        encoding="utf-8",
    )
    assert [asset.eol for asset in load_assets(path)] == [True, False]
    path.write_text("assets:\n  - {id: a, vendor: V, product: P, version: '1', eol: 'yes'}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="'a'"):
        load_assets(path)


def test_repository_assets_load():
    assets = {asset.id: asset for asset in load_assets(Path(__file__).resolve().parents[1] / "assets.yaml")}
    assert assets["os-01"].eol is True
    assert [a.id for a in assets.values() if a.eol] == ["os-01"]
    assert ("Apache", "Apache") not in assets["web-01"].names()
