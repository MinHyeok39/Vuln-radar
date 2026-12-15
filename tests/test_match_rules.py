"""매칭 규칙 v2: 비교용 버전, CPE 칸 비교(B), 명시 범위 우선(C), 이름만 일치 제외(D), 지원 종료 예외(E),
제외 기록(F), 이전 확인 필요 기록 다시 평가(G), 규칙 변경 첫 실행 요약(H), CNA 버전 표기 정규화(2단계)."""

import json
from datetime import date
from pathlib import Path

import pytest

from vuln_radar import pipeline
from vuln_radar.collectors import nvd
from vuln_radar.matcher import EOL_NOTE, MATCH_RULES_VERSION, load_assets, match_all, parse_version
from vuln_radar.models import (
    BASIS_NAME_ONLY,
    EXCLUDE_CPE_FIELDS,
    EXCLUDE_EXPLICIT,
    EXCLUDE_NOT_LISTED,
    EXCLUDE_RANGE,
    MATCH_CONFIRMED,
    MATCH_REVIEW,
    AffectedProduct,
    AffectedVersion,
    Asset,
    RulesChangeNotice,
    VulnRecord,
)
from vuln_radar.notifier import SlackNotifier
from vuln_radar.nvd_cache import load_cache, save_cache
from vuln_radar.state import load_state

from test_pipeline import CHROME, FORTI, NOW, WINDOWS, _entries, _run, slack, world  # noqa: F401  (fixture 재사용)

ROOT = Path(__file__).resolve().parents[1]
ASSETS = load_assets(ROOT / "assets.yaml")
OS = next(a for a in ASSETS if a.id == "os-01")
MAIL = next(a for a in ASSETS if a.id == "mail-01")
CVE = "CVE-2026-0100"
WIN_KEV = VulnRecord(CVE, "kev", vendor="Microsoft", product="Windows", in_kev=True)


def _raw(cve=CVE, *, status="Analyzed", published="2026-01-01T00:00:00.000", cpes=(), affected=(),
         source="secure@microsoft.com"):
    raw = {"id": cve, "vulnStatus": status, "published": published, "lastModified": published,
           "descriptions": [{"lang": "en", "value": "test"}]}
    if cpes:
        raw["configurations"] = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            {"vulnerable": True, "criteria": criteria, "matchCriteriaId": "00000000-0000-0000-0000-000000000000",
             **extra} for criteria, extra in cpes]}]}]
    if affected:
        raw["affected"] = [{"source": source, "affectedData": list(affected)}]
    return raw


def _nvd(raw):
    return nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": raw}]})[0]


def _one(records, asset):
    evaluation = match_all(records, [asset])
    found = evaluation.matches + evaluation.excluded
    assert len(found) <= 1
    return found[0] if found else None


def _win11(name="Windows 11 Version 23H2", lower="10.0.22631.0", upper="10.0.22631.2715"):
    return {"vendor": "Microsoft", "product": name,
            "versions": [{"version": lower, "lessThan": upper, "status": "affected", "versionType": "custom"}]}


# ---------------------------------------------------------------- A. 비교용 값

def test_assets_yaml_has_compare_values_with_kb_sources():
    assert (OS.version, OS.match_version, OS.edition, OS.eol_date) == ("11 23H2", "10.0.22631.3007", "Enterprise",
                                                                         date(2026, 11, 10))
    assert (MAIL.version, MAIL.match_version, MAIL.cpe_version, MAIL.cpe_update) == (
        "2019 CU13", "15.2.1258.28", "2019", "cumulative_update_13")
    text = (ROOT / "assets.yaml").read_text(encoding="utf-8")
    assert "KB5034123" in text and "KB5032146" in text


@pytest.mark.parametrize("fields, message", [
    ({"cpe_update": "cu1"}, "cpe_update needs cpe_version"),
    ({"eol_date": "2026-13-01"}, "eol_date"),
    ({"match_version": ""}, "match_version"),
])
def test_asset_compare_fields_are_validated(fields, message):
    with pytest.raises(ValueError, match=message):
        Asset(id="a", vendor="v", product="p", version="1", **fields)


def test_cpe_update_field_is_parsed():
    record = _nvd(_raw(cpes=[("cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_13:*:*:*:*:*:*", {}),
                             ("cpe:2.3:o:microsoft:windows_11_23h2:-:*:*:*:*:*:x64:*", {})]))
    assert [(c.version, c.update) for c in record.cpe_matches] == [("2019", "cumulative_update_13"), (None, None)]


# ---------------------------------------------------------------- B. CPE 칸 비교

@pytest.mark.parametrize("criteria, expected", [
    ("cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_13:*:*:*:*:*:*", MATCH_CONFIRMED),
    ("cpe:2.3:a:microsoft:exchange_server:2019:*:*:*:*:*:*:*", MATCH_CONFIRMED),
    ("cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_14:*:*:*:*:*:*", EXCLUDE_CPE_FIELDS),
    ("cpe:2.3:a:microsoft:exchange_server:2013:cumulative_update_23:*:*:*:*:*:*", EXCLUDE_CPE_FIELDS),
    ("cpe:2.3:a:microsoft:exchange_server:2016:cumulative_update_13:*:*:*:*:*:*", EXCLUDE_CPE_FIELDS),
])
def test_cpe_version_and_update_fields_are_compared_with_asset_baseline(criteria, expected):
    result = _one([_nvd(_raw(cpes=[(criteria, {})]))], MAIL)
    assert getattr(result, "status", None) == expected or getattr(result, "reason", None) == expected


def test_cpe_update_without_asset_baseline_is_review():
    asset = Asset(id="m", vendor="Microsoft", product="Exchange Server", version="2019", cpe_version="2019")
    result = _one([_nvd(_raw(cpes=[("cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_13:*:*:*:*:*:*",
                                     {})]))], asset)
    assert result.status == MATCH_REVIEW and "update 기준값 없음" in result.evidence


def test_cpe_range_uses_match_version():
    record = _nvd(_raw(cpes=[("cpe:2.3:a:microsoft:exchange_server:*:*:*:*:*:*:*:*",
                              {"versionEndExcluding": "15.2.1258.32"})]))
    assert _one([record], MAIL).status == MATCH_CONFIRMED


# ---------------------------------------------------------------- C. 명시 범위 우선

def test_vendor_cna_range_beats_unbounded_cpe():
    """CVE-2023-36025: CPE windows_11_23h2:-(모든 버전), Microsoft CNA 23H2 < 10.0.22631.2715 → 제외."""
    record = _nvd(_raw(cpes=[("cpe:2.3:o:microsoft:windows_11_23h2:-:*:*:*:*:*:x64:*", {})], affected=[_win11()]))
    result = _one([WIN_KEV, record], OS)
    assert result.reason == EXCLUDE_EXPLICIT and "10.0.22631.2715" in result.evidence


def test_unbounded_cpe_alone_or_with_covering_cna_is_confirmed():
    cpe = ("cpe:2.3:o:microsoft:windows_11_23h2:-:*:*:*:*:*:x64:*", {})
    assert _one([_nvd(_raw(cpes=[cpe]))], OS).status == MATCH_CONFIRMED
    covering = _nvd(_raw(cpes=[cpe], affected=[_win11(upper="10.0.22631.4000")]))
    result = _one([covering], OS)
    assert result.status == MATCH_CONFIRMED and "CNA" in result.evidence


def test_cna_wildcard_is_review_unless_an_explicit_range_excludes():
    wildcard = {"vendor": "Google", "product": "Chrome", "versions": [{"version": "*", "status": "affected"}]}
    asset = Asset(id="b", vendor="Google", product="Chrome", version="120.0.6099.199")
    assert _one([_nvd(_raw(affected=[wildcard], source="google"))], asset).status == MATCH_REVIEW
    ranged = _nvd(_raw(affected=[wildcard], source="google",
                       cpes=[("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", {"versionEndExcluding": "116.0.5845.179"})]))
    assert _one([ranged], asset).reason == EXCLUDE_EXPLICIT


# ---------------------------------------------------------------- D. 이름만 일치 제외

def test_name_only_is_excluded_when_analyzed_vendor_list_lacks_the_asset():
    record = _nvd(_raw(cpes=[("cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:*:*", {}),
                             ("cpe:2.3:o:microsoft:windows_server_2019:-:*:*:*:*:*:*:*", {})]))
    result = _one([WIN_KEV, record], OS)
    assert result.reason == EXCLUDE_NOT_LISTED and "windows_10_1809" in result.evidence


@pytest.mark.parametrize("raw", [
    None,  # NVD 레코드 없음
    _raw(status="Awaiting Analysis"),  # 분석 대기, configurations·affected 없음
    _raw(status="Awaiting Analysis", cpes=[("cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:*:*", {})]),
])
def test_name_only_stays_review_without_vendor_data(raw):
    records = [WIN_KEV] + ([_nvd(raw)] if raw else [])
    result = _one(records, OS)
    assert result.status == MATCH_REVIEW and result.basis == BASIS_NAME_ONLY


def test_cna_vendor_list_also_excludes_before_nvd_analysis():
    record = _nvd(_raw(status="Awaiting Analysis", affected=[_win11("Windows 10 Version 1809", "10.0.17763.0",
                                                                    "10.0.17763.5000")]))
    result = _one([WIN_KEV, record], OS)
    assert result.reason == EXCLUDE_NOT_LISTED and "CNA" in result.evidence


def test_old_cna_product_labels_are_excluded_by_analyzed_cpe_but_kept_when_they_mention_the_asset():
    labels = {"vendor": "Microsoft", "product": "Windows", "versions": [
        {"version": "10 Version 1607 for x64-based Systems", "status": "affected"},
        {"version": "7 for 32-bit Systems Service Pack 1", "status": "affected"}]}
    cpes = [("cpe:2.3:o:microsoft:windows_10_1607:-:*:*:*:*:*:*:*", {})]
    result = _one([WIN_KEV, _nvd(_raw(cpes=cpes, affected=[labels]))], OS)
    assert result.reason == EXCLUDE_NOT_LISTED
    labels["versions"].append({"version": "11 Version 23H2 for x64-based Systems", "status": "affected"})
    result = _one([WIN_KEV, _nvd(_raw(cpes=cpes, affected=[labels]))], OS)
    assert result.status == MATCH_REVIEW and "제품 표기" in result.evidence


# ---------------------------------------------------------------- E. 지원 종료 예외

def _later_win11(published):
    return _nvd(_raw(published=published, cpes=[
        ("cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:x64:*", {"versionEndExcluding": "10.0.26100.10187"})],
        affected=[_win11("Windows 11 Version 24H2", "10.0.26100.0", "10.0.26100.10251")]))


def test_cve_published_after_eol_with_same_family_affected_stays_review():
    """CVE-2026-105519: 23H2 지원 종료(2026-11-10) 뒤 공개, 24H2만 목록에 있음 → 확인 필요."""
    result = _one([WIN_KEV, _later_win11("2026-12-10T20:17:48.760")], OS)
    assert result.status == MATCH_REVIEW and EOL_NOTE in result.evidence and "windows_11_24h2" in result.evidence


def test_eol_exception_needs_later_publication_and_the_same_family():
    assert _one([WIN_KEV, _later_win11("2025-11-11T18:15:39.073")], OS).reason == EXCLUDE_NOT_LISTED  # CVE-2025-60710
    other_family = _nvd(_raw(published="2026-12-10T00:00:00.000",
                             cpes=[("cpe:2.3:o:microsoft:windows_10_22h2:*:*:*:*:*:*:*:*", {})]))
    assert _one([WIN_KEV, other_family], OS).reason == EXCLUDE_NOT_LISTED
    no_eol = Asset(id="w", vendor="Microsoft", product="Windows", version="11 23H2", match_version="10.0.22631.3007",
                   aliases=OS.aliases)
    assert _one([WIN_KEV, _later_win11("2026-12-10T20:17:48.760")], no_eol).reason == EXCLUDE_NOT_LISTED


# ---------------------------------------------------------------- 2단계: 표기 정규화

@pytest.mark.parametrize("text, expected", [
    ("9.3p1", "9.3.post1"), ("10.0.22631.3007", "10.0.22631.3007"), ("15.02.1258.032", "15.2.1258.32"),
    ("7.2-64570-4", None), ("unspecified", None),
])
def test_parse_version_normalizes_portable_openssh(text, expected):
    parsed = parse_version(text)
    assert (str(parsed) if parsed else None) == expected


def _cna_asset(version, vendor="Vendor", product="Product"):
    return Asset(id="x", vendor=vendor, product=product, version=version)


@pytest.mark.parametrize("entry, version, expected", [
    ({"version": "< 8.0.0", "status": "affected"}, "7.9.1", MATCH_CONFIRMED),
    ({"version": "< 8.0.0", "status": "affected"}, "8.5.4", EXCLUDE_RANGE),
    ({"version": ">=10.5, <13.6.7", "status": "affected"}, "16.7.2", EXCLUDE_RANGE),
    ({"version": ">=10.5, <13.6.7", "status": "affected"}, "13.0.1", MATCH_CONFIRMED),
    ({"version": "before 6.0.48", "status": "affected"}, "10.1.18", EXCLUDE_RANGE),
    ({"version": "7.0.0 to 7.0.79", "status": "affected"}, "7.0.50", MATCH_CONFIRMED),
    ({"version": "9.0.0.M1 to 9.0.0", "status": "affected"}, "10.1.18", EXCLUDE_RANGE),  # 하한은 못 읽어도 상한이 제외
    ({"version": "9.0.0.M1 to 9.0.0", "status": "affected"}, "8.5.0", MATCH_REVIEW),  # 하한을 못 읽어 판단 못 함
    ({"version": "Product 2.4 2.4.49", "status": "affected"}, "2.4.58", EXCLUDE_RANGE),
    ({"version": "Product 2.4 2.4.49", "status": "affected"}, "2.4.49", MATCH_CONFIRMED),
    ({"version": "2020.009.20074 and earlier, 2020.001.30002, and 2015.006.30523 and earlier versions",
      "status": "affected"}, "2023.008.20470", EXCLUDE_RANGE),
    ({"version": "2020.009.20074 and earlier, 2020.001.30002", "status": "affected"}, "2020.001.30002",
     MATCH_CONFIRMED),
    ({"version": "unspecified", "status": "affected"}, "1.0", MATCH_REVIEW),
    ({"version": "6.7.0", "lessThan": "unspecified", "status": "affected"}, "8.5.4", MATCH_REVIEW),
    ({"version": "*", "status": "affected"}, "1.0", MATCH_REVIEW),
])
def test_cna_version_notation(entry, version, expected):
    record = _nvd(_raw(affected=[{"vendor": "Vendor", "product": "Product", "versions": [entry]}], source="vendor"))
    result = _one([record], _cna_asset(version))
    assert getattr(result, "status", None) == expected or getattr(result, "reason", None) == expected


def test_cumulative_lower_bound_notation_is_not_guessed():
    """Atlassian: ">= 1.0.0 affected", ">= 8.5.3 unaffected" … 분기를 알 수 없어 확인 필요(8.5.4를 확정으로 만들지 않음)."""
    versions = [{"version": "< 1.0.0", "status": "unaffected"}, {"version": ">= 1.0.0", "status": "affected"},
                {"version": ">= 7.19.16", "status": "unaffected"}, {"version": ">= 8.5.3", "status": "unaffected"}]
    record = _nvd(_raw(affected=[{"vendor": "Vendor", "product": "Product", "versions": versions}], source="vendor"))
    result = _one([record], _cna_asset("8.5.4"))
    assert result.status == MATCH_REVIEW and "누적 표기" in result.evidence


def test_openssh_portable_version_is_compared():
    record = _nvd(_raw(source="openssh", cpes=[("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                                                {"versionStartIncluding": "8.5p1", "versionEndExcluding": "9.8p1"})]))
    asset = _cna_asset("9.3p1", "OpenBSD", "OpenSSH")
    assert _one([record], asset).status == MATCH_CONFIRMED
    assert _one([record], _cna_asset("9.8p1", "OpenBSD", "OpenSSH")).reason == EXCLUDE_RANGE


@pytest.mark.parametrize("boundary, expected", [
    ("26.001.21411", MATCH_CONFIRMED),  # CVE-2026-34621: 연도형 2023.008.20470 = 23.008.20470 < 26.001
    ("23.006.20320", EXCLUDE_RANGE),
    ("2024.001.20000", MATCH_CONFIRMED),
])
def test_year_style_and_two_digit_major_versions_are_aligned(boundary, expected):
    record = _nvd(_raw(source="adobe", cpes=[("cpe:2.3:a:adobe:acrobat_dc:*:*:*:*:continuous:*:*:*",
                                              {"versionEndExcluding": boundary})]))
    asset = Asset(id="pdf", vendor="Adobe", product="Acrobat DC", version="2023.008.20470", version_scheme="year")
    result = _one([record], asset)
    assert getattr(result, "status", None) == expected or getattr(result, "reason", None) == expected


def _ranged(version, boundary, scheme=None):
    """범용 제품(벤더 이름과 무관) CPE 범위 v < boundary 하나로 판정한 결과(확정 또는 제외 사유)."""
    record = _nvd(_raw(source="example", cpes=[("cpe:2.3:a:example:workspace:*:*:*:*:*:*:*:*",
                                                 {"versionEndExcluding": boundary})]))
    result = _one([record], Asset(id="app", vendor="Example", product="Workspace", version=version,
                                  version_scheme=scheme))
    return getattr(result, "status", None) or result.reason


@pytest.mark.parametrize("version, boundary, scheme, expected", [
    # 표시 없는 자산 + 연도형 경계: 맞췄다면 25 < 24가 거짓이라 제외됐을 것. 표시가 없으니 25 < 2024 그대로 확정
    ("25.1.0", "2024.1.0", None, MATCH_CONFIRMED),
    ("25.1.0", "2024.1.0", "year", EXCLUDE_RANGE),  # 대조: 표시가 있으면 맞춘다
    # 표시 없는 연도형 자산 + 두 자리 경계: 맞추지 않아 2023 < 26은 거짓 → 제외
    ("2023.008.20470", "26.001.21411", None, EXCLUDE_RANGE),
    # 두 자리 주 버전 자산(GitLab·Tomcat·Windows 같은 모양) + 연도형 경계: 표시가 없으니 숫자 그대로
    ("16.7.2", "2016.1.0", None, MATCH_CONFIRMED),
    ("10.0.22631.3007", "2010.0.0", None, MATCH_CONFIRMED),
    # 두 칸 버전은 표시가 있어도 맞추지 않는다: 2023.8 < 26.1 거짓 → 제외
    ("2023.8", "26.1", "year", EXCLUDE_RANGE),
    # 주 버전 100 이상은 두 자리 쪽이 아니다: 120 < 2024 그대로 확정
    ("120.0.6099", "2024.1.0", "year", MATCH_CONFIRMED),
    # 연월형 예시(가상): 19.12.1000(2019년 12월)은 2012.1.0(2020년 12월)보다 오래돼 영향받는다.
    # 맞추면 19 < 12가 거짓이라 잘못 제외되므로, 이런 제품에는 표시를 두지 않는다
    ("19.12.1000", "2012.1.0", None, MATCH_CONFIRMED),
    ("19.12.1000", "2012.1.0", "year", EXCLUDE_RANGE),  # 표시를 잘못 두면 이렇게 뒤집힌다(그래서 명시 필요)
])
def test_year_alignment_only_for_assets_marked_year(version, boundary, scheme, expected):
    assert _ranged(version, boundary, scheme) == expected


def test_compared_version_is_raw_without_year_scheme():
    record = _nvd(_raw(source="example", cpes=[("cpe:2.3:a:example:workspace:*:*:*:*:*:*:*:*",
                                                 {"versionEndExcluding": "2026.1.0"})]))
    result = _one([record], Asset(id="app", vendor="Example", product="Workspace", version="25.1.0"))
    assert result.status == MATCH_CONFIRMED and result.compared_version == "25.1.0"


def test_unknown_version_scheme_fails_asset_check(tmp_path):
    with pytest.raises(ValueError, match="version_scheme"):
        Asset(id="x", vendor="V", product="P", version="1.0.0", version_scheme="calendar")
    path = tmp_path / "assets.yaml"
    path.write_text("assets:\n  - {id: x, vendor: V, product: P, version: '1.0.0', version_scheme: yearly}\n",
                    encoding="utf-8")
    with pytest.raises(ValueError, match="asset 'x': .*version_scheme"):
        load_assets(path)


def test_only_pdf_asset_uses_year_scheme():
    assets = load_assets(ROOT / "assets.yaml")
    assert [a.id for a in assets if a.version_scheme] == ["pdf-01"]
    assert next(a for a in assets if a.id == "pdf-01").version_scheme == "year"


# ---------------------------------------------------------------- F·G·H. 파이프라인

def _put_cache(tmp_path, raw):
    path = tmp_path / "state" / "nvd_cache.json"
    cache = load_cache(path)
    cache.put(raw["id"], raw, NOW)
    save_cache(cache, path)


def _windows_10_only(cve=WINDOWS):
    return _raw(cve, cpes=[("cpe:2.3:o:microsoft:windows_10_1809:*:*:*:*:*:*:*:*", {})])


def test_excluded_review_record_is_dropped_and_listed_on_dashboard(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0  # 기준선: WINDOWS는 NVD 재조회 결과가 없어 확인 필요로 기록
    assert _entries(tmp_path)[(WINDOWS, "os-01")]["status"] == "review"
    _put_cache(tmp_path, _windows_10_only())  # 다음 조회에서 Windows 10만 영향으로 확인됐다
    slack.payloads.clear()
    lines = []
    assert _run(tmp_path, lines) == 0
    assert slack.payloads == []
    assert (WINDOWS, "os-01") not in _entries(tmp_path)
    board = json.loads((tmp_path / "state" / "dashboard.json").read_text(encoding="utf-8"))
    assert all(item["cve_id"] != WINDOWS for item in board["items"])
    excluded, = [e for e in board["excluded"] if e["cve_id"] == WINDOWS]
    assert (excluded["asset_id"], excluded["reason"], excluded["in_kev"]) == ("os-01", EXCLUDE_NOT_LISTED, True)
    assert board["match_rules"] == MATCH_RULES_VERSION
    assert any(line.startswith("[제외]") and "기록에서 지울 쌍 1" in line for line in lines)


def test_stale_review_record_is_fetched_by_id_once_and_reevaluated(tmp_path, world, slack):
    stale = "CVE-2026-0055"  # NVD 수정분에만 있던 CVE. 이번 실행 매칭에 없다
    world["nvd"] = world["nvd"] + [VulnRecord(stale, "nvd", affected=[AffectedProduct(
        vendor="Microsoft", product="Windows", versions=[AffectedVersion("unspecified", "affected")])])]
    assert _run(tmp_path, []) == 0
    assert _entries(tmp_path)[(stale, "os-01")]["status"] == "review"
    world["nvd"] = world["nvd"][:-1]
    world["requery"].append(VulnRecord(stale, "nvd", raw=_windows_10_only(stale)))
    world["requested"].clear()
    lines = []
    assert _run(tmp_path, lines) == 0
    assert world["requested"] == [[stale]]
    assert (stale, "os-01") not in _entries(tmp_path)
    assert any(line.startswith("[다시 평가]") for line in lines)
    world["requested"].clear()
    assert _run(tmp_path, []) == 0
    assert world["requested"] == []  # 저장 결과를 쓰고 다시 조회하지 않는다


def test_stale_review_lookup_shares_the_per_run_cap(tmp_path, world, slack, monkeypatch):
    stale = ["CVE-2026-0061", "CVE-2026-0062"]
    world["nvd"] = world["nvd"] + [VulnRecord(cve, "nvd", affected=[AffectedProduct(
        vendor="Microsoft", product="Windows", versions=[AffectedVersion("unspecified", "affected")])])
        for cve in stale]
    assert _run(tmp_path, []) == 0
    world["nvd"] = world["nvd"][:-2]
    world["requested"].clear()
    monkeypatch.setattr(pipeline, "UNCACHED_RECORDED_PER_RUN", 1)
    assert _run(tmp_path, []) == 0
    assert _run(tmp_path, []) == 0
    assert world["requested"] == [[stale[0]], [stale[1]]]


def _downgrade_rules(tmp_path, **status):
    """이전 규칙(v1)으로 만든 기록처럼 match_rules를 지우고, 주어진 쌍을 확인 필요로 바꾼다."""
    path = tmp_path / "state" / "state.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data.pop("match_rules")
    for key, value in status.items():
        cve, asset = key.split("|")
        data["entries"][cve][asset]["status"] = value
    path.write_text(json.dumps(data), encoding="utf-8")


def test_rules_change_sends_one_summary_instead_of_transition_alerts(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0  # 기준선(match_rules 2로 기록)
    assert load_state(tmp_path / "state" / "state.json").match_rules == MATCH_RULES_VERSION
    _downgrade_rules(tmp_path, **{f"{FORTI}|fw-01": "review"})
    _put_cache(tmp_path, _windows_10_only())  # WINDOWS·os-01은 이번에 제외된다
    new = "CVE-2026-0077"  # 같은 실행의 새 매칭은 평소대로 알린다
    world["nvd"] = world["nvd"] + [VulnRecord(new, "nvd", cvss_score=9.0, cpe_matches=[
        nvd._cpe_match({"criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "vulnerable": True,
                        "versionEndExcluding": "159.0.0.0"})])]
    slack.payloads.clear()
    lines = []
    assert _run(tmp_path, lines) == 0
    assert len(slack.payloads) == 3
    header = json.dumps(slack.payloads[0], ensure_ascii=False)
    assert "vuln-radar 스캔" in header and "알림 1건(높음 1) · 새 매칭 1 · 매칭 규칙 변경 요약" in header
    summary = json.dumps(slack.payloads[1], ensure_ascii=False)
    assert "매칭 규칙 v1 → v2" in summary and "확인 필요 → 확정 1건(긴급 1)" in summary
    assert "제외 1건(벤더 목록에 없음 1)" in summary and f"{FORTI} (fw-01)" in summary
    assert "새 매칭 알림 1건" in summary
    alert = json.dumps(slack.payloads[2], ensure_ascii=False)
    assert new in alert and FORTI not in alert
    entries = _entries(tmp_path)
    assert entries[(FORTI, "fw-01")]["status"] == "confirmed" and entries[(FORTI, "fw-01")]["notified_at"] is None
    assert (WINDOWS, "os-01") not in entries
    assert load_state(tmp_path / "state" / "state.json").match_rules == MATCH_RULES_VERSION
    # 다음 실행부터는 평소 규칙: 다시 알리지 않는다.
    slack.payloads.clear()
    assert _run(tmp_path, []) == 0
    assert slack.payloads == []


def test_later_transition_alerts_normally_once_rules_are_current(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0
    path = tmp_path / "state" / "state.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["entries"][FORTI]["fw-01"]["status"] = "review"  # 규칙 버전은 그대로(2)
    path.write_text(json.dumps(data), encoding="utf-8")
    slack.payloads.clear()
    assert _run(tmp_path, []) == 0
    body = json.dumps(slack.payloads, ensure_ascii=False)
    assert len(slack.payloads) == 2 and "재알림" in body and "매칭 규칙" not in body


def test_failed_rules_summary_writes_nothing_and_retries(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0
    _downgrade_rules(tmp_path, **{f"{FORTI}|fw-01": "review"})
    before = (tmp_path / "state" / "state.json").read_text(encoding="utf-8")
    slack.payloads.clear()
    # 머리 메시지에서 실패해도, 머리 메시지는 나갔는데 요약에서 실패해도 기록을 쓰지 않는다.
    for statuses in ([400], [200, 400]):
        slack.statuses = statuses
        lines = []
        assert _run(tmp_path, lines) == 1
        assert any("규칙 변경 요약 전송 실패" in line for line in lines)
        assert (tmp_path / "state" / "state.json").read_text(encoding="utf-8") == before
    slack.statuses = []
    slack.payloads.clear()
    assert _run(tmp_path, []) == 0
    assert "매칭 규칙 v1 → v2" in json.dumps(slack.payloads[1], ensure_ascii=False)


def test_dry_run_previews_rules_summary_without_writing(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0
    _downgrade_rules(tmp_path, **{f"{FORTI}|fw-01": "review"})
    before = (tmp_path / "state" / "state.json").read_text(encoding="utf-8")
    slack.payloads.clear()
    lines = []
    assert _run(tmp_path, lines, dry_run=True) == 0
    text = "\n".join(lines)
    assert "[규칙] 매칭 규칙 v1 → v2" in text and "매칭 규칙 v1 → v2 적용" in text
    assert slack.payloads == [] and (tmp_path / "state" / "state.json").read_text(encoding="utf-8") == before


def test_rules_change_notice_renders_escaped_counts():
    notice = RulesChangeNotice(1, 2, confirmed={"urgent": 2, "high": 1}, excluded={"not_listed": 3, "range": 1},
                               review=4, new_alerts=0, examples=[("CVE-2026-0001", "os-01<!channel>")])
    message, = SlackNotifier(None).render_rules_change(notice)
    body = json.dumps(message.payload, ensure_ascii=False)
    assert "확인 필요 → 확정 3건(긴급 2, 높음 1)" in body and "제외 4건(버전 범위 밖 1, 벤더 목록에 없음 3)" in body
    assert "<!channel>" not in body and "&lt;!channel&gt;" in body
    assert "외 2건" in body and message.alert_keys == ()


def test_dashboard_screen_lists_exclusions_with_text_only_and_rules_notes():
    js = (ROOT / "site" / "app.js").read_text(encoding="utf-8")
    html = (ROOT / "site" / "index.html").read_text(encoding="utf-8")
    assert 'id="excluded-table"' in html and 'id="excluded-reasons"' in html
    # 제목 옆 기준 한 줄: 제외 목록은 누적이 아니라 이번 실행 판정이라 개수가 실행마다 달라진다
    assert "이번 실행 판정 기준(KEV 전체 + 이번 NVD 수정분). 실행마다 개수가 달라질 수 있음" in html
    body = js[js.index("const EXCLUDE_LABEL"):js.index("// ------------------------------------------------------------------ 알림 규칙")]
    assert "innerHTML" not in body and "state.board.excluded" in body
    for reason in (EXCLUDE_RANGE, EXCLUDE_CPE_FIELDS, EXCLUDE_EXPLICIT, EXCLUDE_NOT_LISTED):
        assert f"{reason}: " in body
    assert "이름만 일치 제외" in js and "지원 종료 예외" in js and EOL_NOTE in js
    # 제외 목록은 items(확인 필요·전체 매칭 집계)와 따로 둔다
    assert "excluded" not in js[js.index("function items("):js.index("function items(") + 300]


def test_rules_summary_names_previously_confirmed_pairs_that_were_excluded(tmp_path, world, slack):
    assert _run(tmp_path, []) == 0
    _downgrade_rules(tmp_path, **{f"{WINDOWS}|os-01": "confirmed"})  # 예전 규칙에서 확정이던 쌍
    _put_cache(tmp_path, _windows_10_only())
    slack.payloads.clear()
    assert _run(tmp_path, []) == 0
    summary = json.dumps(slack.payloads[1], ensure_ascii=False)
    assert f"이전 확정에서 바뀐 쌍 1건(근거는 대시보드): {WINDOWS} (os-01, 벤더 목록에 없음)" in summary
    assert (WINDOWS, "os-01") not in _entries(tmp_path)


def test_explicit_exclusion_evidence_lists_several_ranges():
    """CVE-2023-26369 형태: classic·continuous 범위 모두 밖, CNA는 범위 없음 → 근거에 두 범위를 함께 적는다."""
    record = _nvd(_raw(source="psirt@adobe.com", cpes=[
        ("cpe:2.3:a:adobe:acrobat:*:*:*:*:classic:*:*:*",
         {"versionStartIncluding": "20.001.3005", "versionEndExcluding": "20.005.30524"}),
        ("cpe:2.3:a:adobe:acrobat_dc:*:*:*:*:continuous:*:*:*", {"versionEndExcluding": "23.006.20320"})],
        affected=[{"vendor": "Adobe", "product": "Acrobat Reader", "defaultStatus": "affected"}]))
    asset = next(a for a in ASSETS if a.id == "pdf-01")
    result = _one([record], asset)
    assert result.reason == EXCLUDE_EXPLICIT
    assert "20.005.30524" in result.evidence and "23.006.20320" in result.evidence


def test_rules_change_notice_rejects_unknown_demotion_reason():
    with pytest.raises(ValueError, match="demotion"):
        RulesChangeNotice(1, 2, demoted=[("CVE-2026-0001", "a", "gone")])


def test_unknown_version_scheme_stops_run_before_collecting(tmp_path, world, slack):
    root = tmp_path / "root"
    root.mkdir()
    (root / "config.yaml").write_bytes((ROOT / "config.yaml").read_bytes())
    text = (ROOT / "assets.yaml").read_text(encoding="utf-8").replace("version_scheme: year", "version_scheme: yyyy")
    (root / "assets.yaml").write_text(text, encoding="utf-8")
    with pytest.raises(ValueError, match="version_scheme"):
        pipeline.run(state_path=tmp_path / "state" / "state.json", now=NOW, environ={}, out=lambda _: None,
                     root=root)
    assert world["windows"] == [] and world["requested"] == [] and slack.payloads == []
