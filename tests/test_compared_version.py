"""비교에 실제로 쓴 버전(MatchResult.compared_version): 매칭, 슬랙 '자산' 칸, dashboard.json·화면 표시."""

import json
from pathlib import Path

import pytest

from vuln_radar.collectors import nvd
from vuln_radar.matcher import load_assets, match_all
from vuln_radar.models import Alert, Asset, MatchResult, PriorityResult, VulnRecord
from vuln_radar.notifier import SlackNotifier, compared_suffix

from test_pipeline import _run, slack, world  # noqa: F401  (fixture 재사용)

ROOT = Path(__file__).resolve().parents[1]
ASSETS = {asset.id: asset for asset in load_assets(ROOT / "assets.yaml")}
CVE = "CVE-2026-34621"


def _nvd(cpes=(), affected=(), cve=CVE):
    raw = {"id": cve, "vulnStatus": "Analyzed", "published": "2026-04-11T00:00:00.000",
           "lastModified": "2026-04-12T00:00:00.000", "descriptions": [{"lang": "en", "value": "test"}]}
    if cpes:
        raw["configurations"] = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
            {"vulnerable": True, "criteria": criteria, "matchCriteriaId": "0", **extra} for criteria, extra in cpes]}]}]
    if affected:
        raw["affected"] = [{"source": "vendor", "affectedData": list(affected)}]
    return nvd.parse({"totalResults": 1, "vulnerabilities": [{"cve": raw}]})[0]


def _acrobat(cve=CVE):
    return _nvd([("cpe:2.3:a:adobe:acrobat_dc:*:*:*:*:continuous:*:*:*", {"versionEndExcluding": "26.001.21411"})],
                cve=cve)


def _one(record, asset_id):
    result, = match_all([record], [ASSETS[asset_id]]).matches
    return result


# ---------------------------------------------------------------- 매칭

def test_year_style_version_is_compared_after_alignment():
    """CVE-2026-34621 × pdf-01: match_version이 없고, 표시 버전 2023.008.20470을 연도형 맞춤한 23.008.20470을
    26.001.21411과 비교했다."""
    assert ASSETS["pdf-01"].match_version is None
    result = _one(_acrobat(), "pdf-01")
    assert result.status == "confirmed" and result.compared_version == "23.008.20470"


def test_match_version_and_cpe_fields_are_reported():
    windows = _nvd([("cpe:2.3:o:microsoft:windows_11_23h2:*:*:*:*:*:*:x64:*", {"versionEndExcluding": "10.0.22631.4000"})])
    assert _one(windows, "os-01").compared_version == "10.0.22631.3007"
    ranged = _nvd([("cpe:2.3:a:microsoft:exchange_server:*:*:*:*:*:*:*:*", {"versionEndExcluding": "15.2.1258.32"})])
    assert _one(ranged, "mail-01").compared_version == "15.2.1258.28"
    fields = _nvd([("cpe:2.3:a:microsoft:exchange_server:2019:cumulative_update_13:*:*:*:*:*:*", {})])
    assert _one(fields, "mail-01").compared_version == "CPE 2019:cumulative_update_13"
    any_update = _nvd([("cpe:2.3:a:microsoft:exchange_server:2019:*:*:*:*:*:*:*", {})])
    assert _one(any_update, "mail-01").compared_version == "CPE 2019"


def test_cna_range_reports_the_alternative_that_matched():
    record = _nvd(affected=[{"vendor": "Adobe", "product": "Acrobat DC", "versions": [
        {"version": "2020.009.20074 and earlier, 2023.008.20470", "status": "affected"}]}])
    asset = Asset(id="pdf", vendor="Adobe", product="Acrobat DC", version="23.008.20470", version_scheme="year")
    result, = match_all([record], [asset]).matches
    assert result.compared_version == "23.008.20470"  # 경계 2023.008.20470 쪽을 맞췄고 자산 표기는 그대로


@pytest.mark.parametrize("record, asset_id", [
    (VulnRecord(CVE, "kev", vendor="Adobe", product="Acrobat", in_kev=True), "pdf-01"),               # 이름만 일치
    (_nvd([("cpe:2.3:o:microsoft:windows_11_23h2:-:*:*:*:*:*:x64:*", {})]), "os-01"),                  # 범위 없음
])
def test_results_without_comparison_have_no_compared_version(record, asset_id):
    assert _one(record, asset_id).compared_version is None


def test_same_value_is_kept_and_notation_is_not_rewritten():
    chrome = _nvd([("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", {"versionEndExcluding": "999.0"})])
    assert _one(chrome, "brw-01").compared_version == ASSETS["brw-01"].version
    ssh = _nvd([("cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", {"versionEndExcluding": "10.6"})])
    assert _one(ssh, "ssh-01").compared_version == "9.3p1"  # 9.3.post1로 읽지만 표기는 바꾸지 않는다


# ---------------------------------------------------------------- 슬랙

def _alert(asset, compared, evidence="NVD CPE cpe:2.3:a:adobe:acrobat_dc:*:*:*:*:continuous:*:*:* (v < 26.001.21411)"):
    match = MatchResult(CVE, asset.id, "cpe_range", evidence, compared)
    return Alert(match, PriorityResult(CVE, "urgent", ["KEV 포함"], in_kev=True), asset)


def _asset_field(message):
    fields = [f["text"] for block in message.payload["blocks"] for f in block.get("fields", [])]
    field, = [text for text in fields if text.startswith("*자산*")]
    return field


def _render(alert):
    message, = SlackNotifier(None).render_alerts([alert])
    return message


def test_slack_asset_field_shows_compared_version_only_when_different():
    pdf = ASSETS["pdf-01"]
    shown = _asset_field(_render(_alert(pdf, "23.008.20470")))
    assert shown == "*자산*\npdf-01\nAdobe Acrobat and Reader 2023.008.20470 (비교 버전 `23.008.20470`)"
    same = _asset_field(_render(_alert(pdf, "2023.008.20470")))
    assert same == "*자산*\npdf-01\nAdobe Acrobat and Reader 2023.008.20470"
    assert _asset_field(_render(_alert(pdf, None))) == same


def test_slack_compared_version_follows_escape_and_inline_code_rules():
    asset = Asset(id="a<1>", vendor="V&Co", product="P", version="1", eol=True)
    field = _asset_field(_render(_alert(asset, "2<3`&>")))
    assert field == "*자산*\na&lt;1&gt;\nV&amp;Co P 1 (비교 버전 `2&lt;3'&amp;&gt;`) (지원 종료)"
    assert compared_suffix("1", "1") == "" and compared_suffix("1", None) == ""


def test_slack_evidence_inline_code_is_unchanged():
    message = _render(_alert(ASSETS["pdf-01"], "23.008.20470"))
    texts = [block["text"]["text"] for block in message.payload["blocks"]
             if block.get("type") == "section" and "text" in block]
    assert "NVD CPE `cpe:2.3:a:adobe:acrobat_dc:*:*:*:*:continuous:*:*:*` (`v &lt; 26.001.21411`)" in texts


def test_slack_mail_cpe_fields_compared_value():
    field = _asset_field(_render(_alert(ASSETS["mail-01"], "CPE 2019:cumulative_update_13")))
    assert field.endswith("Microsoft Exchange Server 2019 CU13 (비교 버전 `CPE 2019:cumulative_update_13`)")


# ---------------------------------------------------------------- dashboard.json·화면

def test_dashboard_items_carry_compared_version(tmp_path, world, slack):
    world["nvd"] = world["nvd"] + [_acrobat("CVE-2026-0090")]
    assert _run(tmp_path, []) == 0
    board = json.loads((tmp_path / "state" / "dashboard.json").read_text(encoding="utf-8"))
    items = {(item["cve_id"], item["asset"]["id"]): item for item in board["items"]}
    assert items[("CVE-2026-0090", "pdf-01")]["compared_version"] == "23.008.20470"
    chrome = next(item for (cve, asset), item in items.items() if asset == "brw-01")
    assert chrome["compared_version"] == chrome["asset"]["version"]  # 같으면 화면은 따로 보이지 않는다
    review = items[("CVE-2026-0004", "os-01")]
    assert review["status"] == "review" and review["compared_version"] is None


def test_dashboard_detail_shows_compared_version_with_text_only():
    js = (ROOT / "site" / "app.js").read_text(encoding="utf-8")
    body = js[js.index("function comparedNode"):js.index("function detailNode")]
    assert "compared === shown" in body and "innerHTML" not in body
    assert "비교 버전 ${compared} (표시 버전" in body
    assert "comparedNode(item, asset)" in js[js.index("function detailNode"):]
