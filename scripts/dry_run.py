"""실제 API로 수집 → 매칭 → 우선순위까지 돌려 요약만 출력하는 확인용 스크립트(알림 전송 없음).

테스트에서 부르지 않는다. 사용법(저장소 루트에서):
    .\\.venv\\Scripts\\python.exe scripts\\dry_run.py [--hours 24] [--kev-days 7] [--top 10]

대상 CVE = 최근 N시간 NVD 수정분 + 최근 M일 KEV 추가분. KEV·EPSS 정보는 이 CVE들에 대해서만 붙인다.
NVD_API_KEY 환경변수가 있으면 NVD 요청에 쓴다(값은 출력하지 않는다).
출력: 소스별 수집 건수, 매칭 상태별 건수, 우선순위별 건수((CVE, 자산) 쌍 기준), 상위 N건.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from collections import Counter
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vuln_radar import matcher, scorer  # noqa: E402
from vuln_radar.collectors import epss, kev, nvd  # noqa: E402
from vuln_radar.collectors._common import CollectorError  # noqa: E402
from vuln_radar.models import (  # noqa: E402
    BASIS_LABELS,
    MATCH_CONFIRMED,
    MATCH_LABELS,
    PRIORITY_LABELS,
    PRIORITY_ORDER,
    VulnRecord,
)

EVIDENCE_WIDTH = 110


def _shorten(text: str, width: int) -> str:
    text = " ".join(text.split())
    return text if len(text) <= width else text[: width - 1] + "…"


def _collect(hours: int, kev_days: int) -> tuple[list[VulnRecord], bool]:
    failed = False
    kev_records: list[VulnRecord] = []
    nvd_records: list[VulnRecord] = []

    try:
        kev_records = kev.collect()
    except CollectorError as exc:
        failed = True
        print(f"kev : 실패 - {exc}")
    since = date.today() - timedelta(days=kev_days)
    kev_recent = {r.cve_id for r in kev_records if r.kev_date_added and r.kev_date_added >= since}

    key_state = "API 키 사용" if os.environ.get("NVD_API_KEY") else "API 키 없음"
    try:
        nvd_records = nvd.collect(hours=hours)
    except CollectorError as exc:
        failed = True
        print(f"nvd : 실패 ({key_state}) - {exc}")

    targets = list(dict.fromkeys([r.cve_id for r in nvd_records] + sorted(kev_recent)))
    target_set = set(targets)
    kev_for_targets = [r for r in kev_records if r.cve_id in target_set]

    epss_records: list[VulnRecord] = []
    try:
        epss_records = epss.collect(targets)
    except CollectorError as exc:
        failed = True
        print(f"epss: 실패 - {exc}")

    print("[수집]")
    print(f"  kev : 카탈로그 {len(kev_records)}건, 최근 {kev_days}일 추가 {len(kev_recent)}건, "
          f"대상 CVE에 붙인 KEV {len(kev_for_targets)}건")
    print(f"  nvd : 최근 {hours}시간 수정분 {len(nvd_records)}건 ({key_state}, "
          f"CPE 없음 {sum(1 for r in nvd_records if not r.cpe_matches)}건, "
          f"CNA 영향 정보 있음 {sum(1 for r in nvd_records if r.affected)}건)")
    print(f"  epss: {len(epss_records)}건")
    print(f"  대상 CVE: {len(targets)}건")
    return nvd_records + kev_for_targets + epss_records, failed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hours", type=int, default=24, help="NVD 조회 범위(최근 N시간 수정분)")
    parser.add_argument("--kev-days", type=int, default=7, help="KEV 대상 범위(최근 N일 추가분)")
    parser.add_argument("--top", type=int, default=10, help="출력할 상위 건수")
    args = parser.parse_args()
    logging.basicConfig(level=logging.ERROR, format="%(levelname)s %(name)s: %(message)s")
    sys.stdout.reconfigure(errors="replace")

    assets = matcher.load_assets(ROOT / "assets.yaml")
    config = scorer.load_config(ROOT / "config.yaml")
    records, failed = _collect(args.hours, args.kev_days)

    matches = matcher.match(records, assets)
    priorities = scorer.score(records, config)
    assets_by_id = {asset.id: asset for asset in assets}

    status_counts = Counter(m.status for m in matches)
    print("\n[매칭] (CVE, 자산) 쌍 기준")
    print(f"  전체 {len(matches)}건: " + ", ".join(
        f"{MATCH_LABELS[s]} {status_counts.get(s, 0)}건" for s in MATCH_LABELS))
    print(f"  매칭된 CVE {len({m.cve_id for m in matches})}건, 자산 {len({m.asset_id for m in matches})}개")

    rows = []
    for m in matches:
        p = priorities.get(m.cve_id)
        if p is None:  # scorer는 레코드가 있는 CVE마다 결과를 주므로 보통 생기지 않는다
            continue
        rows.append((m, p))

    priority_counts = Counter(p.priority for _, p in rows)
    print("\n[우선순위] 매칭된 (CVE, 자산) 쌍 기준")
    for priority in PRIORITY_ORDER:
        confirmed = sum(1 for m, p in rows if p.priority == priority and m.status == MATCH_CONFIRMED)
        print(f"  {PRIORITY_LABELS[priority]:<4}: {priority_counts.get(priority, 0)}건 "
              f"(확정 {confirmed}, 확인 필요 {priority_counts.get(priority, 0) - confirmed})")
    ransomware = sum(1 for _, p in rows if p.ransomware)
    if ransomware:
        print(f"  (긴급 중 랜섬웨어 사용 Known {ransomware}건)")

    def sort_key(row):
        m, p = row
        return (
            PRIORITY_ORDER.index(p.priority),
            0 if m.status == MATCH_CONFIRMED else 1,
            -(p.epss_score or 0.0),
            -(p.cvss_score or 0.0),
            m.cve_id,
            m.asset_id,
        )

    rows.sort(key=sort_key)
    print(f"\n[상위 {args.top}건]")
    if not rows:
        print("  (매칭 없음)")
    for index, (m, p) in enumerate(rows[: args.top], 1):
        asset = assets_by_id[m.asset_id]
        label = PRIORITY_LABELS[p.priority] + (" +랜섬웨어" if p.ransomware else "")
        scores = ", ".join(
            part for part in (
                f"EPSS {p.epss_score:.3f}" if p.epss_score is not None else "",
                f"CVSS {p.cvss_score:.1f}" if p.cvss_score is not None else "",
                "KEV" if p.in_kev else "",
            ) if part
        ) or "점수 없음"
        print(f"{index:>2}. {m.cve_id}  [{label}]  {scores}")
        print(f"    자산: {asset.id} ({asset.vendor} {asset.product} {asset.version})")
        print(f"    매칭: {MATCH_LABELS[m.status]} / {BASIS_LABELS[m.basis]} - "
              f"{_shorten(m.evidence, EVIDENCE_WIDTH)}")
        print(f"    이유: {'; '.join(p.reasons)}")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
