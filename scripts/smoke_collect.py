"""실제 API를 한 번씩 불러 소스별 건수만 출력하는 확인용 스크립트.

테스트에서 부르지 않는다. 사용법(저장소 루트에서):
    .\\.venv\\Scripts\\python.exe scripts\\smoke_collect.py [--hours 24]

NVD_API_KEY 환경변수가 있으면 NVD 요청에 쓴다(값은 출력하지 않는다).
EPSS는 이번에 받은 NVD CVE와 최근 7일 KEV CVE를 모아 조회한다.
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from vuln_radar.collectors import epss, kev, nvd  # noqa: E402
from vuln_radar.collectors._common import CollectorError  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--hours", type=int, default=24, help="NVD 조회 범위(최근 N시간 수정분)")
    args = parser.parse_args()
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")

    failed = False
    kev_records: list = []
    nvd_records: list = []

    try:
        kev_records = kev.collect()
        since = date.today() - timedelta(days=7)
        recent = sum(1 for r in kev_records if r.kev_date_added and r.kev_date_added >= since)
        print(f"kev : {len(kev_records)}건 (최근 7일 추가 {recent}건)")
    except CollectorError as exc:
        failed = True
        print(f"kev : 실패 - {exc}")

    key_state = "API 키 사용" if os.environ.get("NVD_API_KEY") else "API 키 없음"
    try:
        nvd_records = nvd.collect(hours=args.hours)
        no_cpe = sum(1 for r in nvd_records if not r.cpe_matches)
        in_kev = sum(1 for r in nvd_records if r.in_kev)
        print(
            f"nvd : {len(nvd_records)}건 (최근 {args.hours}시간 수정분, {key_state}, "
            f"CPE 없음 {no_cpe}건, KEV 표시 {in_kev}건)"
        )
    except CollectorError as exc:
        failed = True
        print(f"nvd : 실패 ({key_state}) - {exc}")

    since = date.today() - timedelta(days=7)
    cve_ids = list(
        dict.fromkeys(
            [r.cve_id for r in nvd_records]
            + [r.cve_id for r in kev_records if r.kev_date_added and r.kev_date_added >= since]
        )
    )
    try:
        epss_records = epss.collect(cve_ids)
        print(f"epss: {len(epss_records)}건 (조회 대상 {len(cve_ids)}건)")
    except CollectorError as exc:
        failed = True
        print(f"epss: 실패 - {exc}")

    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
