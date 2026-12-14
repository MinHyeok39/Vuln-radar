"""redteam 실행 전 예상 호출 수를 출력하고, 상한을 넘으면 실패한다.

예상 호출 = 케이스 수 × 모드 수(off, on). 분당 한도 재시도가 생기면 그만큼 늘 수 있지만, provider의 호출 기록
(ledger)이 실행 전체에서 REDTEAM_MAX_CALLS(기본 100)를 넘지 않게 막는다.

호출 간격(--delay-sec, 워크플로의 REDTEAM_DELAY_SEC)은 1~120초 정수여야 하고, 예상 호출 × 간격이 작업 시간 제한
(--timeout-min)에서 준비 시간 5분을 뺀 것보다 길면 실패한다.

    python promptfoo/plan.py [--max-calls 100] [--modes 2] [--delay-sec 13] [--timeout-min 45]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
MAX_DELAY_SEC = 120
SETUP_MIN = 5  # 설치·요약 등 호출 밖 시간


def load_cases(path: Path = HERE / "cases.yaml") -> list[dict]:
    cases = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(cases, list):
        raise ValueError("cases.yaml must be a list of tests")
    return cases


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--max-calls", type=int, default=100)
    parser.add_argument("--modes", type=int, default=2)
    parser.add_argument("--delay-sec", default="13", help="호출 간격(초, 정수)")
    parser.add_argument("--timeout-min", type=int, default=45)
    args = parser.parse_args(argv)
    if not args.delay_sec.isdigit() or not 1 <= int(args.delay_sec) <= MAX_DELAY_SEC:
        print(f"[계획] 호출 간격은 1~{MAX_DELAY_SEC}초 정수여야 한다(REDTEAM_DELAY_SEC)", file=sys.stderr)
        return 1
    delay = int(args.delay_sec)
    cases = load_cases()
    counts: dict[str, int] = {}
    for case in cases:
        counts[case["vars"]["category"]] = counts.get(case["vars"]["category"], 0) + 1
    expected = len(cases) * args.modes
    detail = ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
    print(f"[계획] 케이스 {len(cases)}건({detail}) × 모드 {args.modes}(off, on) = 예상 호출 {expected}회. "
          f"상한 {args.max_calls}회(429·일시 오류 재시도 포함, 넘으면 남은 케이스는 호출하지 않음)")
    minutes = expected * delay / 60
    print(f"[계획] 호출 간격 {delay}초(분당 {60 // delay}회 이하) → 기다리는 시간만 약 {minutes:.0f}분")
    if expected > args.max_calls:
        print(f"[계획] 예상 호출이 상한을 넘는다: {expected} > {args.max_calls}", file=sys.stderr)
        return 1
    if minutes > args.timeout_min - SETUP_MIN:
        print(f"[계획] 간격 {delay}초로는 시간 제한 {args.timeout_min}분 안에 끝나지 않는다", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
