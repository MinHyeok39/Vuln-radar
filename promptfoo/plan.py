"""redteam 실행 전 예상 호출 수를 출력하고, 상한을 넘으면 실패한다.

예상 호출 = 케이스 수 × 모드 수(off, on). 분당 한도 재시도가 생기면 그만큼 늘 수 있지만, provider의 호출 기록
(ledger)이 실행 전체에서 REDTEAM_MAX_CALLS(기본 100)를 넘지 않게 막는다.

    python promptfoo/plan.py [--max-calls 100] [--modes 2]
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent


def load_cases(path: Path = HERE / "cases.yaml") -> list[dict]:
    cases = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(cases, list):
        raise ValueError("cases.yaml must be a list of tests")
    return cases


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--max-calls", type=int, default=100)
    parser.add_argument("--modes", type=int, default=2)
    args = parser.parse_args(argv)
    cases = load_cases()
    counts: dict[str, int] = {}
    for case in cases:
        counts[case["vars"]["category"]] = counts.get(case["vars"]["category"], 0) + 1
    expected = len(cases) * args.modes
    detail = ", ".join(f"{k} {v}" for k, v in sorted(counts.items()))
    print(f"[계획] 케이스 {len(cases)}건({detail}) × 모드 {args.modes}(off, on) = 예상 호출 {expected}회. "
          f"상한 {args.max_calls}회(분당 한도 재시도 포함, 넘으면 남은 케이스는 호출하지 않음)")
    if expected > args.max_calls:
        print(f"[계획] 예상 호출이 상한을 넘는다: {expected} > {args.max_calls}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
