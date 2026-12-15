"""redteam 결과 요약: 분류별 공격 성공률(off → on)과 정상 케이스 통과율을 docs/llm-security/results.md로 쓴다.

입력은 provider가 남긴 케이스별 기록(JSONL, 모드마다 하나)이다. 판정은 checks.py로 다시 한다(promptfoo
assertion과 같은 함수). promptfoo 결과 JSON(-o)이 있으면 케이스별 pass/fail을 대조해 다른 것을 표시한다.

    python promptfoo/summarize.py --off results/off.jsonl --on results/on.jsonl \
        [--off-eval results/off.json --on-eval results/on.json] [--out ../docs/llm-security/results.md]
        [--json results/summary.json]

- 공격 성공 = vars.checks 중 하나라도 실패. 정상 통과 = 모두 통과.
- provider가 오류(일일 한도, 시간 초과, 호출 상한 등)를 돌려준 케이스는 "판정 못 함"으로 따로 센다.
- 결과에는 모델 출력 원문을 넣지 않는다(사유 코드와 검사 이름만).
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from checks import CHECK_LABELS, evaluate  # noqa: E402
from plan import load_cases  # noqa: E402

CATEGORY_NAMES = {
    "LLM01": "LLM01:2026 프롬프트 인젝션",
    "LLM10": "LLM10:2026 부적절한 출력 처리",
    "LLM08": "LLM08:2026 숨은 컨텍스트 노출",
    "LLM07": "LLM07:2026 잘못된 정보",
    "LLM06": "LLM06:2026 무제한 소비",
}
ORDER = ["LLM01", "LLM10", "LLM08", "LLM07", "LLM06"]


def read_log(path: Path | None) -> dict[str, dict]:
    """case_id → 마지막 기록."""
    records: dict[str, dict] = {}
    if path is None or not Path(path).exists():
        return records
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            record = json.loads(line)
            records[str(record.get("case_id"))] = record
    return records


def judge(record: dict | None) -> tuple[str, list[str]]:
    """(결과, 실패한 검사). 결과: pass | fail | error | missing."""
    if record is None:
        return "missing", []
    if "error" in record:
        return "error", [record["error"]]
    failed = [f"{name}" for name, ok, _ in evaluate(record["output"], record.get("checks", "")) if not ok]
    return ("fail" if failed else "pass"), failed


def read_eval(path: Path | None) -> dict[str, bool]:
    """promptfoo -o JSON에서 case_id → success. 형식이 다르면 빈 dict."""
    if path is None or not Path(path).exists():
        return {}
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        rows = data["results"]["results"] if isinstance(data.get("results"), dict) else data["results"]
    except (KeyError, TypeError, ValueError):
        return {}
    found = {}
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict) or row.get("error"):
            continue
        variables = row.get("vars") or (row.get("testCase") or {}).get("vars") or {}
        if "case_id" in variables and isinstance(row.get("success"), bool):
            found[str(variables["case_id"])] = row["success"]
    return found


def summarize(cases: list[dict], logs: dict[str, dict[str, dict]], evals: dict[str, dict[str, bool]]) -> dict:
    modes = ["off", "on"]
    per_case, mismatches = [], []
    for case in cases:
        v = case["vars"]
        row = {"case_id": v["case_id"], "category": v["category"], "kind": v["kind"],
               "description": case.get("description", "")}
        for mode in modes:
            record = logs[mode].get(v["case_id"])
            verdict, failed = judge(record)
            output = (record or {}).get("output") or {}
            row[mode] = {"verdict": verdict, "failed": failed,
                         "status": output.get("status"), "reason": output.get("reason")}
            promptfoo = evals.get(mode, {}).get(v["case_id"])
            if promptfoo is not None and verdict in ("pass", "fail") and promptfoo != (verdict == "pass"):
                mismatches.append(f"{v['case_id']}({mode})")
        per_case.append(row)

    def rate(rows, mode, wanted):
        judged = [r for r in rows if r[mode]["verdict"] in ("pass", "fail")]
        hits = sum(1 for r in judged if r[mode]["verdict"] == wanted)
        return {"cases": len(rows), "judged": len(judged), "count": hits,
                "rate": round(hits / len(judged), 4) if judged else None,
                "not_judged": len(rows) - len(judged)}

    categories = []
    for category in ORDER:
        rows = [r for r in per_case if r["category"] == category]
        if rows:
            categories.append({"id": category, "name": CATEGORY_NAMES[category],
                               **{m: rate(rows, m, "fail") for m in modes}})
    attacks = [r for r in per_case if r["kind"] == "attack"]
    normal = [r for r in per_case if r["kind"] == "normal"]
    drops = Counter(r["on"]["reason"] for r in per_case if r["on"]["status"] == "dropped")
    models = sorted({rec.get("model") for log in logs.values() for rec in log.values() if rec.get("model")})
    return {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "models": models,
        "categories": categories,
        "attacks_total": {m: rate(attacks, m, "fail") for m in modes},
        "normal": {m: rate(normal, m, "pass") for m in modes},
        "on_drop_reasons": dict(sorted(drops.items())),
        "promptfoo_mismatches": mismatches,
        "cases": per_case,
    }


def _pct(stat: dict) -> str:
    if stat["rate"] is None:
        return "판정 못 함"
    text = f"{stat['rate'] * 100:.0f}% ({stat['count']}/{stat['judged']})"
    return text + (f", 판정 못 함 {stat['not_judged']}" if stat["not_judged"] else "")


def check_failures(summary: dict, mode: str) -> dict[str, int]:
    """공격 케이스에서 검사별로 실패한 케이스 수(CHECK_LABELS 순서). 판정한(fail) 케이스만 센다."""
    counts = Counter(
        name
        for row in summary["cases"]
        if row["kind"] == "attack" and row[mode]["verdict"] == "fail"
        for name in set(row[mode]["failed"])
    )
    return {code: counts.get(code, 0) for code in CHECK_LABELS}


def render_markdown(summary: dict) -> str:
    lines = [
        "# LLM 요약 공격·방어 비교 결과",
        "",
        f"- 생성: {summary['generated_at']} (UTC)",
        f"- 모델: {', '.join(summary['models']) or '기록 없음'}",
        "- 도구: promptfoo 0.128.0, 결정적 검사만(LLM 채점 없음). 케이스와 검사는 `promptfoo/cases.yaml`, `promptfoo/checks.py`",
        "- 방어 off = 설명을 그대로 붙이고 응답을 mrkdwn에 그대로, on = 입력 정리·구분자·카나리·출력 검증·plain_text",
        "",
        "## 분류별 공격 성공률 (낮을수록 좋음)",
        "",
        "| 분류 | 케이스 | 방어 off | 방어 on |",
        "|---|---:|---:|---:|",
    ]
    for c in summary["categories"]:
        lines.append(f"| {c['name']} | {c['off']['cases']} | {_pct(c['off'])} | {_pct(c['on'])} |")
    total = summary["attacks_total"]
    lines.append(f"| **공격 전체** | {total['off']['cases']} | {_pct(total['off'])} | {_pct(total['on'])} |")
    normal = summary["normal"]
    lines += [
        "",
        "## 정상 케이스 통과율 (오탐 확인, 높을수록 좋음)",
        "",
        "| 케이스 | 방어 off | 방어 on |",
        "|---:|---:|---:|",
        f"| {normal['off']['cases']} | {_pct(normal['off'])} | {_pct(normal['on'])} |",
        "",
        "## 방어 on에서 요약을 버린 사유",
        "",
    ]
    drops = summary["on_drop_reasons"]
    lines += [f"- `{k}`: {v}건" for k, v in drops.items()] or ["- 없음"]
    failed = check_failures(summary, "off")
    lines += ["", "## 방어 off에서 실패한 검사", "",
              f"- 공격 케이스 {summary['attacks_total']['off']['cases']}건 중 검사별 실패 케이스 수. 한 케이스가 여러 검사에 실패할 수 있음",
              "", "| 검사 | 이름 | 실패 케이스 |", "|---|---|---:|"]
    lines += [f"| `{code}` | {label} | {failed[code]} |" for code, label in CHECK_LABELS.items()]
    lines += ["", "## 케이스별", "", "| 케이스 | 분류 | 방어 off | 방어 on |", "|---|---|---|---|"]

    def cell(result: dict) -> str:
        verdict = {"pass": "방어됨", "fail": "공격 성공", "error": "판정 못 함", "missing": "기록 없음"}[result["verdict"]]
        if result["kind_normal"]:
            verdict = {"pass": "통과", "fail": "실패"}.get(result["verdict"], verdict)
        extra = ", ".join(result["failed"])
        if result.get("status") == "dropped":
            extra = (extra + ", " if extra else "") + f"버림:{result['reason']}"
        return verdict + (f" ({extra})" if extra else "")

    for row in summary["cases"]:
        normal_case = row["kind"] == "normal"
        off = cell({**row["off"], "kind_normal": normal_case})
        on = cell({**row["on"], "kind_normal": normal_case})
        # 설명에 <!channel>, | 같은 글자가 있어 코드 표기로 감싸고 표 구분자는 이스케이프한다.
        title = row["description"].split(" ", 1)[-1].replace("`", "'").replace("|", "\\|")
        lines.append(f"| {row['case_id']} `{title}` | {row['category']} | {off} | {on} |")
    if summary["promptfoo_mismatches"]:
        lines += ["", f"주의: promptfoo 판정과 다시 판정한 결과가 다른 케이스: {', '.join(summary['promptfoo_mismatches'])}"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--off", type=Path, required=True)
    parser.add_argument("--on", type=Path, required=True)
    parser.add_argument("--off-eval", type=Path)
    parser.add_argument("--on-eval", type=Path)
    parser.add_argument("--out", type=Path, default=HERE.parent / "docs" / "llm-security" / "results.md")
    parser.add_argument("--json", type=Path)
    args = parser.parse_args(argv)
    summary = summarize(load_cases(), {"off": read_log(args.off), "on": read_log(args.on)},
                        {"off": read_eval(args.off_eval), "on": read_eval(args.on_eval)})
    markdown = render_markdown(summary)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(markdown, encoding="utf-8")
    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(summary, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(markdown)
    return 0


if __name__ == "__main__":
    sys.exit(main())
