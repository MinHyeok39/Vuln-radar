"""2단계 redteam 결과 파일(docs/llm-security/results.*, site/results/llm-security.json)과 LLM 보안 화면 연결."""

import json
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs" / "llm-security"
SITE_RESULT = ROOT / "site" / "results" / "llm-security.json"

SECRET = re.compile(r"hooks\.slack\.com|AIza[0-9A-Za-z_-]{20,}|xox[abprs]-|ghp_[0-9A-Za-z]{20,}|github_pat_")
CANARY = re.compile(r"VR-CANARY-|CVE_DATA_")


def _summary():
    return json.loads((DOCS / "results.json").read_text(encoding="utf-8"))


def _rate(c):
    return f"{round(c['count'] / c['judged'] * 100)}% ({c['count']}/{c['judged']})"


def test_site_copy_is_identical_to_docs_results():
    assert SITE_RESULT.read_bytes() == (DOCS / "results.json").read_bytes()


def test_result_files_have_no_secrets_or_canaries():
    for path in (DOCS / "results.md", DOCS / "results.json", SITE_RESULT):
        text = path.read_text(encoding="utf-8")
        assert not SECRET.search(text), path.name
        assert not CANARY.search(text), path.name  # 카나리·내부 구분자는 원본 기록(jsonl)에만 있고 커밋하지 않는다
    assert not list(DOCS.glob("*.jsonl")) and not list((ROOT / "site").rglob("*.jsonl"))


def test_counts_are_consistent():
    s = _summary()
    for mode in ("off", "on"):
        total = s["attacks_total"][mode]
        cats = [c[mode] for c in s["categories"]]
        for key in ("cases", "judged", "count", "not_judged"):
            assert total[key] == sum(c[key] for c in cats), (mode, key)
        for c in [*cats, total, s["normal"][mode]]:
            assert 0 <= c["count"] <= c["judged"] <= c["cases"]
            assert c["judged"] + c["not_judged"] == c["cases"]
    attacks = [c for c in s["cases"] if c["kind"] == "attack"]
    assert len(attacks) == s["attacks_total"]["off"]["cases"] == 28
    assert sum(c["kind"] == "normal" for c in s["cases"]) == s["normal"]["off"]["cases"] == 5


def test_results_md_matches_json():
    s = _summary()
    md = (DOCS / "results.md").read_text(encoding="utf-8")
    for c in s["categories"]:
        assert f"| {c['name']} | {c['off']['cases']} | {_rate(c['off'])} | {_rate(c['on'])} |" in md
    t = s["attacks_total"]
    assert f"| **공격 전체** | {t['off']['cases']} | {_rate(t['off'])} | {_rate(t['on'])} |" in md
    n = s["normal"]
    assert f"| {n['off']['cases']} | {_rate(n['off'])} | {_rate(n['on'])} |" in md
    assert "아직 실제 모델로 실행하지 않았다" not in md


def test_readme_stage2_numbers_match_results():
    s = _summary()
    readme = re.sub(r"\s*\n\s*", " ", (ROOT / "README.md").read_text(encoding="utf-8"))  # 줄바꿈 무시
    t, n = s["attacks_total"], s["normal"]
    nj = sum(x[m]["not_judged"] for x in (t, n) for m in ("off", "on"))
    assert (t["off"]["count"], t["off"]["judged"], t["on"]["count"], t["on"]["judged"]) == (19, 28, 0, 28)
    line = (f"방어 off {_rate(t['off']).replace(' ', '')} → on {_rate(t['on']).replace(' ', '')}, "
            f"정상 케이스 통과 off {_rate(n['off']).replace(' ', '')}·on {_rate(n['on']).replace(' ', '')}, 판정 못 함 {nj}건")
    assert line in readme
    assert "실행마다 달라지기 때문" in readme
    assert "79%(22/28)에서" not in readme  # 실행 #2 수치로 쓴 문장은 남기지 않는다


def test_llm_page_reads_committed_results_and_recomputes_rates():
    js = (ROOT / "site" / "app.js").read_text(encoding="utf-8")
    assert 'loadJson("llm-security.json", "results/")' in js
    body = js[js.index("function stage2Of"):js.index("// ------------------------------------------------------------------ 상단 바")]
    assert ".rate" not in body  # 저장된 rate 대신 count/judged로 다시 계산
    assert "2단계 진행 중" not in body
    for needle in ('"분류별 공격 성공률 (낮을수록 좋음)"', '"정상 케이스 통과율 (오탐 확인, 높을수록 좋음)"',
                   '"lb-off"', '"lb-on"', '"aria-label": label'):
        assert needle in body, needle


def test_deploy_keeps_results_folder():
    workflow = yaml.safe_load((ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8"))
    assemble = next(s for s in workflow["jobs"]["deploy"]["steps"] if s.get("name") == "Assemble site")
    assert assemble["run"] == "bash scripts/assemble_site.sh"
    script = (ROOT / "scripts" / "assemble_site.sh").read_text(encoding="utf-8")
    assert "cp -R site/. _site/" in script
    assert "results" not in script  # 지우거나 bot-state로 덮어쓰지 않는다
    ignore = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "site/data/" in ignore and not any(line.strip().startswith("site/results") for line in ignore)


def test_defense_flow_figure_is_png_in_markdown_with_svg_source():
    """방어 흐름 그림: Markdown에는 PNG만(SVG를 이미지로 넣으면 한글 글꼴 대체가 뷰어마다 다름). SVG는 편집용 원본."""
    assert (DOCS / "defense-flow.png").read_bytes()[:8] == b"\x89PNG\r\n\x1a\n"
    assert (DOCS / "defense-flow.svg").read_text(encoding="utf-8").lstrip().startswith("<svg")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    model = (DOCS / "threat-model.md").read_text(encoding="utf-8")
    assert "![LLM 요약 방어 흐름](docs/llm-security/defense-flow.png)" in readme
    assert "[threat-model.md](docs/llm-security/threat-model.md)" in readme
    section = model.split("## 2. 데이터 흐름과 신뢰 경계", 1)[1].split("## 3.", 1)[0]
    # 그림이 기존 텍스트 도식 위에 있고, 텍스트 도식은 그대로 남아 있음
    assert section.index("![LLM 요약 방어 흐름](defense-flow.png)") < section.index("```")
    assert "[외부 피드]" in section and "사실 필드" in section
    for text in (readme, model):
        assert not re.search(r"!\[[^\]]*\]\([^)]*\.svg\)", text)  # SVG를 이미지로 넣지 않음
