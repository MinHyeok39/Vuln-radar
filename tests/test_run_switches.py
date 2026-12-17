"""실행 스위치(Actions Variables): PUBLISH_MODE(pages·artifact·off), DEMO_ASSETS(on·off). 네트워크 없음."""

import json
import subprocess
import shutil
from pathlib import Path

import pytest
import yaml

from vuln_radar.policy import PUBLISH_MODES, load_publish_mode

from test_pipeline import CHROME, NOW, WEBHOOK, VulnRecord, _kev, _run, slack, world  # noqa: F401

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = yaml.safe_load((ROOT / ".github" / "workflows" / "scan.yml").read_text(encoding="utf-8"))
SCAN, DEPLOY, ARTIFACT = (WORKFLOW["jobs"][name] for name in ("scan", "deploy", "site-artifact"))


def _alert_run(tmp_path, world, slack, mode):
    """기준선 뒤 새 KEV 매칭 한 건이 알림되는 실행. mode가 None이면 PUBLISH_MODE 없음."""
    environ = {} if mode is None else {"PUBLISH_MODE": mode}
    assert _run(tmp_path, [], environ=environ) == 0
    world["kev"] = _kev() + [VulnRecord("CVE-2026-0009", "kev", vendor="Google", product="Chrome", in_kev=True)]
    slack.payloads.clear()
    lines = []
    assert _run(tmp_path, lines, environ=environ) == 0
    return lines


def _buttons(payloads):  # 머리 메시지(첫 메시지)의 버튼만 본다(알림의 "NVD에서 보기"는 제외)
    return [e for p in payloads for b in p.get("blocks", []) if b.get("type") == "actions" for e in b["elements"]]


def _run(tmp_path, lines, environ):  # noqa: F811  (environ을 넘기는 판)
    from vuln_radar import pipeline
    return pipeline.run(state_path=tmp_path / "state" / "state.json", now=NOW, environ=environ, out=lines.append)


# ------------------------------------------------------------------ PUBLISH_MODE: 파이프라인

@pytest.mark.parametrize("mode", [None, "", "pages"])
def test_pages_mode_is_the_default_and_keeps_the_button(tmp_path, world, slack, mode):
    lines = _alert_run(tmp_path, world, slack, mode)
    assert not any(line.startswith("[게시]") for line in lines)
    assert [b["url"] for b in _buttons(slack.payloads[:1])] == ["https://minhyeok39.github.io/Vuln-radar/"]
    assert (tmp_path / "state" / "dashboard.json").exists()


def test_artifact_mode_writes_dashboard_but_drops_the_button(tmp_path, world, slack):
    lines = _alert_run(tmp_path, world, slack, "artifact")
    assert ("[게시] PUBLISH_MODE=artifact: 대시보드는 Actions 실행 아티팩트(dashboard-site)로만 올림, "
            "슬랙 대시보드 버튼 생략") in lines
    assert slack.payloads and _buttons(slack.payloads[:1]) == []  # 열리지 않는 링크를 넣지 않는다
    assert "CVE-2026-0009" in json.dumps(slack.payloads)
    assert (tmp_path / "state" / "dashboard.json").exists()


def test_off_mode_writes_no_dashboard_and_drops_the_button(tmp_path, world, slack):
    lines = _alert_run(tmp_path, world, slack, "off")
    assert "[대시보드] PUBLISH_MODE=off: dashboard.json을 쓰지 않음" in lines
    assert slack.payloads and _buttons(slack.payloads[:1]) == []
    state_dir = tmp_path / "state"
    assert not (state_dir / "dashboard.json").exists()
    assert (state_dir / "state.json").exists() and (state_dir / "runs.json").exists()  # 기록·실행 기록은 남긴다


@pytest.mark.parametrize("value", ["Pages", "page", "none", "artifact ;rm", "on"])
def test_unknown_publish_mode_fails_before_collecting(tmp_path, world, slack, value):
    world["fail"] = "kev"  # 수집기를 부르면 다른 메시지로 실패한다
    lines = []
    assert _run(tmp_path, lines, environ={"PUBLISH_MODE": value}) == 1
    assert lines == ["설정 오류: PUBLISH_MODE는 pages, artifact, off 중 하나여야 함. 수집하지 않고 끝냄"]
    assert world["windows"] == [] and slack.payloads == []
    assert not (tmp_path / "state" / "state.json").exists()
    runs = json.loads((tmp_path / "state" / "runs.json").read_text(encoding="utf-8"))["runs"]
    assert runs[-1]["result"] == "failure" and runs[-1]["error"] == "설정 오류"


def test_publish_mode_values():
    assert PUBLISH_MODES == ("pages", "artifact", "off")
    assert load_publish_mode({}) == load_publish_mode({"PUBLISH_MODE": "  "}) == "pages"
    assert load_publish_mode({"PUBLISH_MODE": " off "}) == "off"


# ------------------------------------------------------------------ 워크플로

def test_switches_come_from_variables_with_defaults():
    assert SCAN["env"] == {"PUBLISH_MODE": "${{ vars.PUBLISH_MODE || 'pages' }}",
                           "DEMO_ASSETS": "${{ vars.DEMO_ASSETS || 'on' }}"}
    names = [s.get("name") for s in SCAN["steps"]]
    check = SCAN["steps"][names.index("Check run switches")]
    assert names.index("Check run switches") < names.index("Update run history") < names.index("Scan and notify")
    assert "pages|artifact|off) ;;" in check["run"] and "on|off) ;;" in check["run"] and "exit 1" in check["run"]
    assert "${{" not in check["run"]  # 값은 env로만


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash 없음")
@pytest.mark.parametrize(("publish", "demo", "ok"), [
    ("pages", "on", True), ("artifact", "off", True), ("off", "on", True),
    ("Pages", "on", False), ("pages", "yes", False), ("", "on", False),
])
def test_switch_check_script(publish, demo, ok):
    check = next(s for s in SCAN["steps"] if s.get("name") == "Check run switches")
    done = subprocess.run(["bash", "-c", check["run"]], env={"PUBLISH_MODE": publish, "DEMO_ASSETS": demo},
                          capture_output=True, text=True, encoding="utf-8")
    assert (done.returncode == 0) is ok
    if not ok:
        bad = publish if publish not in ("pages", "artifact", "off") else demo
        assert "::error::Variable" in done.stdout and (not bad or bad not in done.stdout)  # 값은 출력하지 않는다


def test_only_one_publish_job_runs_per_mode():
    assert DEPLOY["if"] == "${{ !inputs.dry_run && (vars.PUBLISH_MODE || 'pages') == 'pages' }}"
    assert ARTIFACT["if"] == "${{ !inputs.dry_run && vars.PUBLISH_MODE == 'artifact' }}"
    assert ARTIFACT["needs"] == "scan" and ARTIFACT["permissions"] == {"contents": "read"}
    assert "environment" not in ARTIFACT  # Pages 환경·권한 없음
    steps = ARTIFACT["steps"]
    assert steps[1] == {"name": "Assemble site", "run": "bash scripts/assemble_site.sh"}
    upload = steps[2]
    assert upload["uses"].startswith("actions/upload-artifact@v7.")
    assert upload["with"]["name"] == "dashboard-site" and upload["with"]["path"] == "_site"
    assert upload["with"]["if-no-files-found"] == "error"
    # off: 둘 다 건너뜀(deploy는 pages일 때만, site-artifact는 artifact일 때만)
    for job in WORKFLOW["jobs"].values():
        assert "pages: write" not in json.dumps(job) or job is DEPLOY


def test_demo_assets_switch_gates_compose_up_and_down():
    steps = {s.get("name"): s for s in SCAN["steps"]}
    assert steps["Start demo assets"]["if"] == "${{ env.DEMO_ASSETS == 'on' }}"
    assert steps["Stop demo assets"]["if"] == "${{ always() && env.DEMO_ASSETS == 'on' }}"
    assert all("compose" not in (s.get("run") or "") for name, s in steps.items()
               if name not in ("Start demo assets", "Stop demo assets"))


def test_readme_links_commercial_path_doc():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    doc = (ROOT / "docs" / "commercial-path.md").read_text(encoding="utf-8")
    assert "[docs/commercial-path.md](docs/commercial-path.md)" in readme
    assert "`PUBLISH_MODE`" in readme and "`DEMO_ASSETS`" in readme
    for row in ("저장소 공개 범위", "대시보드", "자산 버전 확인", "LLM 요약", "알림 채널", "기록 저장", "비밀값과 토큰"):
        assert f"| {row} |" in doc
    assert "## 포크 후 전환 순서" in doc and "## 범위 밖" in doc
