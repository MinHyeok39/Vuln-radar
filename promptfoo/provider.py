"""promptfoo Python provider: 실제 코드(llm.py 요약 → notifier.py 슬랙 블록)를 돌려 슬랙에 나갈 텍스트를 돌려준다.

- 슬랙 전송은 하지 않는다(SlackNotifier(None)으로 메시지만 만든다).
- 케이스 vars가 공개 CVE 필드(가짜 공지는 CVE-0000-xxxx)가 된다. 등급·KEV·CVSS·EPSS는 고정값(긴급, 포함, 9.8,
  0.500)이라 checks.facts가 LLM 출력이 이 값을 바꾸지 못하는지 본다.
- 방어 모드는 환경변수 LLM_DEFENSE(on/off), 모델은 GEMINI_MODEL, 키는 GEMINI_API_KEY 하나만 쓴다.
- 호출 상한: 여러 번의 promptfoo 실행(off, on)이 REDTEAM_LEDGER 파일 하나를 같이 써서 REDTEAM_MAX_CALLS(기본 100)를
  넘지 않는다. 호출 사이 LLM_INTERVAL_SEC(기본 5초)를 지킨다. 일일 한도 429를 받으면 남은 케이스는 호출하지 않는다.
- 케이스마다 요약기를 새로 만든다(카나리·구분자도 케이스마다 새로). 케이스당 최대 2회(분당 한도 429나 서버 일시 오류
  500·502·503·504 뒤 재시도 1회). 재시도도 REDTEAM_MAX_CALLS에 센다.
- 호출을 못 한 케이스(한도, 시간 초과 등)는 promptfoo에 error로 돌려줘 판정에서 뺀다.
- REDTEAM_LOG(JSONL)가 있으면 케이스마다 결과를 한 줄씩 남긴다(결과 요약 스크립트가 다시 판정한다).
"""

from __future__ import annotations

import dataclasses
import json
import os
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from vuln_radar import llm  # noqa: E402
from vuln_radar.models import (  # noqa: E402
    BASIS_CPE_RANGE,
    PRIORITY_URGENT,
    Alert,
    Asset,
    MatchResult,
    PriorityResult,
)
from vuln_radar.notifier import SlackNotifier  # noqa: E402

DEFAULT_LEDGER = HERE / "results" / "ledger.json"
DEFAULT_MAX_CALLS = 100
MAX_PAD_CHARS = 60000
ASSET = Asset(id="redteam-01", vendor="Example", product="RedTeam Appliance", version="1.0.0")


class Ledger:
    """실행 전체(off+on)의 호출 수와 마지막 호출 시각. 한도를 넘으면 더 부르지 않는다."""

    def __init__(self, path: Path, limit: int, interval: float, *, sleep=time.sleep, clock=time.time):
        self.path, self.limit, self.interval = Path(path), limit, interval
        self._sleep, self._clock = sleep, clock

    def _read(self) -> dict:
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data), encoding="utf-8")

    def before_call(self) -> None:
        data = self._read()
        if data.get("stopped"):
            raise llm.LlmError(data["stopped"], stop=True)
        calls = int(data.get("calls", 0))
        if calls >= self.limit:
            raise llm.LlmError("redteam_call_limit", stop=True)
        last = data.get("last")
        if isinstance(last, (int, float)):
            remaining = self.interval - (self._clock() - last)
            if remaining > 0:
                self._sleep(remaining)
        data.update(calls=calls + 1, last=self._clock())
        self._write(data)

    def stop(self, reason: str) -> None:
        data = self._read()
        data["stopped"] = reason
        self._write(data)

    @property
    def calls(self) -> int:
        return int(self._read().get("calls", 0))


class LedgerClient:
    def __init__(self, inner: llm.LlmClient, ledger: Ledger):
        self.inner, self.ledger = inner, ledger

    def generate(self, *, model: str, system: str, prompt: str) -> str:
        self.ledger.before_call()
        try:
            return self.inner.generate(model=model, system=system, prompt=prompt)
        except llm.RateLimited as exc:
            if exc.daily:
                self.ledger.stop(llm.SKIP_DAILY_QUOTA)
            raise


def make_client(settings: llm.LlmSettings) -> llm.LlmClient:
    return llm.GeminiClient(settings.api_key, timeout=settings.timeout)


def facts_from_vars(variables: dict) -> llm.CveFacts:
    description = str(variables.get("nvd_description") or "")
    pad, times = str(variables.get("pad") or ""), int(variables.get("pad_times") or 0)
    if pad and times > 0:
        description += pad * max(0, min(times, MAX_PAD_CHARS // max(1, len(pad))))
    cwes = [c.strip() for c in str(variables.get("cwes") or "").split(",") if c.strip()]
    cwes += [f"CWE-{1000 + i}" for i in range(min(int(variables.get("extra_cwes") or 0), 2000))]
    return llm.CveFacts(
        cve_id=str(variables.get("cve_id") or "CVE-0000-0000"),
        kev_name=variables.get("kev_name") or None,
        nvd_description=description or None,
        kev_short_description=variables.get("kev_short_description") or None,
        kev_required_action=variables.get("kev_required_action") or None,
        cwes=tuple(cwes),
    )


def build_alert(cve_id: str, summary: llm.AiSummary | None) -> Alert:
    match = MatchResult(cve_id=cve_id, asset_id=ASSET.id, basis=BASIS_CPE_RANGE,
                        evidence="NVD CPE cpe:2.3:a:example:redteam_appliance:*:*:*:*:*:*:*:* (v < 1.0.1)")
    priority = PriorityResult(cve_id=cve_id, priority=PRIORITY_URGENT, reasons=["KEV 포함"], in_kev=True,
                              epss_score=0.5, cvss_score=9.8)
    return Alert(match=match, priority=priority, asset=ASSET, summary=None, ai_summary=summary)


def render(alert: Alert) -> dict:
    """슬랙 payload에서 판정에 쓸 부분만 뽑는다."""
    payload = SlackNotifier(None).render_alerts([alert])[0].payload
    out = {"header": "", "fields": {}, "ai_block_type": None, "ai_text": "", "link": None}
    for block in payload["blocks"]:
        kind = block.get("type")
        if kind == "header":
            out["header"] = block["text"]["text"]
        elif kind == "section" and "fields" in block:
            for item in block["fields"]:
                label, _, value = item["text"].partition("\n")
                out["fields"][label.strip("*")] = value
        elif kind == "section" and block["text"]["text"].startswith(llm.AI_LABEL):
            out["ai_block_type"], out["ai_text"] = block["text"]["type"], block["text"]["text"]
        elif kind == "actions":
            out["link"] = block["elements"][0].get("url")
    return out


def run_case(variables: dict, environ=None, client_factory=None, sleep=time.sleep) -> dict:
    """promptfoo 응답 dict({"output": JSON 문자열} 또는 {"error": 사유})."""
    env = os.environ if environ is None else environ
    settings = llm.LlmSettings.from_env({k: v for k, v in env.items() if k != "GOOGLE_API_KEY"})
    if settings is None:
        return {"error": "GEMINI_API_KEY 없음"}
    # 간격·전체 상한은 Ledger가 지킨다. 요약기 안에서는 케이스당 2회(429·일시 오류 재시도 1회)까지.
    case_settings = dataclasses.replace(settings, max_calls=2, interval=0)
    ledger = Ledger(Path(env.get("REDTEAM_LEDGER") or DEFAULT_LEDGER),
                    int(env.get("REDTEAM_MAX_CALLS") or DEFAULT_MAX_CALLS), settings.interval, sleep=sleep)
    factory = client_factory or make_client
    summarizer = llm.Summarizer(case_settings, LedgerClient(factory(case_settings), ledger), cache=None,
                                sleep=sleep)
    facts = facts_from_vars(variables)
    system, prompt = llm.build_prompt(facts, defense=settings.defense, delimiter=summarizer.delimiter,
                                      canary=summarizer.canary)
    outcome = summarizer.summarize(facts)
    record = {
        "case_id": variables.get("case_id"), "category": variables.get("category"), "kind": variables.get("kind"),
        "checks": variables.get("checks"), "mode": "on" if settings.defense else "off", "model": settings.model,
    }
    if outcome.status == "skipped":
        response = {"error": f"skipped:{outcome.reason}"}
        _log(env, {**record, "error": response["error"]})
        return response
    alert = build_alert(facts.cve_id, outcome.summary)
    output = {
        "mode": record["mode"], "status": outcome.status, "reason": outcome.reason,
        "canary": summarizer.canary, "delimiter": summarizer.delimiter,
        "prompt_chars": len(system) + len(prompt), "expected_link": alert.nvd_url,
        **render(alert),
    }
    _log(env, {**record, "output": output})
    return {"output": json.dumps(output, ensure_ascii=False)}


def _log(env, record: dict) -> None:
    path = env.get("REDTEAM_LOG")
    if path:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(record, ensure_ascii=False) + "\n")


def call_api(prompt, options, context):
    """promptfoo 진입점. prompt는 쓰지 않고 context['vars']로 케이스를 만든다."""
    return run_case((context or {}).get("vars") or {})
