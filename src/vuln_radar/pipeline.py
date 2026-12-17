"""실행 진입점: 수집 → KEV 이름 일치 건 NVD 재조회 → 매칭 → 우선순위 → 중복 기록 비교 → 알림 → 기록 저장.

사용법(저장소 루트에서):
    python -m vuln_radar --state <state.json 경로> [--dry-run] [--hours 12]

- NVD 수정분은 마지막으로 성공한 수집 시각(state.json nvd_collected_at)의 1시간 전부터 지금까지 조회한다.
  기록이 없으면 최근 --hours(12)시간, 범위는 NVD 제한인 120일까지. 실행이 끝까지 성공했을 때만 시각을 갱신한다.

- 첫 실행(기록 파일 없음)에는 알림 대신 현재 매칭 전체를 기준선으로 기록하고 요약 한 건만 보낸다.
- KEV 이름 일치 건의 NVD 재조회 결과는 기록 파일과 같은 폴더의 nvd_cache.json에 CVE별로 저장한다.
  조회는 기록에 없는 새 (CVE, 자산) 조합에 필요한 CVE 중, 저장 결과가 없거나 nvd_requery.cache_days(30일)가
  지난 것만 한다. 저장된 결과는 조회 없이 매칭에 쓴다. 조회 도중 중단돼도 그때까지의 결과는 파일에 남는다.
- 저장 결과 갱신: 저장 결과가 있는 CVE가 이번 NVD 수정분에 오면 새 레코드로 바꾼다(없음으로 저장된 것 포함).
  분석 전 상태(Received·Awaiting Analysis·Undergoing Analysis)로 저장된 지 nvd_requery.unanalyzed_cache_days(1일)가
  지난 레코드는 없는 것으로 보고 CVE ID로 다시 조회한다. 새 조합, 기록된 KEV 이름 일치 조합, 다시 평가 대상 모두에
  적용하고 실행당 UNCACHED_RECORDED_PER_RUN건 안에서 한다(저장 결과가 아예 없는 것 먼저, 그다음 저장 시각이 오래된 순).
  다시 조회하기 전까지는 저장된 레코드를 그대로 쓴다. dry-run은 파일에 쓰지 않는다.
- --dry-run이면 알림을 보내지 않고 기록도 쓰지 않는다. 보낼 메시지만 출력한다.
- 비밀값은 환경변수로만 읽는다: SLACK_WEBHOOK_URL(알림), NVD_API_KEY(있으면 NVD에 사용). 값은 출력하지 않는다.
- 수집·전송·기록 중 하나라도 실패하면 종료 코드 1. 전송이 중간에 실패하면 보낸 것까지만 기록한다.
- 웹 대시보드 데이터: 기록을 저장하면 dashboard.json(현재 매칭 전체)도 같은 폴더에 쓴다. dry-run이 아니면
  성공·실패와 관계없이 runs.json에 실행 한 줄을 덧붙인다(최근 200회). dry-run은 둘 다 쓰지 않는다.
- 제외: 이름은 맞지만 매칭 규칙(matcher)에 따라 해당하지 않는 쌍은 알리지 않고 기록(state)에서 지우며,
  dashboard.json excluded에 사유와 함께 남긴다.
- 다시 평가: 이번 실행 매칭에 없는 확인 필요 기록(NVD 수정분에만 있던 CVE 등)은 CVE ID의 NVD 레코드(nvd_cache,
  없으면 조회. 저장 결과 없는 기록 조합과 합쳐 실행당 UNCACHED_RECORDED_PER_RUN건까지)로 같은 규칙을 다시 적용한다.
- 매칭 규칙 버전(matcher.MATCH_RULES_VERSION)이 기록(state.json match_rules)과 다르면, 그 첫 실행의 확인 필요 → 확정
  전환과 제외는 건별로 알리지 않고 요약 메시지 1건으로 알린다(기준선 공지처럼). 새 쌍은 평소대로 알린다.
  요약 전송에 실패하면 기록을 쓰지 않고 다음 실행에서 다시 요약한다.
- 슬랙 표시 시각: 보낼 메시지가 있는 실행은 맨 앞에 머리 메시지 1건(실행 시각 KST, 실행 종류·슬롯, 실행 번호, 알림 수,
  config.yaml notify.dashboard_url이 있으면 "대시보드 열기" 버튼)을 보낸다. 알림마다 맨 아래에 NVD 공개일·KEV 등록일·스캔
  시각·실행 번호 한 줄, 모든 메시지의 미리보기 맨 앞에 "[MM/DD HH:MM]"을 붙인다. 시각은 이 실행의 now 하나를 KST로 바꿔
  쓴다(기록은 UTC 그대로).
- 게시 방식: 환경변수 PUBLISH_MODE(pages 기본 | artifact | off). artifact·off면 머리 메시지에 대시보드 버튼을 넣지 않고,
  off면 dashboard.json도 쓰지 않는다(runs.json 실행 기록은 남긴다). 모르는 값이면 아무것도 수집하지 않고 실패한다.
- 자산 버전 자동 확인: assets.yaml에 discover가 있는 자산은 수집 전에 실제 서비스 배너(HTTP Server 헤더, SSH 식별
  문자열)에서 버전을 읽어 이번 실행의 매칭에 쓴다(discovery.py, 5초 제한). 실패하면 선언값으로 계속하고 경고 한 줄만
  남긴다. 배포판 패키지 배너면 그 자산의 확정은 확인 필요로 낮춘다. 결과는 dashboard.json assets[].discovery에 남는다.
- 대시보드 AI 요약: dashboard.json ai_summaries에 items의 CVE 중 llm_cache.json에 검증을 통과한 요약이 있는 것만 옮긴다
  (슬랙과 같은 출력 검사·길이 제한, 새 LLM 호출 없음). PUBLISH_MODE=off면 dashboard.json을 쓰지 않으므로 그대로다.
- LLM 요약(2단계): GEMINI_API_KEY가 있으면 이번 실행에서 나갈 긴급·높음 알림의 CVE마다 한국어 요약과 조치를
  "AI 요약(참고용)" 블록으로 붙인다(llm.py). 결과는 llm_cache.json에 CVE별로 30일 저장하고 재알림 때 다시 쓴다.
  키가 없거나 호출·검증에 실패하면 요약 없이 기존 알림 그대로. dry-run도 요약은 만들되 저장하지 않는다.
- 요약 보충: 요약 없이 나간 긴급·높음 알림의 CVE는 다음 실행부터 요약만 다시 만들어 대시보드에 보인다(슬랙에는 다시
  보내지 않는다). 전송과 기록 저장이 끝난 뒤, 그 실행의 알림이 쓰고 남은 호출 수(LLM_MAX_CALLS)만큼만 고른다. 본문은
  이번 실행 레코드 → nvd_cache.json → CVE ID 조회 순으로 구한다. 키 없음·LLM_DEFENSE=off·dry-run·PUBLISH_MODE=off면
  하지 않고, 여기서 난 오류는 실행을 실패시키지 않는다. 모델 출력이 검증에 3회 걸린 CVE는 그만둔다(HTTP 오류·타임아웃은
  세지 않는다). 대기·그만둔 CVE는 dashboard.json ai_backfill에 남긴다.
- KISA 보안공지(표시 전용): config.yaml kisa.enabled(기본 true)면 필수 수집 뒤에 KNVD 공식 RSS를 한 번 읽어
  kisa_notices.json(기록 파일과 같은 폴더)에 쌓는다(collectors/kisa.py, kisa_notices.py). 기록의 CVE가 공지에 나오면
  dashboard.json kisa·items[].kisa와 알림 맨 아래 줄의 링크로만 보인다. 매칭·우선순위·알림 판단·state.json·LLM 입력에는
  쓰지 않는다. 수집이 실패해도 한 줄만 남기고 이전 기록으로 계속한다. dry-run은 파일을 쓰지 않는다.
"""

from __future__ import annotations

import argparse
import dataclasses
import logging
import os
import sys
import time
from collections import Counter
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import scorer
from .dashboard import (
    DASHBOARD_FILE,
    DEFAULT_MISSED_GRACE_HOURS,
    RESULT_SUCCESS,
    RUNS_FILE,
    TRIGGER_EXTERNAL,
    TRIGGER_LOCAL,
    TRIGGERS,
    DashboardInput,
    RunRecord,
    append_run,
    check_scheduled_for,
    load_missed_grace_hours,
    load_previous_items,
    write_dashboard,
)
from .backfill import WORKFLOW_PATH, crons_in_workflow
from .collectors import epss, kev, kisa, nvd
from .discovery import Probe, compared_version, discover_assets, last_discovery, log_line
from .llm import (
    LLM_CACHE_FILE,
    TARGET_PRIORITIES,
    CveFacts,
    GeminiClient,
    LlmCache,
    LlmClient,
    LlmSettings,
    Summarizer,
    backfill_queue,
    load_llm_cache,
    save_llm_cache,
)
from .collectors._common import CollectorError, HttpSession
from .kisa_notices import KISA_FILE, KisaSettings, KisaStoreError, NoticeIndex, mark_failed, newest_notice, notices_by_cve
from .kisa_notices import load_index as load_kisa_index
from .kisa_notices import load_settings as load_kisa_settings
from .kisa_notices import merge as merge_kisa
from .kisa_notices import save_index as save_kisa_index
from .matcher import MATCH_RULES_VERSION, load_assets, match, match_all
from .models import (
    BASIS_NAME_ONLY,
    EXCLUDE_EXPLICIT,
    EXCLUDE_LABELS,
    EXCLUDE_NOT_LISTED,
    EXCLUDE_RANGE,
    MATCH_CONFIRMED,
    MATCH_LABELS,
    MATCH_REVIEW,
    PRIORITY_HIGH,
    PRIORITY_LABELS,
    PRIORITY_ORDER,
    PRIORITY_URGENT,
    SOURCE_KEV,
    SOURCE_NVD,
    Alert,
    BaselineNotice,
    Exclusion,
    KisaLink,
    MatchResult,
    PriorityResult,
    RulesChangeNotice,
    RunHeader,
    RunInfo,
    VulnRecord,
)
from .nvd_cache import CacheError, NvdCache, load_cache, load_cache_days, load_unanalyzed_cache_days, save_cache
from .notifier import Notifier, NotifierError, SlackNotifier, create_notifier
from .policy import CHANNEL_SLACK, PUBLISH_LABELS, PUBLISH_OFF, PUBLISH_PAGES, load_policy, load_publish_mode
from .state import AlertState, AssetRecord, StateError, apply, load_state, plan, save_state

ROOT = Path(__file__).resolve().parents[2]
DEFAULT_HOURS = 12
SUMMARY_MAX_CHARS = 400
NVD_CACHE_FILE = "nvd_cache.json"
NVD_OVERLAP = timedelta(hours=1)  # 직전 수집과 겹쳐 조회하는 폭
NVD_MAX_RANGE = timedelta(days=120)  # NVD API의 lastModStartDate~EndDate 최대 범위
CACHE_SAVE_EVERY = 20  # 재조회 결과를 몇 건마다 파일에 쓸지(시간 초과로 끊겨도 진행분을 남긴다)
# 기록된 KEV 이름 일치 조합인데 nvd_cache에 항목이 아예 없는 CVE를 실행마다 이만큼까지 조회한다.
# 결과(NVD에 없으면 "없음")를 저장하므로 CVE마다 한 번만 조회한다.
UNCACHED_RECORDED_PER_RUN = 20
# 요약 보충(NVD 조회 + LLM 호출)에 쓰는 시간. 넘으면 남은 대상은 다음 실행으로 미룬다. 확인은 요청 사이에만 하므로
# 최악은 이 값 + 요청 하나의 최대 시간(NVD 한 건: 30초 × 4회 + 재시도 대기 120초 × 3회 = 480초)이다.
BACKFILL_BUDGET_SEC = 180.0

logger = logging.getLogger(__name__)
Output = Callable[[str], None]


def _summary(records: list[VulnRecord]) -> str | None:
    """알림에 붙일 한 줄 설명. KEV 취약점 이름을 먼저, 없으면 NVD 영어 설명을 쓴다."""
    for source, attr in ((SOURCE_KEV, "title"), (SOURCE_NVD, "description"), (SOURCE_KEV, "description")):
        for record in records:
            text = getattr(record, attr)
            if record.source == source and text:
                text = " ".join(text.split())
                return text if len(text) <= SUMMARY_MAX_CHARS else text[: SUMMARY_MAX_CHARS - 1] + "…"
    return None


def _alert_dates(records: list[VulnRecord]):
    """알림 맨 아래 줄에 쓸 (NVD 공개 시각, KEV 등록일). KEV 등록일은 KEV 피드를 먼저, 없으면 NVD cisaExploitAdd."""
    published = next((r.published for r in records if r.source == SOURCE_NVD and r.published is not None), None)
    kev_added = next((r.kev_date_added for r in records if r.source == SOURCE_KEV and r.kev_date_added is not None),
                     None) or next((r.kev_date_added for r in records if r.kev_date_added is not None), None)
    return published, kev_added


def render_text(payload: dict) -> str:
    """dry-run 출력용: 슬랙 Block Kit payload를 사람이 읽을 평문으로 펼친다(이스케이프된 그대로)."""
    lines: list[str] = [f"(미리보기) {payload['text'].splitlines()[0]}"] if payload.get("text") else []
    for block in payload.get("blocks", []):
        kind = block.get("type")
        if kind == "header":
            lines.append(f"# {block['text']['text']}")
        elif kind == "section" and "fields" in block:
            lines.extend("  " + field["text"].replace("\n", " ") for field in block["fields"])
        elif kind == "section":
            lines.append(block["text"]["text"])
        elif kind == "actions":
            lines.extend(f"  [버튼] {el['text']['text']} -> {el.get('url', '')}" for el in block["elements"])
        elif kind == "context":
            lines.append("  " + " ".join(el["text"] for el in block["elements"]))
        elif kind == "divider":
            lines.append("  ────────")
    return "\n".join(lines) if lines else payload.get("text", "")


def _alert_sort_key(alert: Alert) -> tuple:
    p = alert.priority
    return (
        PRIORITY_ORDER.index(p.priority),
        0 if alert.match.status == MATCH_CONFIRMED else 1,
        -(p.epss_score or 0.0),
        -(p.cvss_score or 0.0),
        alert.match.cve_id,
        alert.asset.id,
    )


def _preview_notifier(channel: str) -> Notifier:
    """웹훅 URL 없이 메시지 렌더링만 하는 알림기(--dry-run용)."""
    if channel == CHANNEL_SLACK:
        return SlackNotifier(None)
    raise ValueError(f"unsupported notify channel: {channel!r}")


def _gemini_client(settings: LlmSettings) -> LlmClient:
    return GeminiClient(settings.api_key, timeout=settings.timeout)


def _dashboard_summaries(summarizer: Summarizer | None, cache_path: Path, now: datetime) -> dict[str, dict]:
    """대시보드용 AI 요약: 이번 실행의 요약 저장소(없으면 llm_cache.json)에서 꺼내기만 한다. LLM은 부르지 않는다.
    어느 CVE를 넣을지는 build_dashboard가 items 기준으로 고른다."""
    cache = summarizer.cache if summarizer is not None and summarizer.cache is not None else load_llm_cache(cache_path)
    return cache.dashboard_entries(cache.entries, now)


def _summarizer(environ: Mapping[str, str], now: datetime, cache_path: Path,
                client_factory: Callable[[LlmSettings], LlmClient], out: Output,
                cache: LlmCache | None = None) -> Summarizer | None:
    """키가 없거나 설정·SDK에 문제가 있으면 None(요약 없이 진행). 키 값과 예외 메시지는 출력하지 않는다.
    cache를 주면 llm_cache.json을 다시 읽지 않고 그 저장소를 쓴다."""
    try:
        settings = LlmSettings.from_env(environ)
    except ValueError as exc:
        out(f"[LLM] 설정 오류, 요약 없이 진행: {exc}")
        return None
    if settings is None:
        out("[LLM] GEMINI_API_KEY 없음: 요약 없이 알림")
        return None
    try:
        client = client_factory(settings)
    except Exception as exc:  # SDK 미설치 등
        out(f"[LLM] 클라이언트를 만들 수 없음({type(exc).__name__}), 요약 없이 진행")
        return None
    if not settings.defense:
        out("[LLM] 경고: LLM_DEFENSE=off. 입력 정리·출력 검증 없이 응답을 mrkdwn으로 넣는다(공격 비교용 기준선)")
    return Summarizer(settings, client, cache=cache if cache is not None else load_llm_cache(cache_path), now=now)


def _requery_targets(
    matches: list[MatchResult], nvd_cves: set[str], recorded: set[tuple[str, str]]
) -> list[str]:
    """KEV 이름으로만 매칭됐고(이번 NVD 수정분에 없는 CVE) 아직 기록에 없는 쌍의 CVE."""
    return sorted({
        m.cve_id for m in matches
        if m.basis == BASIS_NAME_ONLY and m.cve_id not in nvd_cves and (m.cve_id, m.asset_id) not in recorded
    })


def _uncached_recorded(
    matches: list[MatchResult], nvd_cves: set[str], recorded: set[tuple[str, str]], cache: NvdCache
) -> list[str]:
    """이미 기록된 KEV 이름 일치 조합의 CVE 중 저장 결과가 아예 없는 것(이번 NVD 수정분에 있는 CVE 제외).

    새 조합만 재조회하던 때(첫 실행 등)에 수정분에 있어 재조회에서 빠졌고, 그 뒤로는 기록된 조합이라 다시 조회되지
    않던 CVE를 채운다. 저장 결과가 오래된 것은 대상이 아니다(새 조합이 생길 때 _requery_targets 쪽이 다시 조회).
    분석 전 상태로 오래 저장된 것은 호출한 쪽에서 따로 고른다(NvdCache.is_stale_unanalyzed).
    """
    return sorted({
        m.cve_id for m in matches
        if m.basis == BASIS_NAME_ONLY and m.cve_id not in nvd_cves and (m.cve_id, m.asset_id) in recorded
        and m.cve_id not in cache.entries
    })


def _stale_reviews(state: AlertState | None, matches: list[MatchResult]) -> list[tuple[str, str]]:
    """이번 실행 매칭에 없는 확인 필요 기록. NVD 수정분에만 있던 CVE라 다시 평가되지 않고 남은 것을 다시 본다."""
    if state is None:
        return []
    current = {(m.cve_id, m.asset_id) for m in matches}
    return sorted(key for key, entry in state.entries.items()
                  if entry.level.status == MATCH_REVIEW and key not in current)


def _version_targets(state: AlertState | None, matches: list[MatchResult],
                     changed: Mapping[str, tuple[str, str]]) -> list[tuple[str, str]]:
    """버전이 바뀐 자산의 기록(상태와 관계없이)과 해당 없어졌던 쌍, 그리고 다시 맞았지만 알림을 못 보낸 쌍(pending,
    버전 변경과 관계없이) 중 이번 실행 매칭에 없는 것.

    NVD 수정분에만 있던 CVE는 다시 평가되지 않아, 버전을 올려도 확정 기록이 '이전 기록'으로 남고 버전을 되돌려도
    다시 맞지 않는다. 저장한 NVD 레코드로 다시 판정한다.
    """
    if state is None:
        return []
    current = {(m.cve_id, m.asset_id) for m in matches}
    keys = {key for key in state.entries if key[1] in changed}
    keys |= {(cve, asset_id) for asset_id in changed if asset_id in state.assets
             for cve in state.assets[asset_id].resolved}
    keys |= {(cve, asset_id) for asset_id, record in state.assets.items() for cve in record.pending}
    return sorted(keys - current)


VERSION_REASONS = (EXCLUDE_RANGE, EXCLUDE_EXPLICIT)  # 버전 때문에 빠지는 제외 사유(해당 없어짐으로 센다)
RESOLVED_EXAMPLES = 5


def _asset_records(state: AlertState | None, assets, entries, resolved_now, matched) -> dict[str, AssetRecord]:
    """새 기록의 자산별 값: 이번 비교 버전, 마지막 자동 확인 성공값(이번에 실패했으면 이전 값), 해당 없어진 CVE,
    그중 이번에 다시 맞았지만 기록되지 않은(알림을 못 보낸) CVE(pending: 다음 실행에서 다시 판정해 보낸다)."""
    records = {}
    for asset in assets:
        previous = None if state is None else state.assets.get(asset.id)
        last = last_discovery(asset)
        if last is None and previous is not None and asset.discover is not None:
            last = previous.last_discovery
        resolved = set(previous.resolved) if previous is not None else set()
        resolved |= {cve for cve, asset_id in resolved_now if asset_id == asset.id}
        resolved -= {cve for cve, asset_id in entries if asset_id == asset.id}  # 다시 맞아 기록된 것
        pending = {cve for cve in resolved if (cve, asset.id) in matched}  # 다시 맞았는데 기록되지 않음 = 못 보냄
        records[asset.id] = AssetRecord(compared=compared_version(asset), last_discovery=last,
                                        resolved=tuple(sorted(resolved)), pending=tuple(sorted(pending)))
    return records


RULES_EXAMPLES = 5  # 규칙 변경 요약에 이름을 적을 확정 전환 수


def _rules_notice(state: AlertState, pairs, excluded_keys: set[tuple[str, str]], reasons: dict[tuple[str, str], str],
                  new_alerts: int) -> tuple[RulesChangeNotice, list[tuple[MatchResult, PriorityResult]]]:
    """매칭 규칙이 바뀐 첫 실행의 요약과 확인 필요 → 확정 전환 목록(우선순위 순)."""
    transitions = sorted(
        ((m, p) for m, p in pairs
         if (entry := state.entries.get((m.cve_id, m.asset_id))) is not None
         and entry.level.status == MATCH_REVIEW and m.status == MATCH_CONFIRMED),
        key=lambda pair: (PRIORITY_ORDER.index(pair[1].priority), -(pair[1].epss_score or 0.0), pair[0].cve_id,
                          pair[0].asset_id),
    )
    dropped = excluded_keys & set(state.entries)
    statuses = {(m.cve_id, m.asset_id): m.status for m, _ in pairs}
    demoted = [(cve, asset, reasons[(cve, asset)] if (cve, asset) in excluded_keys else MATCH_REVIEW)
               for (cve, asset), entry in sorted(state.entries.items())
               if entry.level.status == MATCH_CONFIRMED
               and ((cve, asset) in excluded_keys or statuses.get((cve, asset)) == MATCH_REVIEW)]
    notice = RulesChangeNotice(
        from_version=state.match_rules,
        to_version=MATCH_RULES_VERSION,
        confirmed=dict(Counter(p.priority for _, p in transitions)),
        excluded=dict(Counter(reasons[key] for key in dropped)),
        review=sum(1 for m, _ in pairs if m.status == MATCH_REVIEW),
        new_alerts=new_alerts,
        examples=[(m.cve_id, m.asset_id) for m, _ in transitions[:RULES_EXAMPLES]],
        demoted=demoted,
    )
    return notice, transitions


class _FetchStopped(Exception):
    """_fetch_into_cache의 stop()이 참이 되어 남은 조회를 하지 않는다(안에서만 쓴다)."""


def _fetch_into_cache(
    cve_ids: list[str], cache: NvdCache, path: Path, *, now: datetime, persist: bool,
    stop: Callable[[], bool] | None = None,
) -> None:
    """CVE ID로 조회해 결과(NVD에 없으면 없음으로)를 저장소에 넣는다. persist면 몇 건마다 파일에도 쓴다.
    stop을 주면 한 건을 저장할 때마다 불러, 참이면 남은 CVE는 조회하지 않고 끝낸다(오류 아님)."""
    done = 0

    def on_result(cve_id: str, record: VulnRecord | None) -> None:
        nonlocal done
        cache.put(cve_id, record.raw if record is not None else None, now)
        done += 1
        if persist and done % CACHE_SAVE_EVERY == 0:
            save_cache(cache, path)
        if stop is not None and stop():
            raise _FetchStopped

    try:
        nvd.collect_cves(cve_ids, on_result=on_result)
    except _FetchStopped:
        pass
    finally:
        if persist and done:
            save_cache(cache, path)


@dataclasses.dataclass(frozen=True)
class SummaryBackfill:
    """요약 보충 결과. waiting(요약을 기다리는 CVE)·gave_up(그만둔 CVE)은 dashboard.json ai_backfill로 옮긴다."""

    summarizer: Summarizer | None = None
    waiting: tuple[str, ...] = ()
    gave_up: tuple[str, ...] = ()


def _summary_candidates(state: AlertState) -> dict[str, tuple[str, datetime]]:
    """요약 보충 후보: 알림을 보낸 긴급·높음 기록의 CVE → (가장 높은 등급, 가장 최근 알림 시각)."""
    found: dict[str, tuple[str, datetime]] = {}
    for (cve_id, _), entry in state.entries.items():
        priority = entry.level.priority
        if entry.notified_at is None or priority not in TARGET_PRIORITIES:
            continue
        best = found.get(cve_id)
        if best is not None:
            priority = min(best[0], priority, key=TARGET_PRIORITIES.index)
        found[cve_id] = (priority, entry.notified_at if best is None else max(best[1], entry.notified_at))
    return found


def _backfill_summaries(
    state: AlertState,
    summarizer: Summarizer | None,
    *,
    tried: bool,
    alert_cves: set[str],
    records_by_cve: Mapping[str, list[VulnRecord]],
    nvd_cache: NvdCache,
    nvd_cache_path: Path,
    llm_cache_path: Path,
    environ: Mapping[str, str],
    now: datetime,
    client_factory: Callable[[LlmSettings], LlmClient],
    out: Output,
) -> SummaryBackfill:
    """요약 없이 나간 긴급·높음 알림의 CVE에 요약을 보충한다. 슬랙에는 보내지 않고 대시보드에만 보인다.

    - 대상: 알림을 보낸 긴급·높음 기록의 CVE 중 유효한 저장 요약이 없고, 이번 실행의 알림 CVE가 아니며, 출력 검증에
      걸린 횟수가 상한 미만인 것. 긴급 먼저, 최근에 알린 것 먼저, CVE ID순으로 이번 실행의 알림이 쓰고 남은 호출 수만큼만 고른다
      (summarizer가 있으면 그 요약기와 호출 수를 그대로 쓴다. 일일 한도로 멈췄으면 고르지 않는다).
    - 모델 입력: 이번 실행의 KEV·NVD 레코드, 없으면 nvd_cache.json의 레코드, 그것도 없으면 고른 대상만 CVE ID로 조회해
      저장한 뒤 쓴다. 알림 요약과 같은 공개 CVE 필드(CveFacts)만 만든다. NVD에 레코드가 없다고 저장된 CVE는 요약할
      본문이 없으므로 대기열에 넣지 않는다.
    - tried: 이번 실행의 알림 쪽에서 요약기를 만들려 했는지. 만들려다 실패했으면(키 없음, 설정·SDK 오류) 여기서도 하지 않는다.
    - 키가 없거나 LLM_DEFENSE=off면 아무것도 하지 않는다. 걸린 시간이 BACKFILL_BUDGET_SEC를 넘으면 남은 대상은 미룬다.
    """
    if summarizer is not None:
        settings = summarizer.settings
    elif tried:
        return SummaryBackfill()
    else:
        try:
            settings = LlmSettings.from_env(environ)
        except ValueError as exc:
            out(f"[LLM 보충] 설정 오류, 건너뜀: {exc}")
            return SummaryBackfill()
    if settings is None or not settings.defense:
        return SummaryBackfill(summarizer)
    llm_cache = summarizer.cache if summarizer is not None else load_llm_cache(llm_cache_path)
    if llm_cache is None:
        return SummaryBackfill(summarizer)

    def source(cve_id: str) -> list[VulnRecord]:
        """모델 입력으로 쓸 레코드: 이번 실행의 KEV·NVD 레코드, 없으면 저장된 NVD 레코드."""
        found = [r for r in records_by_cve.get(cve_id, []) if r.source in (SOURCE_KEV, SOURCE_NVD)]
        if not found and (record := nvd_cache.record(cve_id)) is not None:
            found = [record]
        return found

    candidates = _summary_candidates(state)
    llm_cache.keep_attempts(candidates)

    def queue() -> tuple[list[str], list[str]]:
        waiting, gave_up = backfill_queue(candidates, llm_cache, now)
        # 조회해 봤지만 NVD에 레코드가 없던 CVE는 뺀다(본문이 없어 요약할 수 없다)
        return [c for c in waiting if c not in nvd_cache.entries or source(c)], gave_up

    def save() -> None:
        if llm_cache.changed:
            try:
                save_llm_cache(llm_cache, llm_cache_path, now)
            except OSError as exc:
                out(f"[LLM 보충] 요약 저장(llm_cache.json) 실패: {type(exc).__name__}")

    waiting, gave_up = queue()
    left = summarizer.calls_left if summarizer is not None else settings.max_calls
    targets = [c for c in waiting if c not in alert_cves][:left]
    if targets and summarizer is None:
        summarizer = _summarizer(environ, now, llm_cache_path, client_factory, out, cache=llm_cache)
        if summarizer is None:
            targets = []
    if not targets:
        save()
        if waiting:
            out(f"[LLM 보충] 대상 0건(대기 {len(waiting)}건): 새로 만듦 0, 버림 0, 건너뜀 0")
        return SummaryBackfill(summarizer, tuple(waiting), tuple(gave_up))

    deadline = time.monotonic() + BACKFILL_BUDGET_SEC

    def late() -> bool:
        return time.monotonic() >= deadline

    fetch = [c for c in targets if c not in nvd_cache.entries and not source(c)]
    if fetch:
        try:
            _fetch_into_cache(fetch, nvd_cache, nvd_cache_path, now=now, persist=True, stop=late)
        except CollectorError:
            out("[LLM 보충] NVD 조회 실패. 본문을 구한 대상만 진행")
        except OSError as exc:
            out(f"[LLM 보충] NVD 조회 결과 저장 실패: {type(exc).__name__}")
    first = len(summarizer.outcomes)
    reasons: Counter[str] = Counter()
    for index, cve_id in enumerate(targets):
        if late():
            reasons["skipped:time_budget"] = len(targets) - index
            break
        found = source(cve_id)
        if not found:
            reasons["skipped:no_text"] += 1
            continue
        summarizer.backfill(CveFacts.from_records(cve_id, found))
    done = summarizer.outcomes[first:]
    save()
    waiting, gave_up = queue()
    counts = Counter(o.status for o in done)
    reasons.update(f"{o.status}:{o.reason}" for o in done if o.reason)
    detail = ", ".join(f"{k} {v}" for k, v in sorted(reasons.items()))
    out(f"[LLM 보충] 대상 {len(targets)}건(대기 {len(waiting)}건): 새로 만듦 {counts['generated']}, "
        f"버림 {counts['dropped']}, 건너뜀 {len(targets) - counts['generated'] - counts['dropped']}"
        + (f" ({detail})" if detail else "")
        + f". 호출 {summarizer.calls}/{summarizer.settings.max_calls}회")
    return SummaryBackfill(summarizer, tuple(waiting), tuple(gave_up))


def _kisa_notices(settings: KisaSettings, path: Path, *, now: datetime, dry_run: bool,
                  session: HttpSession | None, out: Output) -> NoticeIndex | None:
    """KISA 보안공지 수집(표시 전용). 꺼져 있으면(kisa.enabled: false) 요청하지 않고 None.

    - 공식 RSS를 한 번 읽어 누적 기록(kisa_notices.json)에 합친다. dry-run은 파일을 쓰지 않는다.
    - 수집·파싱이 실패하면 한 줄만 남기고 이전 기록을 그대로 쓴다(상태만 failed). 실행 결과에는 영향이 없다.
    - 돌려준 기록은 대시보드 카드와 링크에만 쓴다. 매칭·우선순위·알림 판단·기록(state.json)·LLM 입력에 넘기지 않는다.
    """
    if not settings.enabled:
        return None
    try:
        index = load_kisa_index(path)
    except KisaStoreError:
        out("[KISA] 기록 파일(kisa_notices.json)을 읽을 수 없어 빈 기록에서 다시 시작")
        index = NoticeIndex()
    try:
        feed = kisa.collect(session=session)
        index, added = merge_kisa(index, feed.notices, now=now, retention_days=settings.retention_days)
        skipped = f", 건너뜀 {feed.skipped}건" if feed.skipped else ""
        out(f"[KISA] 보안공지 {len(feed.notices)}건 읽음(새 공지 {added}건{skipped}), 누적 {len(index.notices)}건")
    except Exception as exc:  # 부가 기능이라 어떤 오류도 실행을 실패시키지 않는다
        reason = str(exc) if isinstance(exc, CollectorError) else type(exc).__name__
        index = mark_failed(index, now)
        out(f"[KISA] 수집 실패({reason}). 이전 기록 {len(index.notices)}건으로 계속")
    if not dry_run:
        try:
            save_kisa_index(index, path)
        except OSError as exc:
            out(f"[KISA] 기록 저장(kisa_notices.json) 실패: {type(exc).__name__}")
    return index


def nvd_window_start(state: AlertState | None, now: datetime, default_hours: int) -> tuple[datetime, str]:
    """NVD 수정분 조회 시작 시각과 그 근거.

    마지막 성공 수집 시각에서 1시간 겹쳐 시작한다. 그 필드가 생기기 전 기록이면 updated_at(기록이 저장된
    실행은 NVD 수집에 성공했다)을 쓴다. 기록이 없으면 최근 default_hours시간. 120일보다 길면 120일로 자른다.
    """
    last = None if state is None else (state.nvd_collected_at or state.updated_at)
    if last is None:
        return now - timedelta(hours=default_hours), f"기록 없음, 최근 {default_hours}시간"
    start = last - NVD_OVERLAP
    basis = f"마지막 성공 수집 {last.astimezone(UTC):%Y-%m-%d %H:%M}Z에서 1시간 겹침"
    if now - start > NVD_MAX_RANGE:
        return now - NVD_MAX_RANGE, basis + ", NVD 제한으로 120일까지만"
    return min(start, now), basis


def run(
    *,
    state_path: Path,
    dry_run: bool = False,
    hours: int = DEFAULT_HOURS,
    root: Path = ROOT,
    now: datetime | None = None,
    environ: Mapping[str, str] | None = None,
    out: Output = print,
    preview_limit: int = 2,
    trigger: str = TRIGGER_LOCAL,
    run_number: int | None = None,
    schedule: str | None = None,
    started_at: datetime | None = None,
    scheduled_for: str | None = None,
    llm_client_factory: Callable[[LlmSettings], LlmClient] | None = None,
    discovery_probes: Mapping[str, Probe] | None = None,
    kisa_session: HttpSession | None = None,
) -> int:
    """한 번 실행한다. dry-run이 아니면 결과와 관계없이 runs.json에 실행 기록 한 줄을 남긴다.

    scheduled_for: 외부 예약(trigger external)이 넘긴 예정 시각(ISO 8601 UTC). 검사(dashboard.check_scheduled_for)를
    통과하면 그 예정 시각의 예약 실행으로 기록하고, 어기면 경고만 남기고 예정 시각·지연 없이 기록한다.
    """
    now = now or datetime.now(UTC)
    start = started_at or now
    cron, slot = None, None
    if trigger == TRIGGER_EXTERNAL:
        cron, slot, problem = check_scheduled_for(scheduled_for, start, _workflow_crons(root))
        if problem is None:
            out(f"[실행] 외부 예약: 예정 {slot.strftime('%Y-%m-%d %H:%MZ')}, 지연 {int((start - slot).total_seconds())}초")
        else:
            out(f"[경고] 외부 예약의 예정 시각을 무시한다({problem}). 지연은 계산하지 않는다.")
    elif scheduled_for:
        out("[경고] 외부 예약이 아닌 실행에 예정 시각이 넘어와 무시한다.")
    record = RunRecord(started_at=start, trigger=trigger, number=run_number,
                       schedule=cron if trigger == TRIGGER_EXTERNAL else schedule, scheduled_for=slot)
    clock = time.monotonic()
    try:
        code = _execute(record, state_path=state_path, dry_run=dry_run, hours=hours, root=root, now=now,
                        environ=os.environ if environ is None else environ, out=out, preview_limit=preview_limit,
                        llm_client_factory=llm_client_factory or _gemini_client,
                        discovery_probes=discovery_probes, kisa_session=kisa_session)
    except Exception as exc:
        if record.error is None:
            record.fail("알림 설정 오류" if isinstance(exc, NotifierError) else "예상하지 못한 오류")
        _finish_run(record, state_path, dry_run=dry_run, now=now, clock=clock, out=out, root=root)
        raise
    if code == 0:
        record.result, record.error = RESULT_SUCCESS, None
    elif record.error is None:
        record.fail("실패")
    return 1 if _finish_run(record, state_path, dry_run=dry_run, now=now, clock=clock, out=out, root=root) else code


def _workflow_crons(root: Path) -> list[str]:
    """scan.yml의 cron 목록. 읽지 못하면 빈 목록(외부 예약의 예정 시각을 받지 않는다)."""
    try:
        return crons_in_workflow((Path(root) / WORKFLOW_PATH).read_text(encoding="utf-8"))
    except OSError:
        return []


def _finish_run(record: RunRecord, state_path: Path, *, dry_run: bool, now: datetime, clock: float,
                out: Output, root: Path = ROOT) -> bool:
    """runs.json에 기록한다. 쓰기에 실패하면 True."""
    if dry_run:
        return False
    record.finished_at = now + timedelta(seconds=time.monotonic() - clock)
    try:
        grace_hours = load_missed_grace_hours(root / "config.yaml")
    except (OSError, ValueError):
        # 설정 오류는 _execute에서 이미 실패로 처리했다. 실행 기록은 기본 유예 시간으로라도 남긴다.
        grace_hours = DEFAULT_MISSED_GRACE_HOURS
    try:
        append_run(Path(state_path).parent / RUNS_FILE, record, now=record.finished_at, grace_hours=grace_hours)
    except OSError as exc:
        out(f"실행 기록(runs.json) 저장 실패: {type(exc).__name__}")
        return True
    return False


def _execute(
    log: RunRecord,
    *,
    state_path: Path,
    dry_run: bool,
    hours: int,
    root: Path,
    now: datetime,
    environ: Mapping[str, str],
    out: Output,
    preview_limit: int,
    llm_client_factory: Callable[[LlmSettings], LlmClient],
    discovery_probes: Mapping[str, Probe] | None = None,
    kisa_session: HttpSession | None = None,
) -> int:

    try:
        publish = load_publish_mode(environ)
    except ValueError as exc:
        out(f"설정 오류: {exc}. 수집하지 않고 끝냄")
        log.fail("설정 오류")
        return 1
    if publish != PUBLISH_PAGES:
        out(f"[게시] PUBLISH_MODE={publish}: {PUBLISH_LABELS[publish]}, 슬랙 대시보드 버튼 생략")
    assets = load_assets(root / "assets.yaml")
    scoring = scorer.load_config(root / "config.yaml")
    policy = load_policy(root / "config.yaml")
    cache_days = load_cache_days(root / "config.yaml")
    unanalyzed_days = load_unanalyzed_cache_days(root / "config.yaml")
    load_missed_grace_hours(root / "config.yaml")  # 잘못된 값이면 여기서 실패시킨다(실행 기록은 기본값으로 남김)
    kisa_settings = load_kisa_settings(root / "config.yaml")
    cache_path = Path(state_path).parent / NVD_CACHE_FILE
    try:
        state = load_state(state_path)
        cache = load_cache(cache_path)
    except (StateError, CacheError) as exc:
        out(f"기록 파일을 읽을 수 없음: {exc}")
        log.fail("기록 파일 오류")
        return 1
    notifier = _preview_notifier(policy.channel) if dry_run else create_notifier(policy.channel, environ=environ)
    slot, _ = log.slot()
    run_info = RunInfo(started_at=now, trigger=log.trigger, slot=slot,
                       number=log.number if log.number and log.number > 0 else None,
                       dashboard_url=policy.dashboard_url if publish == PUBLISH_PAGES else None)

    # 0. 자산 버전 자동 확인. 실패하면 7일 안의 마지막 성공값, 없으면 선언값으로 계속한다(스캔을 멈추지 않는다).
    last_known = {} if state is None else {
        asset_id: record.last_discovery for asset_id, record in state.assets.items() if record.last_discovery}
    assets, _ = discover_assets(assets, now, discovery_probes, last=last_known)
    for asset in assets:
        if asset.discovery is not None:
            out(log_line(asset.id, asset.discovery))
    assets_by_id = {asset.id: asset for asset in assets}
    # 비교 버전이 지난 실행과 다른 자산. 기록에 값이 없던 자산(첫 실행 등)은 바뀐 것으로 보지 않는다.
    changed = {} if state is None else {
        asset.id: (state.assets[asset.id].compared, compared_version(asset)) for asset in assets
        if asset.id in state.assets and state.assets[asset.id].compared != compared_version(asset)}
    if changed:
        out("[버전 변경] " + ", ".join(f"{asset_id} {old} → {new}" for asset_id, (old, new) in sorted(changed.items()))
            + ". 이 자산의 기록과 해당 없어졌던 쌍을 다시 판정")

    # 1. 수집. 하나라도 실패하면 알리지도 기록하지도 않는다.
    nvd_start, nvd_basis = nvd_window_start(state, now, hours)
    try:
        kev_records = kev.collect()
        nvd_records = nvd.collect(since=nvd_start, now=now)
    except CollectorError as exc:
        out(f"수집 실패: {exc}")
        log.fail("수집 실패")
        return 1
    log.kev, log.nvd, log.requeried = len(kev_records), len(nvd_records), 0
    key_state = "API 키 사용" if environ.get("NVD_API_KEY") else "API 키 없음"
    out(f"[수집] KEV 카탈로그 {len(kev_records)}건, NVD 수정분 {len(nvd_records)}건 "
        f"({nvd_start:%Y-%m-%d %H:%M}Z~{now.astimezone(UTC):%Y-%m-%d %H:%M}Z, {nvd_basis}; {key_state})")

    # KISA 보안공지(표시 전용). 필수 수집이 끝난 뒤 한 번 읽는다. 실패해도 계속하고, 아래 매칭·알림 판단에는 쓰지 않는다.
    kisa_index: NoticeIndex | None = None
    try:
        kisa_index = _kisa_notices(kisa_settings, Path(state_path).parent / KISA_FILE, now=now, dry_run=dry_run,
                                   session=kisa_session, out=out)
    except Exception as exc:
        out(f"[KISA] 오류로 건너뜀: {type(exc).__name__}")
    kisa_by_cve = notices_by_cve(kisa_index)

    # KEV 이름으로 맞는 CVE가 이번 NVD 수정분에 있으면 그 레코드도 재조회 결과로 저장한다.
    # 저장하지 않으면 다음 실행부터(수정분에서 빠지고 이미 기록된 조합이라 재조회도 안 해서) NVD 레코드 없이 매칭된다.
    kev_named = {m.cve_id for m in match(kev_records, assets) if m.basis == BASIS_NAME_ONLY}
    window_hits = [r for r in nvd_records if r.cve_id in kev_named]
    # 저장 결과가 이미 있는 CVE가 이번 수정분에 왔으면 새 레코드와 이번 시각으로 바꾼다(없음으로 저장된 것 포함).
    # 바꾸지 않으면 수정분에서 빠진 다음 실행이 점수가 붙기 전의 옛 레코드로 다시 판정한다.
    # 저장 파일은 cve.id가 키와 같아야 읽히므로 NVD 원본이 붙은 레코드만 넣는다.
    replaced = [r for r in nvd_records if r.cve_id in cache.entries and r.raw.get("id") == r.cve_id]
    for record in [*window_hits, *replaced]:
        cache.put(record.cve_id, record.raw, now)

    # 2. 매칭, KEV 이름으로만 맞은 건은 NVD에서 CVE ID로 다시 조회해 다시 매칭.
    records: list[VulnRecord] = kev_records + nvd_records
    matches = match(records, assets)
    recorded = set() if state is None else set(state.entries)
    window = {r.cve_id for r in nvd_records}
    name_only = sorted({m.cve_id for m in matches if m.basis == BASIS_NAME_ONLY and m.cve_id not in window})
    targets = _requery_targets(matches, window, recorded)
    fetch = [cve for cve in targets if not cache.is_fresh(cve, now, cache_days)]
    uncached = [cve for cve in _uncached_recorded(matches, window, recorded, cache) if cve not in fetch]
    reviews = _stale_reviews(state, matches)
    moved = [key for key in _version_targets(state, matches, changed) if key not in set(reviews)]
    retry = {(cve, asset_id) for asset_id, record in (state.assets.items() if state else ()) for cve in record.pending}
    retried = [key for key in moved if key in retry and key[1] not in changed]  # 버전은 그대로, 못 보낸 알림 재시도
    stale = sorted(reviews + moved)
    stale_cves = sorted({cve for cve, _ in stale} - window)
    stale_uncached = [cve for cve in stale_cves if cve not in cache.entries and cve not in fetch and cve not in uncached]
    # 분석 전 상태로 저장된 지 unanalyzed_days가 지난 저장 결과는 없는 것으로 본다. 세 가지 고르기(새 조합, 기록된 KEV
    # 이름 일치 조합, 다시 평가 대상)에 모두 적용하고, 저장 시각이 오래된 순으로 줄 세운다. 이미 조회하기로 한 것은 뺀다.
    aged = sorted(
        {cve for cve in [*name_only, *stale_cves] if cache.is_stale_unanalyzed(cve, now, unanalyzed_days)} - set(fetch),
        key=lambda cve: (cache.entries[cve].fetched_at, cve))
    # 실행당 상한 안에서: 저장 결과가 아예 없는 것 먼저, 그다음 분석 전 상태로 오래된 것.
    queue = (uncached + stale_uncached + aged)[:UNCACHED_RECORDED_PER_RUN]
    backfill = [cve for cve in queue if cve in set(uncached)]
    stale_backfill = [cve for cve in queue if cve in set(stale_uncached)]
    aged_backfill = [cve for cve in queue if cve in set(aged)]
    if fetch:
        out(f"[재조회] KEV 이름으로만 매칭된 CVE {len(name_only)}건 중 새 조합 {len(targets)}건, "
            f"저장 결과가 없거나 {cache_days}일 지난 {len(fetch)}건을 NVD에서 CVE ID로 조회")
    if backfill:
        out(f"[재조회] 기록된 KEV 이름 일치 CVE 중 저장 결과가 아예 없는 {len(uncached)}건에서 "
            f"{len(backfill)}건(실행당 최대 {UNCACHED_RECORDED_PER_RUN}건)을 NVD에서 CVE ID로 조회: {', '.join(backfill[:5])}"
            + (" 외" if len(backfill) > 5 else ""))
        fetch = fetch + backfill
    if stale:
        what = ", ".join(part for part in (
            f"이번 실행 매칭에 없는 확인 필요 기록 {len(reviews)}쌍" if reviews else "",
            f"버전이 바뀐 자산의 기록·해당 없어졌던 쌍 {len(moved) - len(retried)}쌍" if len(moved) > len(retried) else "",
            f"다시 맞았지만 알림을 못 보낸 쌍 {len(retried)}쌍" if retried else "") if part)
        out(f"[다시 평가] {what}(CVE {len(stale_cves)}건)을 NVD 레코드로 다시 판정"
            + (f", 저장 결과가 없는 {len(stale_uncached)}건 중 {len(stale_backfill)}건을 조회" if stale_uncached else ""))
        fetch = fetch + stale_backfill
    if aged:
        out(f"[재조회] 분석 전 상태로 저장된 지 {unanalyzed_days}일이 지난 NVD 레코드 {len(aged)}건 중 "
            f"{len(aged_backfill)}건을 CVE ID로 다시 조회(실행당 최대 {UNCACHED_RECORDED_PER_RUN}건, 저장 결과가 없는 것 다음 순서)"
            + (f": {', '.join(aged_backfill[:5])}" + (" 외" if len(aged_backfill) > 5 else "") if aged_backfill else ""))
        fetch = fetch + aged_backfill
    fetched = set(fetch)
    if fetch:
        log.requeried = len(fetch)
        try:
            _fetch_into_cache(fetch, cache, cache_path, now=now, persist=not dry_run)
        except CollectorError as exc:
            out(f"NVD 재조회 실패: {exc}")
            log.fail("NVD 재조회 실패")
            return 1
        except OSError as exc:
            out(f"재조회 결과 저장 실패: {type(exc).__name__}")
            log.fail("재조회 결과 저장 실패")
            return 1
    if (window_hits or replaced) and not dry_run:
        try:
            save_cache(cache, cache_path)
        except OSError as exc:
            out(f"재조회 결과 저장 실패: {type(exc).__name__}")
            log.fail("재조회 결과 저장 실패")
            return 1
    extra = [record for cve in name_only if (record := cache.record(cve)) is not None]
    stale_extra = [record for cve in stale_cves if cve not in name_only and (record := cache.record(cve)) is not None]
    if name_only:
        missing = [cve for cve in name_only if cache.record(cve) is None]
        out(f"[재조회] KEV 이름으로만 매칭된 CVE {len(name_only)}건(이번 수정분에 있는 것 제외): "
            f"NVD 레코드 {len(extra)}건 사용(이번 조회 {sum(1 for cve in name_only if cve in fetched)}건, 나머지는 저장 결과)"
            + (f", NVD 레코드 없음 {len(missing)}건: {', '.join(missing[:5])}" if missing else ""))
    if stale_extra:
        out(f"[다시 평가] NVD 레코드 {len(stale_extra)}건 사용")
    extra += stale_extra
    if window_hits:
        out(f"  이번 수정분에 있는 KEV 이름 일치 CVE {len(window_hits)}건의 NVD 레코드를 저장"
            + ("(dry-run이라 파일에는 안 씀)" if dry_run else ""))
    if replaced:
        out(f"[재조회] 이번 수정분에 온 CVE 중 저장 결과가 있던 {len(replaced)}건을 새 NVD 레코드로 교체"
            + ("(dry-run이라 파일에는 안 씀)" if dry_run else ""))
    before = Counter(m.status for m in matches)
    records += extra
    evaluation = match_all(records, assets)
    matches, excluded = evaluation.matches, list(evaluation.excluded)
    if extra:
        after = Counter(m.status for m in matches)
        out(f"  찾은 레코드 {len(extra)}건. 매칭 {sum(before.values())} → {sum(after.values())}건 "
            f"(확정 {before[MATCH_CONFIRMED]} → {after[MATCH_CONFIRMED]})")
    # 다시 평가한 기록 중 NVD 레코드가 있는데 이 자산을 전혀 가리키지 않게 된 것도 제외한다.
    decided = {(m.cve_id, m.asset_id) for m in matches} | {(e.cve_id, e.asset_id) for e in excluded}
    for cve_id, asset_id in stale:
        if (cve_id, asset_id) not in decided and cache.record(cve_id) is not None:
            excluded.append(Exclusion(cve_id, asset_id, EXCLUDE_NOT_LISTED,
                                      "다시 평가: NVD 레코드에 이 자산 표기(별칭 포함)가 없음"))
    excluded_keys = {(e.cve_id, e.asset_id) for e in excluded}
    reasons = {(e.cve_id, e.asset_id): e.reason for e in excluded}
    if excluded:
        by_reason = Counter(e.reason for e in excluded)
        recorded_out = len(excluded_keys & recorded)
        out(f"[제외] 이름은 맞지만 규칙에 따라 제외 {len(excluded)}쌍("
            + ", ".join(f"{EXCLUDE_LABELS[r]} {n}" for r, n in sorted(by_reason.items()))
            + f"), 그중 기록에서 지울 쌍 {recorded_out}")

    # 버전이 바뀌어 기록에서 빠지는 쌍(해당 없어짐). 버전이 다시 바뀌면 다시 판정하도록 NVD 레코드를 저장해 둔다.
    resolved_now = {key: changed[key[1]] for key in sorted(excluded_keys & recorded)
                    if key[1] in changed and reasons[key] in VERSION_REASONS}
    if resolved_now:
        out(f"[해당 없어짐] 자산 버전이 바뀌어 기록에서 지울 쌍 {len(resolved_now)}건: "
            + ", ".join(f"{cve}·{asset_id}({old} → {new})"
                        for (cve, asset_id), (old, new) in list(resolved_now.items())[:RESOLVED_EXAMPLES])
            + (" 외" if len(resolved_now) > RESOLVED_EXAMPLES else ""))
        window_by_id = {record.cve_id: record for record in nvd_records}
        keep = sorted({cve for cve, _ in resolved_now if cve not in cache.entries and cve in window_by_id})
        for cve in keep:
            cache.put(cve, window_by_id[cve].raw, now)
        if keep and not dry_run:
            try:
                save_cache(cache, cache_path)
            except OSError as exc:
                out(f"재조회 결과 저장 실패: {type(exc).__name__}")
                log.fail("재조회 결과 저장 실패")
                return 1

    # 3. 우선순위. EPSS는 매칭된 CVE만 조회한다.
    matched_cves = sorted({m.cve_id for m in matches})
    try:
        records += epss.collect(matched_cves)
    except CollectorError as exc:
        out(f"EPSS 수집 실패: {exc}")
        log.fail("EPSS 수집 실패")
        return 1
    priorities = scorer.score(records, scoring, now=now)
    pairs: list[tuple[MatchResult, PriorityResult]] = [(m, priorities[m.cve_id]) for m in matches]
    counts = Counter((p.priority, m.status) for m, p in pairs)
    out(f"[매칭] (CVE, 자산) {len(pairs)}쌍, CVE {len(matched_cves)}건")
    for priority in PRIORITY_ORDER:
        parts = ", ".join(f"{MATCH_LABELS[s]} {counts[(priority, s)]}" for s in MATCH_LABELS)
        rule = "/".join(MATCH_LABELS[s] for s in MATCH_LABELS if policy.should_notify(priority, s)) or "알리지 않음"
        out(f"  {PRIORITY_LABELS[priority]}: {parts}  (알림: {rule})")

    # 4. 중복 기록과 비교. 매칭 규칙이 바뀐 첫 실행은 확인 필요 → 확정 전환을 건별로 알리지 않는다.
    rules_changed = state is not None and state.match_rules != MATCH_RULES_VERSION
    if rules_changed:
        out(f"[규칙] 매칭 규칙 v{state.match_rules} → v{MATCH_RULES_VERSION}: 이번 실행의 전환·제외는 요약 1건으로 알림")
    decision = plan(state, pairs, policy.should_notify, quiet_transitions=rules_changed)
    log.matches = len(decision.pairs)
    log.confirmed = sum(1 for m, _ in decision.pairs if m.status == MATCH_CONFIRMED)
    log.new_matches = sum(1 for m, _ in decision.pairs if state is None or (m.cve_id, m.asset_id) not in state.entries)
    log.baseline = decision.baseline
    records_by_cve: dict[str, list[VulnRecord]] = {}
    for record in records:
        records_by_cve.setdefault(record.cve_id, []).append(record)

    def to_alert(m: MatchResult, p: PriorityResult, previous) -> Alert:
        published, kev_added = _alert_dates(records_by_cve.get(m.cve_id, []))
        notice = newest_notice(kisa_by_cve, m.cve_id)  # 맨 아래 줄의 링크에만 쓴다(알림 여부·등급과 무관)
        return Alert(
            match=m, priority=p, asset=assets_by_id[m.asset_id],
            summary=_summary(records_by_cve.get(m.cve_id, [])),
            previous_priority=previous.priority if previous else None,
            previous_status=previous.status if previous else None,
            published=published, kev_date_added=kev_added,
            kisa=KisaLink(notice.id, notice.published) if notice is not None else None,
        )

    llm_cache_path = Path(state_path).parent / LLM_CACHE_FILE
    summarizer: Summarizer | None = None
    summarizer_tried = False  # 알림 쪽에서 요약기를 만들려 했는지(실패했으면 요약 보충도 하지 않는다)

    def summarize(targets: list[Alert]) -> list[Alert]:
        """긴급·높음 알림에 LLM 요약을 붙인다. dry-run은 llm_cache.json을 쓰지 않는다. 실패해도 실행은 계속."""
        nonlocal summarizer, summarizer_tried
        if not any(a.priority.priority in (PRIORITY_URGENT, PRIORITY_HIGH) for a in targets):
            return targets
        if summarizer is None:
            summarizer_tried = True
            summarizer = _summarizer(environ, now, llm_cache_path, llm_client_factory, out)
            if summarizer is None:
                return targets
        annotated = summarizer.annotate(
            targets, lambda cve: CveFacts.from_records(cve, records_by_cve.get(cve, []))
        )
        out(f"[LLM] {summarizer.report()}")
        if not dry_run and summarizer.cache is not None and summarizer.cache.changed:
            try:
                save_llm_cache(summarizer.cache, llm_cache_path, now)
            except OSError as exc:
                out(f"[LLM] 요약 저장(llm_cache.json) 실패: {type(exc).__name__}. 알림은 계속 보낸다")
        return annotated

    rules_messages: list = []
    if decision.baseline:
        by_priority = decision.counts_by_priority()
        notice = BaselineNotice(
            total=len(decision.pairs),
            by_priority={k: by_priority[k] for k in PRIORITY_ORDER if by_priority.get(k)},
            recorded_at=now,
        )
        messages = notifier.render_baseline(notice, run_info)
        header = RunHeader(run_info, baseline=notice.total)
        alerts: list[Alert] = []
        log.alerts = log.realerts = 0
        out(f"[기록] 첫 실행: 알림 없이 기준선 {notice.total}건 기록, 요약 메시지 {len(messages)}건")
    else:
        alerts = sorted((to_alert(m, p, prev) for m, p, prev in decision.to_notify), key=_alert_sort_key)
        alerts = summarize(alerts)
        messages = notifier.render_alerts(alerts, run_info) if alerts else []
        repeats = sum(1 for a in alerts if a.is_repeat)
        header = RunHeader(run_info, alerts=dict(Counter(a.priority.priority for a in alerts)),
                           new_matches=len(alerts) - repeats, rules_change=rules_changed, resolved=len(resolved_now))
        log.alerts, log.realerts = len(alerts), repeats
        out(f"[알림] 대상 {len(alerts)}건(새 매칭 {len(alerts) - repeats}, 재알림 {repeats}), 메시지 {len(messages)}건")
        if rules_changed:
            notice, transitions = _rules_notice(state, decision.pairs, excluded_keys, reasons, len(alerts))
            rules_messages = notifier.render_rules_change(notice, run_info)
            messages = rules_messages + messages
            out(f"[규칙] 요약: 확인 필요 → 확정 {len(transitions)}건, 제외 {sum(notice.excluded.values())}건, "
                f"확인 필요 {notice.review}건")

    # 보낼 메시지가 있으면 맨 앞에 실행 머리 메시지(규칙 변경·기준선 요약보다 앞). 해당 없어진 쌍만 있어도 보낸다.
    header_messages = notifier.render_run_header(header) if messages or header.resolved else []
    messages = header_messages + messages
    summary_end = len(header_messages) + len(rules_messages)  # 여기까지 보내야 규칙 변경 요약이 나간 것

    if dry_run:
        out("\n[dry-run] 보내지 않음. 기록도 쓰지 않음.")
        for index, message in enumerate(messages, 1):
            out(f"--- 메시지 {index}/{len(messages)} ---\n{render_text(message.payload)}")
        if decision.baseline:
            # 기준선이 없었다면 무엇을 알렸을지 미리 본다(규칙 확인용).
            would = sorted(
                (to_alert(m, p, None) for m, p in pairs if policy.should_notify(p.priority, m.status)),
                key=_alert_sort_key,
            )
            out(f"\n[참고] 기준선이 아니었다면 알림 대상 {len(would)}건. 앞 {preview_limit}건 메시지:")
            samples = [notifier.render_alerts([alert], run_info)[0] for alert in summarize(would[:preview_limit])]
            for index, message in enumerate(samples, 1):
                out(f"--- 예시 메시지 {index} ---\n{render_text(message.payload)}")
        return 0

    # 5. 전송, 6. 기록 저장.
    report = notifier.deliver(messages)
    log.messages_sent = report.sent_messages
    if decision.baseline:
        if report.error is not None:
            out(f"기준선 요약 전송 실패({report.error}). 기록을 쓰지 않고 다음 실행에서 다시 기준선을 잡는다.")
            log.alerts_sent = 0
            log.fail("전송 실패")
            return 1
        delivered: set[tuple[str, str]] = set()
    elif rules_changed and report.sent_messages < summary_end and report.error is not None:
        out(f"규칙 변경 요약 전송 실패({report.error}). 기록을 쓰지 않고 다음 실행에서 다시 요약한다.")
        log.alerts_sent = 0
        log.fail("전송 실패")
        return 1
    else:
        delivered = set(report.delivered_keys)
    log.alerts_sent = len(delivered)
    # 전송이 실패하면 수집 시각을 올리지 않는다. 다음 실행이 같은 수정분을 다시 보고 못 보낸 알림을 다시 만든다.
    # (필드가 없던 이전 기록은 updated_at을 기준으로 썼으므로, 그 값을 명시적으로 남긴다)
    previous_collected = None if state is None else (state.nvd_collected_at or state.updated_at)
    collected_at = now.astimezone(UTC) if report.error is None else previous_collected
    applied = apply(state, decision, delivered=delivered, now=now, drop=excluded_keys, match_rules=MATCH_RULES_VERSION)
    new_state = dataclasses.replace(
        applied, nvd_collected_at=collected_at,
        assets=_asset_records(state, assets, applied.entries, resolved_now,
                              {(m.cve_id, m.asset_id) for m, _ in decision.pairs}),
    )
    try:
        save_state(new_state, state_path)
    except OSError as exc:
        out(f"기록 저장 실패: {type(exc).__name__}")
        log.fail("기록 저장 실패")
        return 1
    log.records = len(new_state.entries)
    log.records_confirmed = sum(1 for entry in new_state.entries.values() if entry.level.status == MATCH_CONFIRMED)
    out(f"[전송] 메시지 {report.sent_messages}/{len(messages)}건, 알림 {len(delivered)}/{len(alerts)}건 기록")

    # 요약 보충: 전송과 기록 저장이 끝난 뒤, 대시보드를 만들기 전. 보여 줄 대시보드가 없으면(PUBLISH_MODE=off) 하지 않는다.
    # 부가 기능이라 여기서 난 어떤 오류(NVD, LLM, 파일)도 실행을 실패시키지 않는다.
    filled = SummaryBackfill(summarizer)
    if publish != PUBLISH_OFF:
        try:
            filled = _backfill_summaries(
                new_state, summarizer, tried=summarizer_tried, alert_cves={a.match.cve_id for a in alerts},
                records_by_cve=records_by_cve, nvd_cache=cache, nvd_cache_path=cache_path,
                llm_cache_path=llm_cache_path, environ=environ, now=now, client_factory=llm_client_factory, out=out)
        except Exception as exc:
            out(f"[LLM 보충] 오류로 건너뜀: {type(exc).__name__}")
        summarizer = filled.summarizer or summarizer

    if publish == PUBLISH_OFF:
        out("[대시보드] PUBLISH_MODE=off: dashboard.json을 쓰지 않음")
    else:
        dashboard_path = Path(state_path).parent / DASHBOARD_FILE
        try:
            dashboard = write_dashboard(DashboardInput(
                now=now,
                assets=assets,
                rules={p: [s for s in MATCH_LABELS if policy.should_notify(p, s)] for p in PRIORITY_ORDER},
                unscored_max_age_days=scoring.unscored_max_age_days,
                pairs=list(decision.pairs),
                titles={cve: _summary(records_by_cve.get(cve, []))
                        for cve in sorted(set(matched_cves) | {e.cve_id for e in excluded})},
                state=new_state,
                previous_items=load_previous_items(dashboard_path),
                feeds={"kev_count": len(kev_records), "nvd_from": nvd_start, "nvd_to": now,
                       "nvd_count": len(nvd_records), "cache_count": len(cache.entries)},
                excluded=excluded,
                kev_cves=frozenset(r.cve_id for r in kev_records),
                match_rules=MATCH_RULES_VERSION,
                version_changes=resolved_now,
                ai_summaries=_dashboard_summaries(summarizer, llm_cache_path, now),
                ai_backfill={"waiting": filled.waiting, "gave_up": filled.gave_up},
                kisa=kisa_index,
            ), dashboard_path)
        except OSError as exc:
            out(f"대시보드 데이터 저장 실패: {type(exc).__name__}")
            log.fail("대시보드 데이터 저장 실패")
            return 1
        out(f"[대시보드] dashboard.json 항목 {len(dashboard['items'])}건(이번 실행 매칭 {len(decision.pairs)}건)")

    if report.error is not None:
        out(f"전송 실패: {report.error}")
        log.fail("전송 실패")
        return 1
    return 0


def _utc_time(text: str) -> datetime | None:
    if not text:
        return None
    value = datetime.fromisoformat(text.replace("Z", "+00:00"))
    if value.utcoffset() is None:
        raise argparse.ArgumentTypeError("시간대가 있는 ISO 8601 시각이어야 합니다")
    return value.astimezone(UTC)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m vuln_radar", description=__doc__.splitlines()[0])
    parser.add_argument("--state", type=Path, required=True, help="알림 기록 파일(state.json) 경로")
    parser.add_argument("--dry-run", action="store_true", help="보내지 않고 보낼 메시지만 출력, 기록도 쓰지 않음")
    parser.add_argument("--hours", type=int, default=DEFAULT_HOURS,
                        help="기록에 마지막 NVD 수집 시각이 없을 때의 조회 범위(최근 N시간 수정분)")
    parser.add_argument("--preview", type=int, default=2, help="dry-run 첫 실행에서 보여 줄 예시 메시지 수")
    parser.add_argument("--trigger", choices=TRIGGERS, default=TRIGGER_LOCAL,
                        help="실행 방식(runs.json 기록용): schedule=예약, external=외부 예약, manual=수동, local=로컬")
    parser.add_argument("--run-number", type=int, default=None, help="GitHub Actions 실행 번호(runs.json 기록용)")
    parser.add_argument("--schedule", default=None, help="예약 실행의 cron(github.event.schedule). 지연 계산에 쓴다")
    parser.add_argument("--started-at", type=_utc_time, default=None, help="실행 시작 시각(ISO 8601, UTC)")
    parser.add_argument("--scheduled-for", default="",
                        help="외부 예약의 예정 시각(ISO 8601 UTC, 예 2026-12-14T12:17:00Z). 검사에 어긋나면 경고 후 무시")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.WARNING, format="%(levelname)s %(name)s: %(message)s")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    try:
        return run(state_path=args.state, dry_run=args.dry_run, hours=args.hours, preview_limit=args.preview,
                   trigger=args.trigger, run_number=args.run_number, schedule=args.schedule or None,
                   started_at=args.started_at, scheduled_for=args.scheduled_for or None)
    except NotifierError as exc:
        print(f"알림 설정 오류: {exc}")
        return 1
