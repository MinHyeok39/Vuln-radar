"""채널 공통 알림 인터페이스와 Slack Incoming Webhook 구현."""

from __future__ import annotations

import logging
import math
import os
import re
import time
from abc import ABC, abstractmethod
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from copy import copy
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

import requests

from .models import (
    BASIS_LABELS,
    MATCH_LABELS,
    MATCH_REVIEW,
    PRIORITY_HIGH,
    PRIORITY_LABELS,
    PRIORITY_LOW,
    PRIORITY_MEDIUM,
    PRIORITY_ORDER,
    PRIORITY_UNSCORED,
    PRIORITY_URGENT,
    EXCLUDE_LABELS,
    Alert,
    BaselineNotice,
    DISCOVERY_DISTRO,
    DOWNGRADE_LABELS,
    RulesChangeNotice,
    RunHeader,
    RunInfo,
)
from .dashboard import SLOT_TRIGGERS, TRIGGER_EXTERNAL, TRIGGER_LOCAL, TRIGGER_MANUAL, TRIGGER_SCHEDULE
from .llm import ai_block
from .policy import CHANNEL_SLACK

PRIORITY_EMOJI = {
    PRIORITY_URGENT: ":rotating_light:",
    PRIORITY_HIGH: ":red_circle:",
    PRIORITY_MEDIUM: ":large_orange_circle:",
    PRIORITY_UNSCORED: ":white_circle:",
    PRIORITY_LOW: ":large_blue_circle:",
}
_ENTITY = re.compile(r"&(?:amp|lt|gt);")
# 매칭 근거에서 인라인 코드로 감쌀 부분: CPE 문자열과 괄호 안(버전 범위, 이름, status 등)
_CODE_PART = re.compile(r"cpe:2\.3:[^\s()]+|\([^()]*\)")
# 코드 밖에 남은 텍스트에 이 문자가 있으면 mrkdwn 서식(굵게, 기울임, 취소선, 이모지)이 될 수 있어 코드로 감싼다
_MRKDWN_SPECIAL = re.compile(r"[*_~`:]")
RULES_DEMOTED_SHOWN = 10  # 규칙 변경 요약에 이름을 적는 "이전 확정에서 바뀐 쌍" 수
# 표시용 한국 시각. 고정 오프셋이라 tzdata가 없는 환경(Windows)에서도 같다. 기록(state·runs·dashboard)은 UTC 그대로다.
KST = timezone(timedelta(hours=9), "KST")
_WEEKDAYS = "월화수목금토일"
TRIGGER_LABELS = {TRIGGER_SCHEDULE: "예약", TRIGGER_EXTERNAL: "외부 예약", TRIGGER_MANUAL: "수동", TRIGGER_LOCAL: "로컬"}
RUN_HEADER_TITLE = "vuln-radar 스캔"
DASHBOARD_BUTTON = "대시보드 열기"
_LOG = logging.getLogger(__name__)
_HTTP_LOG = logging.getLogger("urllib3.connectionpool")


@dataclass
class OutgoingMessage:
    payload: dict
    alert_keys: tuple[tuple[str, str], ...]
    preview: str


@dataclass
class DeliveryReport:
    sent_messages: int
    delivered_keys: set[tuple[str, str]]
    error: str | None


class NotifierError(RuntimeError):
    """알림 채널 설정 오류."""


class Notifier(ABC):
    # run: 이번 실행 정보. 주면 미리보기 맨 앞에 시각을, 알림 맨 아래 줄에 스캔 시각·실행 번호를 붙인다.
    @abstractmethod
    def render_alerts(self, alerts: Sequence[Alert], run: RunInfo | None = None) -> list[OutgoingMessage]:
        """알림을 채널의 메시지 형식으로 변환한다."""

    @abstractmethod
    def render_baseline(self, notice: BaselineNotice, run: RunInfo | None = None) -> list[OutgoingMessage]:
        """기준선 요약을 채널의 메시지 형식으로 변환한다."""

    @abstractmethod
    def render_rules_change(self, notice: RulesChangeNotice, run: RunInfo | None = None) -> list[OutgoingMessage]:
        """매칭 규칙 버전이 바뀐 첫 실행의 전환·제외 요약을 채널의 메시지 형식으로 변환한다."""

    @abstractmethod
    def render_run_header(self, header: RunHeader) -> list[OutgoingMessage]:
        """보낼 메시지가 있는 실행의 맨 앞에 보내는 머리 메시지(실행 시각·종류·번호·알림 수)."""

    @abstractmethod
    def deliver(self, messages: Sequence[OutgoingMessage]) -> DeliveryReport:
        """전송하고 복구할 수 없는 첫 실패에서 멈춘다."""

    def send_alerts(self, alerts: Sequence[Alert]) -> DeliveryReport:
        return self.deliver(self.render_alerts(alerts))

    def send_baseline(self, notice: BaselineNotice) -> DeliveryReport:
        return self.deliver(self.render_baseline(notice))


def escape_slack(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _code(text: str) -> str:
    """인라인 코드. 안에서는 서식과 :이모지:가 해석되지 않는다. 제어 문자 이스케이프는 그대로 한다."""
    return f"`{escape_slack(text.replace('`', "'"))}`" if text else ""


def evidence_mrkdwn(evidence: str) -> str:
    """매칭 근거를 mrkdwn으로. CPE와 괄호 안 버전 범위는 인라인 코드로 감싼다."""
    parts = []
    position = 0
    for found in _CODE_PART.finditer(evidence):
        parts.append(_plain_mrkdwn(evidence[position:found.start()]))
        token = found.group()
        parts.append(f"({_code(token[1:-1])})" if token.startswith("(") else _code(token))
        position = found.end()
    parts.append(_plain_mrkdwn(evidence[position:]))
    return "".join(parts)


def to_kst(value: datetime) -> datetime:
    return value.astimezone(KST)


def preview_stamp(run: RunInfo) -> str:
    """미리보기(휴대폰 알림 배너) 맨 앞에 붙이는 실행 시각. 예: [12/15 09:21]"""
    return f"[{to_kst(run.started_at):%m/%d %H:%M}]"


def run_title(run: RunInfo) -> str:
    """머리 메시지 제목(이모지 빼고). 예: vuln-radar 스캔 · 2026-12-15(화) 09:21 KST"""
    at = to_kst(run.started_at)
    return f"{RUN_HEADER_TITLE} · {at:%Y-%m-%d}({_WEEKDAYS[at.weekday()]}) {at:%H:%M} KST"


def run_summary(header: RunHeader) -> str:
    """머리 메시지 본문 한 줄. 예: 외부 예약 09:17 슬롯 · 실행 #17 · 알림 3건(긴급 1·높음 2) · 새 매칭 2

    슬롯은 예약·외부 예약이고 예정 시각을 알 때만, 실행 번호는 있을 때만 넣는다. 슬롯이 실행 날짜(KST)와 다르면 날짜도 적는다.
    """
    run = header.run
    kind = TRIGGER_LABELS.get(run.trigger, run.trigger)
    if run.slot is not None and run.trigger in SLOT_TRIGGERS:
        slot = to_kst(run.slot)
        when = f"{slot:%H:%M}" if slot.date() == to_kst(run.started_at).date() else f"{slot:%m/%d %H:%M}"
        parts = [f"{kind} {when} 슬롯"]
    else:
        parts = [kind]
    if run.number is not None:
        parts.append(f"실행 #{run.number}")
    if header.baseline is not None:
        parts.append(f"기준선 {header.baseline}건 기록")
    else:
        by_priority = "·".join(
            f"{PRIORITY_LABELS[level]} {header.alerts[level]}" for level in PRIORITY_ORDER if header.alerts.get(level))
        parts.append(f"알림 {sum(header.alerts.values())}건" + (f"({by_priority})" if by_priority else ""))
        parts.append(f"새 매칭 {header.new_matches}")
    if header.resolved:
        parts.append(f"해당 없어짐 {header.resolved}건(자산 버전 변경)")
    if header.rules_change:
        parts.append("매칭 규칙 변경 요약")
    return " · ".join(parts)


class _Escaped(str):
    """이미 이스케이프한 mrkdwn. _fields가 다시 이스케이프하지 않는다."""


def alert_context(alert: Alert, run: RunInfo | None, *, mrkdwn: bool = False) -> str:
    """알림 맨 아래 한 줄. 값이 없는 칸은 뺀다.

    예: NVD 공개 2026-12-10 · KEV 등록 2026-12-12 · KISA 보안공지 12-14 · 스캔 12/15 09:21 KST · #17
    mrkdwn=True면 슬랙에 그대로 넣을 수 있게 칸마다 이스케이프하고, KISA 보안공지 칸만 링크(<주소|글자>)로 만든다.
    링크 주소는 형식을 확인한 공지 id로 만든 것이고(models.kisa_notice_url) 글자는 날짜(KST)만 든 고정 형식이라
    피드에서 온 글자가 들어가지 않는다.
    """
    parts: list[str] = []
    if alert.published is not None:
        parts.append(f"NVD 공개 {alert.published.isoformat()}")
    if alert.kev_date_added is not None:
        parts.append(f"KEV 등록 {alert.kev_date_added.isoformat()}")
    if alert.kisa is not None:
        label = f"KISA 보안공지 {to_kst(alert.kisa.published):%m-%d}"
        parts.append(_Escaped(f"<{alert.kisa.url}|{label}>") if mrkdwn else label)
    if run is not None:
        parts.append(f"스캔 {to_kst(run.started_at):%m/%d %H:%M} KST")
        if run.number is not None:
            parts.append(f"#{run.number}")
    if mrkdwn:
        return " · ".join(part if isinstance(part, _Escaped) else escape_slack(part) for part in parts)
    return " · ".join(parts)


def compared_suffix(display: str | None, compared: str | None) -> str:
    """비교에 쓴 버전이 표시 버전과 다를 때만 붙이는 mrkdwn(" (비교 버전 `23.008.20470`)"). 같거나 없으면 빈 문자열."""
    if not compared or compared == display:
        return ""
    return f" (비교 버전 {_code(compared)})"


def discovered_suffix(asset) -> str:
    """자동 확인으로 읽은 버전이면 " (자동 확인)", 배포판 패키지 배너면 " (자동 확인 · 배포판 패키지)". 아니면 빈 문자열.

    배너보다 자세한 선언값으로 비교했으면(Discovery.refines) 배너 버전도 적는다. 예: " (자동 확인: 배너 9.3 · 더 자세한
    선언값 9.3p1로 비교)". 자동 확인이 9.3p1을 읽은 것처럼 보이지 않게 한다. 자동 확인이 실패해 7일 안의 마지막
    성공값으로 비교했으면 " (마지막 자동 확인값 12/14 09:21 KST · 배너 9.3)".
    """
    discovery = getattr(asset, "discovery", None)
    if discovery is not None and discovery.fallback:  # 자동 확인 실패, 7일 안의 마지막 성공값으로 비교
        last = discovery.last
        banner = "" if last.banner_version == last.compared else f" · 배너 {last.banner_version}"
        distro = " · 배포판 패키지" if last.status == DISCOVERY_DISTRO else ""
        return f" (마지막 자동 확인값 {to_kst(last.checked_at):%m/%d %H:%M} KST{banner}{distro})"
    if discovery is None or not discovery.found:
        return ""
    distro = " · 배포판 패키지" if discovery.status == DISCOVERY_DISTRO else ""
    if discovery.refines:
        return f" (자동 확인: 배너 {discovery.version} · 더 자세한 선언값 {discovery.declared}로 비교{distro})"
    return f" (자동 확인{distro})"


def _plain_mrkdwn(text: str) -> str:
    if not _MRKDWN_SPECIAL.search(text):
        return escape_slack(text)
    stripped = text.strip()
    lead, trail = text[: len(text) - len(text.lstrip())], text[len(text.rstrip()):]
    return f"{escape_slack(lead)}{_code(stripped)}{escape_slack(trail)}"


def _escaped_chunks(text: str, limit: int) -> Iterator[str]:
    """이미 이스케이프한 텍스트를 엔티티 경계에서 나눈다."""
    start = 0
    while start < len(text):
        end = min(start + limit, len(text))
        for entity in _ENTITY.finditer(text, max(start, end - 4), min(len(text), end + 4)):
            if entity.start() < end < entity.end():
                end = entity.start()
                break
        yield text[start:end]
        start = end


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    if limit <= 5:
        return "…"
    return next(_escaped_chunks(text, limit - 1)) + "…"


def _block_chars(block: dict) -> int:
    if block["type"] == "actions":
        return sum(len(item["text"]["text"]) for item in block["elements"])
    if block["type"] == "context":
        return sum(len(item["text"]) for item in block["elements"])
    if "fields" in block:
        return sum(len(field["text"]) for field in block["fields"])
    return len(block.get("text", {}).get("text", ""))


def _mrkdwn(text: str) -> dict:
    return {"type": "mrkdwn", "text": text, "verbatim": True}


def _header(text: str, limit: int) -> dict:
    return {
        "type": "header",
        "text": {"type": "plain_text", "emoji": True, "text": _truncate(text, min(150, limit))},
    }


class SlackNotifier(Notifier):
    def __init__(
        self,
        webhook_url: str | None,
        *,
        session=None,
        sleep=time.sleep,
        min_interval: float = 1.0,
        max_retries: int = 5,
        timeout: float = 30.0,
        max_blocks: int = 50,
        max_message_chars: int = 12000,
    ):
        if webhook_url is not None and not webhook_url.startswith("https://"):
            raise NotifierError("SLACK_WEBHOOK_URL must start with https://")
        if max_blocks < 1 or max_message_chars < 10:
            raise NotifierError("Slack message limits are too small")
        if max_retries < 0:
            raise NotifierError("Slack max_retries must be non-negative")
        self._webhook_url = webhook_url
        path = webhook_url.removeprefix("https://").partition("/")[2] if webhook_url else ""
        self._secrets = tuple(filter(None, (webhook_url, f"/{path}" if path else "", *path.split("/"))))
        self._session = session if session is not None else requests.Session()
        self._sleep = sleep
        self._min_interval = min_interval
        self._max_retries = max_retries
        self._timeout = timeout
        self._max_blocks = min(max_blocks, 50)
        self._max_message_chars = max_message_chars
        self._block_budget = max_message_chars - min(150, max_message_chars // 4)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None, **kwargs) -> SlackNotifier:
        env = os.environ if environ is None else environ
        webhook_url = env.get("SLACK_WEBHOOK_URL", "").strip()
        if not webhook_url:
            raise NotifierError("SLACK_WEBHOOK_URL is required")
        return cls(webhook_url, **kwargs)

    def _sections(self, escaped: str) -> Iterator[dict]:
        for chunk in _escaped_chunks(escaped, min(3000, self._block_budget)):
            yield {"type": "section", "text": _mrkdwn(chunk)}

    def _plain_sections(self, escaped: str) -> Iterator[dict]:
        """외부 피드 설명용. plain_text라 mrkdwn 서식이 없고 emoji=False라 :코드:가 이모지로 바뀌지 않는다."""
        for chunk in _escaped_chunks(escaped, min(3000, self._block_budget)):
            yield {"type": "section", "text": {"type": "plain_text", "text": chunk, "emoji": False}}

    def _fields(self, values: Sequence[tuple[str, str]]) -> Iterator[dict]:
        fields = []
        size = 0
        for label, value in values:
            field = f"*{label}*\n{value if isinstance(value, _Escaped) else escape_slack(value)}"
            if fields and (len(fields) == 10 or size + len(field) > self._block_budget):
                yield {"type": "section", "fields": fields}
                fields, size = [], 0
            if len(field) > min(2000, self._block_budget):
                yield from self._sections(field)
            else:
                fields.append(_mrkdwn(field))
                size += len(field)
        if fields:
            yield {"type": "section", "fields": fields}

    def _alert_blocks(self, alert: Alert, run: RunInfo | None = None) -> Iterator[dict]:
        match, priority, asset = alert.match, alert.priority, alert.asset
        label = PRIORITY_LABELS[priority.priority]
        status = MATCH_LABELS[match.status]
        emoji = PRIORITY_EMOJI[priority.priority]
        yield _header(escape_slack(f"{emoji} {label} | {match.cve_id} | {asset.id}"), self._block_budget)

        flags = []
        if match.downgraded:
            flags.append(":warning: *확인 필요* - " + escape_slack(DOWNGRADE_LABELS[match.downgraded])
                         + ": 버전 범위 안이지만 배포판이 수정을 백포트했을 수 있습니다. 직접 확인하세요.")
        elif match.status == MATCH_REVIEW:
            flags.append(":warning: *확인 필요* - 버전을 비교할 수 없어 이름만 일치했습니다. 직접 확인하세요.")
        if asset.eol:
            flags.append(":no_entry: *지원 종료 버전*")
        if priority.ransomware:
            flags.append(":skull: 랜섬웨어 캠페인 사용 Known")
        if alert.is_repeat:
            previous = f"{PRIORITY_LABELS[alert.previous_priority]}/{MATCH_LABELS[alert.previous_status]}"
            flags.append(escape_slack(f"재알림: 이전 {previous} → 지금 {label}/{status}"))
        yield from self._sections("\n".join(flags))
        if alert.summary:
            yield from self._plain_sections(escape_slack(alert.summary))
        if alert.ai_summary is not None:
            # LLM 요약은 이 블록에만 넣는다. 아래 등급·점수·KEV·버전·링크는 데이터에서 만든다.
            yield ai_block(alert.ai_summary, escape_slack)

        asset_text = _Escaped(escape_slack(f"{asset.id}\n{asset.vendor} {asset.product} {asset.version}")
                              + compared_suffix(asset.version, match.compared_version)
                              + discovered_suffix(asset)
                              + (" (지원 종료)" if asset.eol else ""))
        epss = f"{priority.epss_score:.3f}" if priority.epss_score is not None else "없음"
        cvss = f"{priority.cvss_score:.1f}" if priority.cvss_score is not None else "없음"
        yield from self._fields([
            ("자산", asset_text),
            ("매칭", f"{status} / {BASIS_LABELS[match.basis]}"),
            ("KEV", "포함" if priority.in_kev else "미포함"),
            ("EPSS", epss),
            ("CVSS", cvss),
            ("우선순위 이유", "\n".join(priority.reasons) or "없음"),
        ])
        yield from self._sections(evidence_mrkdwn(match.evidence))
        yield {
            "type": "actions",
            "elements": [{
                "type": "button",
                "text": {"type": "plain_text", "text": "NVD에서 보기"},
                "url": alert.nvd_url,
            }],
        }
        context = alert_context(alert, run, mrkdwn=True)
        if context:
            # 날짜·시각·번호는 데이터에서만 만든다(LLM 요약 블록과 섞지 않는다). KISA 보안공지 칸만 링크다.
            yield {"type": "context", "elements": [_mrkdwn(_truncate(context, 2000))]}

    def _message(
        self, blocks: list[dict], keys: tuple[tuple[str, str], ...], preview: str, run: RunInfo | None = None
    ) -> OutgoingMessage:
        if run is not None:
            preview = f"{preview_stamp(run)} {preview}"
        remaining = self._max_message_chars - sum(map(_block_chars, blocks))
        return OutgoingMessage(
            payload={
                "text": _truncate(escape_slack(preview), remaining),
                "blocks": blocks,
                "parse": "none",
                "unfurl_links": False,
                "unfurl_media": False,
            },
            alert_keys=keys,
            preview=preview,
        )

    def render_alerts(self, alerts: Sequence[Alert], run: RunInfo | None = None) -> list[OutgoingMessage]:
        messages = []
        blocks = []
        previews = {}
        size = 0

        def flush() -> None:
            nonlocal blocks, previews, size
            messages.append(self._message(blocks, tuple(previews), "\n".join(previews.values()), run))
            blocks, previews, size = [], {}, 0

        for alert in alerts:
            alert_blocks = list(self._alert_blocks(alert, run))
            alert_size = sum(map(_block_chars, alert_blocks))
            preview = (
                f"[{PRIORITY_LABELS[alert.priority.priority]}] {alert.match.cve_id} "
                f"{alert.asset.id} ({MATCH_LABELS[alert.match.status]})"
            )
            if blocks:
                if (
                    len(blocks) + 1 + len(alert_blocks) > self._max_blocks
                    or size + alert_size > self._block_budget
                ):
                    flush()
                else:
                    blocks.append({"type": "divider"})
            for block in alert_blocks:
                block_size = _block_chars(block)
                if len(blocks) == self._max_blocks or size + block_size > self._block_budget:
                    flush()
                blocks.append(block)
                size += block_size
                previews[alert.key] = preview
        if blocks:
            flush()
        return messages

    def render_baseline(self, notice: BaselineNotice, run: RunInfo | None = None) -> list[OutgoingMessage]:
        title = ":card_index_dividers: vuln-radar 기준선 기록"
        counts = ", ".join(
            f"{PRIORITY_LABELS[level]} {notice.by_priority.get(level, 0)}" for level in PRIORITY_ORDER
        )
        summary = (
            f"기준선 {notice.total}건 기록 ({counts}). 이번 실행은 알림을 보내지 않았고, "
            "다음 실행부터 새 매칭과 등급 상승만 알립니다."
        )
        preview = f"{title}\n{summary}"
        blocks = [_header(title, self._block_budget), *self._sections(escape_slack(summary))]
        if len(blocks) > self._max_blocks or sum(map(_block_chars, blocks)) > self._block_budget:
            raise NotifierError("Slack message limits cannot fit the baseline notice")
        return [self._message(blocks, (), preview, run)]

    def render_rules_change(self, notice: RulesChangeNotice, run: RunInfo | None = None) -> list[OutgoingMessage]:
        title = f":arrows_counterclockwise: vuln-radar 매칭 규칙 v{notice.from_version} → v{notice.to_version} 적용"
        confirmed = sum(notice.confirmed.values())
        excluded = sum(notice.excluded.values())
        by_priority = ", ".join(
            f"{PRIORITY_LABELS[level]} {notice.confirmed[level]}" for level in PRIORITY_ORDER if notice.confirmed.get(level)
        ) or "없음"
        by_reason = ", ".join(
            f"{label} {notice.excluded[reason]}" for reason, label in EXCLUDE_LABELS.items() if notice.excluded.get(reason)
        ) or "없음"
        lines = [
            f"확인 필요 → 확정 {confirmed}건({by_priority}). 규칙이 바뀌어 생긴 전환이라 건별 알림은 보내지 않고 기록만 바꿨습니다.",
            f"제외 {excluded}건({by_reason}). 확인 필요·매칭 집계에서 빼고 대시보드 '제외' 목록에 사유와 함께 남겼습니다.",
            f"확인 필요로 남은 쌍 {notice.review}건. 새 매칭 알림 {notice.new_alerts}건은 평소대로 따로 보냅니다.",
        ]
        if notice.examples:
            shown = ", ".join(f"{cve} ({asset})" for cve, asset in notice.examples)
            rest = confirmed - len(notice.examples)
            lines.append(f"확정 전환 중 우선순위가 높은 것: {shown}" + (f" 외 {rest}건" if rest > 0 else ""))
        if notice.demoted:
            shown = ", ".join(
                f"{cve} ({asset}, {'확인 필요' if reason == 'review' else EXCLUDE_LABELS[reason]})"
                for cve, asset, reason in notice.demoted[:RULES_DEMOTED_SHOWN])
            rest = len(notice.demoted) - RULES_DEMOTED_SHOWN
            lines.append(f"이전 확정에서 바뀐 쌍 {len(notice.demoted)}건(근거는 대시보드): {shown}" + (f" 외 {rest}건" if rest > 0 else ""))
        summary = "\n".join(lines)
        preview = f"{title}\n{summary}"
        blocks = [_header(title, self._block_budget), *self._sections(escape_slack(summary))]
        if len(blocks) > self._max_blocks or sum(map(_block_chars, blocks)) > self._block_budget:
            raise NotifierError("Slack message limits cannot fit the rules change notice")
        return [self._message(blocks, (), preview, run)]

    def render_run_header(self, header: RunHeader) -> list[OutgoingMessage]:
        title = run_title(header.run)
        summary = run_summary(header)
        blocks = [_header(f":satellite_antenna: {title}", self._block_budget), *self._sections(escape_slack(summary))]
        if header.run.dashboard_url:
            blocks.append({
                "type": "actions",
                "elements": [{
                    "type": "button",
                    "text": {"type": "plain_text", "text": DASHBOARD_BUTTON},
                    "url": header.run.dashboard_url,
                }],
            })
        if len(blocks) > self._max_blocks or sum(map(_block_chars, blocks)) > self._block_budget:
            raise NotifierError("Slack message limits cannot fit the run header")
        return [self._message(blocks, (), f"{RUN_HEADER_TITLE} · {summary}", header.run)]

    def _redact(self, text: str) -> str:
        for secret in self._secrets:
            text = text.replace(secret, "[redacted]")
        return text

    def _filter_http_log(self, record: logging.LogRecord) -> logging.LogRecord:
        original = record.getMessage()
        redacted = self._redact(original)
        if redacted == original:
            return record
        safe_record = copy(record)
        safe_record.msg, safe_record.args = redacted, ()
        return safe_record

    def _post(self, payload: dict) -> str | None:
        def log_filter(record: logging.LogRecord) -> logging.LogRecord:
            return self._filter_http_log(record)

        for attempt in range(self._max_retries + 1):
            try:
                # urllib3 DEBUG 로그에는 웹훅 경로가 들어간다.
                _HTTP_LOG.addFilter(log_filter)
                try:
                    response = self._session.post(self._webhook_url, json=payload, timeout=self._timeout)
                finally:
                    _HTTP_LOG.removeFilter(log_filter)
            except (requests.ConnectionError, requests.Timeout) as exc:
                error = f"Slack request failed: {type(exc).__name__}"
                delay = 2 ** attempt
            except requests.RequestException as exc:
                return f"Slack request failed: {type(exc).__name__}"
            else:
                status = response.status_code
                if status == 200:
                    return None
                error = f"Slack HTTP {status}: {self._redact(response.text)[:200]}"
                if status == 429:
                    try:
                        delay = float(response.headers.get("Retry-After", 1))
                    except (ValueError, TypeError):
                        delay = 1
                    if not math.isfinite(delay) or delay < 0:
                        delay = 1
                elif 500 <= status < 600:
                    delay = 2 ** attempt
                else:
                    return error
            if attempt < self._max_retries:
                self._sleep(delay)
        return error

    def deliver(self, messages: Sequence[OutgoingMessage]) -> DeliveryReport:
        if self._webhook_url is None:
            raise NotifierError("SLACK_WEBHOOK_URL is required for delivery")
        pending = Counter(key for message in messages for key in set(message.alert_keys))
        delivered = set()
        for index, message in enumerate(messages):
            if index:
                self._sleep(self._min_interval)
            error = self._post(message.payload)
            if error is not None:
                _LOG.warning("Slack message %d failed: %s", index + 1, error)
                return DeliveryReport(index, delivered, error)
            for key in set(message.alert_keys):
                pending[key] -= 1
                if pending[key] == 0:
                    delivered.add(key)
        return DeliveryReport(len(messages), delivered, None)


def create_notifier(
    channel: str,
    *,
    environ: Mapping[str, str] | None = None,
    session=None,
    sleep=time.sleep,
) -> Notifier:
    if channel == CHANNEL_SLACK:
        return SlackNotifier.from_env(environ, session=session, sleep=sleep)
    raise ValueError("Unsupported notifier channel")
