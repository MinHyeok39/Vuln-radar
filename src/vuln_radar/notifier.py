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
    RulesChangeNotice,
)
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
    @abstractmethod
    def render_alerts(self, alerts: Sequence[Alert]) -> list[OutgoingMessage]:
        """알림을 채널의 메시지 형식으로 변환한다."""

    @abstractmethod
    def render_baseline(self, notice: BaselineNotice) -> list[OutgoingMessage]:
        """기준선 요약을 채널의 메시지 형식으로 변환한다."""

    @abstractmethod
    def render_rules_change(self, notice: RulesChangeNotice) -> list[OutgoingMessage]:
        """매칭 규칙 버전이 바뀐 첫 실행의 전환·제외 요약을 채널의 메시지 형식으로 변환한다."""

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


class _Escaped(str):
    """이미 이스케이프한 mrkdwn. _fields가 다시 이스케이프하지 않는다."""


def compared_suffix(display: str | None, compared: str | None) -> str:
    """비교에 쓴 버전이 표시 버전과 다를 때만 붙이는 mrkdwn(" (비교 버전 `23.008.20470`)"). 같거나 없으면 빈 문자열."""
    if not compared or compared == display:
        return ""
    return f" (비교 버전 {_code(compared)})"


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

    def _alert_blocks(self, alert: Alert) -> Iterator[dict]:
        match, priority, asset = alert.match, alert.priority, alert.asset
        label = PRIORITY_LABELS[priority.priority]
        status = MATCH_LABELS[match.status]
        emoji = PRIORITY_EMOJI[priority.priority]
        yield _header(escape_slack(f"{emoji} {label} | {match.cve_id} | {asset.id}"), self._block_budget)

        flags = []
        if match.status == MATCH_REVIEW:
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

    def _message(
        self, blocks: list[dict], keys: tuple[tuple[str, str], ...], preview: str
    ) -> OutgoingMessage:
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

    def render_alerts(self, alerts: Sequence[Alert]) -> list[OutgoingMessage]:
        messages = []
        blocks = []
        previews = {}
        size = 0

        def flush() -> None:
            nonlocal blocks, previews, size
            messages.append(self._message(blocks, tuple(previews), "\n".join(previews.values())))
            blocks, previews, size = [], {}, 0

        for alert in alerts:
            alert_blocks = list(self._alert_blocks(alert))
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

    def render_baseline(self, notice: BaselineNotice) -> list[OutgoingMessage]:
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
        return [self._message(blocks, (), preview)]

    def render_rules_change(self, notice: RulesChangeNotice) -> list[OutgoingMessage]:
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
        return [self._message(blocks, (), preview)]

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
