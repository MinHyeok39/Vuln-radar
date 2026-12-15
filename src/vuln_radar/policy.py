"""알림 정책: 어떤 (우선순위, 매칭 상태)를 알릴지와 알림 채널. config.yaml의 ``notify`` 절을 읽는다.

    notify:
      channel: slack
      rules:
        urgent: [confirmed, review]
        high: [confirmed, review]
        medium: [confirmed]
        unscored: []
        low: []
      dashboard_url: https://example.github.io/vuln-radar/   # 선택. 머리 메시지의 "대시보드 열기" 버튼

우선순위 다섯 개를 모두 적어야 한다. 빈 목록이면 그 등급은 알리지 않는다.
dashboard_url은 https:// 주소여야 하고, 없으면 버튼을 넣지 않는다.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .models import MATCH_LABELS, PRIORITY_LABELS

CHANNEL_SLACK = "slack"
CHANNELS = frozenset({CHANNEL_SLACK})
"""지금 구현된 알림 채널. Teams나 디스코드를 붙이면 여기에 더한다."""
DASHBOARD_URL = re.compile(r"https://[^\s<>|`]{1,492}")


@dataclass(frozen=True)
class NotifyPolicy:
    channel: str = CHANNEL_SLACK
    rules: Mapping[str, frozenset[str]] = field(default_factory=dict)
    dashboard_url: str | None = None

    def should_notify(self, priority: str, status: str) -> bool:
        """이 우선순위·매칭 상태 조합을 알리는지."""
        if priority not in PRIORITY_LABELS:
            raise ValueError(f"unknown priority: {priority!r}")
        if status not in MATCH_LABELS:
            raise ValueError(f"unknown match status: {status!r}")
        return status in self.rules.get(priority, frozenset())


def load_policy(path: str | Path) -> NotifyPolicy:
    """config.yaml의 notify 절을 읽는다. 잘못된 값은 어떤 키인지 담은 ValueError."""
    with Path(path).open(encoding="utf-8") as stream:
        data = yaml.safe_load(stream)
    if not isinstance(data, dict) or not isinstance(data.get("notify"), dict):
        raise ValueError("notify: 필수 설정 항목입니다")
    notify = data["notify"]
    for key in notify:
        if key not in ("channel", "rules", "dashboard_url"):
            raise ValueError(f"notify.{key}: 알 수 없는 설정 항목입니다")

    channel = notify.get("channel")
    if channel not in CHANNELS:
        raise ValueError(f"notify.channel: {sorted(CHANNELS)} 중 하나여야 합니다")

    rules = notify.get("rules")
    if not isinstance(rules, dict):
        raise ValueError("notify.rules: 설정 항목을 매핑으로 지정해야 합니다")
    for key in rules:
        if key not in PRIORITY_LABELS:
            raise ValueError(f"notify.rules.{key}: 알 수 없는 우선순위입니다")
    parsed: dict[str, frozenset[str]] = {}
    for priority in PRIORITY_LABELS:
        if priority not in rules:
            raise ValueError(f"notify.rules.{priority}: 필수 설정 항목입니다")
        statuses = rules[priority]
        if statuses is None:
            statuses = []
        if not isinstance(statuses, list) or any(s not in MATCH_LABELS for s in statuses):
            raise ValueError(
                f"notify.rules.{priority}: {sorted(MATCH_LABELS)} 중에서 고른 목록이어야 합니다"
            )
        parsed[priority] = frozenset(statuses)
    dashboard_url = notify.get("dashboard_url")
    if dashboard_url is not None and (
        not isinstance(dashboard_url, str) or not DASHBOARD_URL.fullmatch(dashboard_url)
    ):
        raise ValueError("notify.dashboard_url: 공백 없는 https:// 주소여야 합니다(최대 500자)")
    return NotifyPolicy(channel=channel, rules=parsed, dashboard_url=dashboard_url)
