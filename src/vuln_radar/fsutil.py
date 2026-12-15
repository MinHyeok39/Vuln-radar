"""파일 교체 도우미. 기록 파일은 같은 디렉터리 임시 파일에 쓴 뒤 바꿔 넣는다(쓰다 끊겨도 이전 파일이 남는다)."""

from __future__ import annotations

import os
import time
from collections.abc import Callable
from pathlib import Path

REPLACE_ATTEMPTS = 6
REPLACE_DELAY = 0.05  # 초. 시도마다 두 배(최대 약 1.6초 기다림)


def replace_file(source: str | Path, target: str | Path, *, attempts: int = REPLACE_ATTEMPTS,
                 sleep: Callable[[float], None] = time.sleep) -> None:
    """os.replace. Windows에서 백신·검색 색인이 방금 쓴 파일을 잠깐 열고 있으면 PermissionError(WinError 32)가
    나므로 몇 번 더 시도한다. 그래도 안 되면 그 예외를 그대로 낸다(리눅스 Actions에서는 나지 않는다)."""
    for attempt in range(attempts):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt == attempts - 1:
                raise
            sleep(REPLACE_DELAY * 2 ** attempt)
