"""파일 교체 재시도(Windows에서 방금 쓴 파일이 잠깐 잠기는 PermissionError). 실제 잠금 대신 os.replace를 가짜로 바꾼다."""

import pytest

from vuln_radar import fsutil


def _flaky(monkeypatch, failures):
    calls, real = [], fsutil.os.replace

    def replace(source, target):
        calls.append((source, target))
        if len(calls) <= failures:
            raise PermissionError(32, "다른 프로세스가 파일을 사용 중")
        real(source, target)

    monkeypatch.setattr(fsutil.os, "replace", replace)
    return calls


def test_replace_retries_a_briefly_locked_file(tmp_path, monkeypatch):
    source, target = tmp_path / "tmp", tmp_path / "state.json"
    source.write_text("new", encoding="utf-8")
    target.write_text("old", encoding="utf-8")
    calls, waits = _flaky(monkeypatch, 2), []
    fsutil.replace_file(source, target, sleep=waits.append)
    assert target.read_text(encoding="utf-8") == "new" and len(calls) == 3
    assert waits == [fsutil.REPLACE_DELAY, fsutil.REPLACE_DELAY * 2]


def test_replace_gives_up_after_the_last_attempt(tmp_path, monkeypatch):
    source, target = tmp_path / "tmp", tmp_path / "state.json"
    source.write_text("new", encoding="utf-8")
    target.write_text("old", encoding="utf-8")
    calls, waits = _flaky(monkeypatch, 99), []
    with pytest.raises(PermissionError):
        fsutil.replace_file(source, target, attempts=3, sleep=waits.append)
    assert len(calls) == 3 and len(waits) == 2 and target.read_text(encoding="utf-8") == "old"


def test_other_errors_are_not_retried(tmp_path):
    waits = []
    with pytest.raises(FileNotFoundError):
        fsutil.replace_file(tmp_path / "missing", tmp_path / "state.json", sleep=waits.append)
    assert waits == []
