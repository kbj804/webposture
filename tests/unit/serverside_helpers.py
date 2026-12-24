"""Helpers for the server-side inspection tests: files on disk and a made-up ``/proc``."""

from __future__ import annotations

from pathlib import Path

from webposture.serverside.model import ItemStatus, Verdict


def write(path: Path, text: str, mode: int = 0o640) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(mode)
    return path


def fake_proc(root: Path, *processes: tuple[int, list[str], int]) -> Path:
    """A ``/proc`` with the given ``(pid, command line, uid)`` processes."""
    proc = root / "proc"
    proc.mkdir(parents=True, exist_ok=True)
    for pid, command, uid in processes:
        directory = proc / str(pid)
        directory.mkdir()
        (directory / "cmdline").write_bytes(b"\0".join(part.encode() for part in command) + b"\0")
        (directory / "status").write_text(f"Name:\tx\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    return proc


def by_code(verdicts: list[Verdict]) -> dict[str, Verdict]:
    return {verdict.code: verdict for verdict in verdicts}


def statuses(verdicts: list[Verdict]) -> dict[str, ItemStatus]:
    return {verdict.code: verdict.status for verdict in verdicts}
