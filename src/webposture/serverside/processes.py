"""Which account the running server processes belong to, read from ``/proc``."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from pathlib import Path

from webposture.serverside.files import _user_name

PROC = Path("/proc")


@dataclass(frozen=True)
class Process:
    pid: int
    command: tuple[str, ...]
    uid: int

    @property
    def user(self) -> str:
        return _user_name(self.uid)

    @property
    def program(self) -> str:
        return Path(self.command[0]).name if self.command else ""


def _effective_uid(status: str) -> int | None:
    for line in status.splitlines():
        if line.startswith("Uid:"):
            fields = line.split()
            if len(fields) >= 3 and fields[2].isdigit():
                return int(fields[2])
    return None


def processes(proc: Path = PROC) -> list[Process]:
    """The processes this account can see. Empty where there is no ``/proc``."""
    found: list[Process] = []
    try:
        candidates = sorted(proc.iterdir(), key=lambda path: path.name)
    except OSError:
        return found
    for directory in candidates:
        if not directory.name.isdigit():
            continue
        with contextlib.suppress(OSError, UnicodeDecodeError):
            raw = (directory / "cmdline").read_bytes()
            uid = _effective_uid((directory / "status").read_text("utf-8"))
            command = tuple(part.decode("utf-8", "replace") for part in raw.split(b"\0") if part)
            if uid is not None and command:
                found.append(Process(int(directory.name), command, uid))
    return found


def nginx_workers(found: list[Process]) -> list[Process]:
    return [item for item in found if item.command[0].startswith("nginx: worker process")]


def apache_processes(found: list[Process]) -> list[Process]:
    return [item for item in found if item.program in {"apache2", "httpd"}]


def tomcat_processes(found: list[Process]) -> list[Process]:
    marker = "org.apache.catalina.startup.Bootstrap"
    return [item for item in found if marker in item.command]
