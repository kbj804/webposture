"""File modes and owners, read with ``stat`` and nothing else."""

from __future__ import annotations

import glob
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from webposture import confine

POSIX = os.name == "posix"
"""Permission bits mean what the guide means by them only on a POSIX system."""


@dataclass(frozen=True)
class Entry:
    """One file or directory as ``ls -ld`` would show it."""

    path: str
    mode: int
    owner: str
    group: str
    is_dir: bool

    @property
    def text(self) -> str:
        """``/etc/nginx/nginx.conf (-rw-r--r-- root:root)``."""
        kind = stat.S_IFDIR if self.is_dir else stat.S_IFREG
        return f"{self.path} ({stat.filemode(kind | self.mode)} {self.owner}:{self.group})"

    def beyond(self, limit: int) -> bool:
        """Whether the entry grants a permission the ``limit`` mode does not."""
        return bool(self.mode & ~limit & 0o777)


def _user_name(uid: int) -> str:
    try:
        import pwd

        return pwd.getpwuid(uid).pw_name
    except (ImportError, KeyError):
        return str(uid)


def _group_name(gid: int) -> str:
    try:
        import grp

        return grp.getgrgid(gid).gr_name
    except (ImportError, KeyError):
        return str(gid)


def entry(path: Path | str) -> Entry | None:
    """The mode and owner of ``path`` (following symbolic links), or ``None`` when it is not there.

    A path that exists but cannot be looked at raises ``PermissionError``: the caller must
    not take a file it was not allowed to see for a file that is fine.
    """
    try:
        confine.check(path)
        info = os.stat(path)
    except (FileNotFoundError, NotADirectoryError, ValueError):
        return None
    except PermissionError:
        raise
    except OSError:
        return None
    return Entry(
        path=str(path),
        mode=stat.S_IMODE(info.st_mode),
        owner=_user_name(info.st_uid),
        group=_group_name(info.st_gid),
        is_dir=stat.S_ISDIR(info.st_mode),
    )


def entries(paths: list[Path | str] | list[Path] | list[str]) -> list[Entry]:
    """The entries of the paths that exist, each path once, in the order given."""
    seen: set[str] = set()
    found = []
    for path in paths:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        item = entry(path)
        if item is not None:
            found.append(item)
    return found


def closed_directories(pattern: str) -> list[str]:
    """Directories an include pattern goes through that this account may not list.

    ``glob`` leaves such a directory out without a word, so a pattern that matches
    nothing may hide files. A directory that does not exist is not reported.
    """
    directory = os.path.dirname(pattern)
    fixed = directory
    while glob.has_magic(fixed):
        fixed = os.path.dirname(fixed)
    candidates = [fixed]
    if fixed != directory:
        candidates += sorted(glob.glob(directory))
    closed = []
    for candidate in candidates:
        try:
            info = os.stat(candidate)
        except PermissionError:
            closed.append(candidate)
            continue
        except (OSError, ValueError):
            continue
        listable = os.access(candidate, os.R_OK | os.X_OK)
        if stat.S_ISDIR(info.st_mode) and not listable:
            closed.append(candidate)
    return closed
