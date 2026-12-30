"""Read the local Unix settings the account checks look at, once.

Everything is read relative to a root (``/`` on a real host, a temporary tree in a test).
A file that is simply absent is not an error: the guide often treats an absent file as safe
(``/etc/securetty`` is gone on recent distributions, for instance). A file that exists but
cannot be read, usually for want of privilege, is recorded as a gap, and a pass that rests
on it is held back to "could not check".
"""

from __future__ import annotations

import stat as stat_module
from dataclasses import dataclass, field
from pathlib import Path

from webposture import confine
from webposture.osaudit.model import OsFamily


@dataclass
class StatInfo:
    mode: int  # permission bits only (st_mode & 0o7777)
    uid: int
    gid: int


@dataclass
class PasswdEntry:
    name: str
    password: str
    uid: int | None
    gid: int | None
    gecos: str
    home: str
    shell: str


@dataclass
class GroupEntry:
    name: str
    password: str
    gid: int | None
    members: list[str]


@dataclass
class Facts:
    """The settings read from one host, with what could not be read."""

    root: Path
    family: OsFamily = OsFamily.LINUX
    errors: dict[str, str] = field(default_factory=dict)
    _text: dict[str, str | None] = field(default_factory=dict)

    # --- low-level reads -----------------------------------------------------------------

    def _resolve(self, relpath: str) -> Path:
        return self.root / relpath.lstrip("/")

    def text(self, relpath: str) -> str | None:
        """The file's text, or ``None`` when it is absent or unreadable. An unreadable file
        (not a missing one) is also recorded in :attr:`errors`."""
        if relpath in self._text:
            return self._text[relpath]
        path = self._resolve(relpath)
        value: str | None = None
        try:
            confine.check(path)
            value = path.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            value = None
        except OSError as exc:
            value = None
            self.errors[relpath] = f"{relpath}: {exc.strerror or exc}"
        self._text[relpath] = value
        return value

    def lines(self, relpath: str) -> list[str] | None:
        text = self.text(relpath)
        return None if text is None else text.splitlines()

    def stat(self, relpath: str) -> StatInfo | None:
        """The permission bits and owner of a path, or ``None`` when absent/unreadable.

        Symbolic links are followed, so the permission items judge the file the path really
        points at, not the link's own mode. A broken link reads as absent."""
        path = self._resolve(relpath)
        try:
            confine.check(path)
            info = path.stat()
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError as exc:
            self.errors[relpath] = f"{relpath}: {exc.strerror or exc}"
            return None
        return StatInfo(mode=stat_module.S_IMODE(info.st_mode), uid=info.st_uid, gid=info.st_gid)

    def unreadable(self, *relpaths: str) -> list[str]:
        """The gap reasons among these paths (files that exist but could not be read)."""
        return [self.errors[p] for p in relpaths if p in self.errors]

    # --- parsed structures ---------------------------------------------------------------

    def passwd(self) -> list[PasswdEntry] | None:
        lines = self.lines("/etc/passwd")
        if lines is None:
            return None
        entries = []
        for line in lines:
            if not line.strip():
                continue
            parts = line.split(":")
            if len(parts) < 7:
                continue
            entries.append(
                PasswdEntry(
                    name=parts[0],
                    password=parts[1],
                    uid=_int(parts[2]),
                    gid=_int(parts[3]),
                    gecos=parts[4],
                    home=parts[5],
                    shell=parts[6],
                )
            )
        return entries

    def group(self) -> list[GroupEntry] | None:
        lines = self.lines("/etc/group")
        if lines is None:
            return None
        entries = []
        for line in lines:
            if not line.strip():
                continue
            parts = line.split(":")
            if len(parts) < 4:
                continue
            members = [m for m in parts[3].split(",") if m]
            entries.append(
                GroupEntry(name=parts[0], password=parts[1], gid=_int(parts[2]), members=members)
            )
        return entries

    def uid_names(self) -> dict[int, str]:
        """A map from UID to account name, from /etc/passwd (empty when it cannot be read)."""
        return {e.uid: e.name for e in (self.passwd() or []) if e.uid is not None}

    def kv(self, relpath: str) -> dict[str, str] | None:
        """A simple ``KEY value`` or ``key = value`` file as a dict (last value wins, lower
        case keys). ``None`` when the file is absent or unreadable."""
        lines = self.lines(relpath)
        if lines is None:
            return None
        values: dict[str, str] = {}
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            if "=" in line:
                key, _, value = line.partition("=")
            else:
                parts = line.split(None, 1)
                if len(parts) < 2:
                    continue
                key, value = parts[0], parts[1]
            values[key.strip().lower()] = value.strip()
        return values

    def stanza(self, relpath: str, name: str) -> dict[str, str] | None:
        """One stanza of an AIX-style file (``/etc/security/user`` and the like) as a dict.

        A stanza is a header ``name:`` at column 0 followed by indented ``attr = value``
        lines; keys are lower-cased. ``None`` when the file is absent or unreadable, an empty
        dict when the file has no such stanza.
        """
        lines = self.lines(relpath)
        if lines is None:
            return None
        values: dict[str, str] = {}
        current: str | None = None
        for raw in lines:
            stripped = raw.strip()
            if not stripped or stripped.startswith("*"):
                continue
            if not raw[:1].isspace() and stripped.endswith(":"):
                current = stripped[:-1].strip()
                continue
            if current == name and "=" in stripped:
                key, _, value = stripped.partition("=")
                values[key.strip().lower()] = value.strip()
        return values


def _int(value: str) -> int | None:
    try:
        return int(value)
    except ValueError:
        return None


def load(root: Path | str = "/", *, family: OsFamily = OsFamily.LINUX) -> Facts:
    return Facts(root=Path(root), family=family)
