"""How a Windows check reads the host: a small read-only facts interface.

A check asks the collector for one fact at a time (a security-policy value, a privilege's
holders, a registry DWORD, the local users, a group's members). :class:`WindowsCollector`
reads the live host (registry, ``secedit`` export, PowerShell); :class:`FakeCollector`
answers from canned values, so the checks are unit-tested on any OS with no Windows. The
collector reads only. It never reads a password hash, an SNMP community string or any other
secret value.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel, ConfigDict


class LocalUser(BaseModel):
    """A local Windows account, with no secret."""

    model_config = ConfigDict(frozen=True)

    name: str
    sid: str
    enabled: bool

    @property
    def rid(self) -> int | None:
        """The relative identifier (the number after the last ``-`` of the SID)."""
        tail = self.sid.rsplit("-", 1)[-1]
        return int(tail) if tail.isdigit() else None


class ShareInfo(BaseModel):
    """A file share, with no secret."""

    model_config = ConfigDict(frozen=True)

    name: str
    path: str
    allows_everyone: bool
    """Whether the share grants any access to the Everyone group."""


class Collector(ABC):
    """Read-only access to the Windows settings the checks judge."""

    @abstractmethod
    def os_version(self) -> str:
        """The Windows version string (carries no secret)."""

    @abstractmethod
    def policy(self, key: str) -> str | None:
        """A value from the security policy's ``[System Access]`` / ``[Kerberos Policy]``
        (a ``secedit`` export), or ``None`` when it is not set."""

    @abstractmethod
    def privilege_holders(self, right: str) -> tuple[str, ...]:
        """The accounts or SIDs granted a user right (``[Privilege Rights]``), or ``()``."""

    @abstractmethod
    def registry_dword(self, path: str, name: str) -> int | None:
        """A REG_DWORD value under ``HKLM\\<path>``, or ``None`` when it does not exist."""

    @abstractmethod
    def local_users(self) -> tuple[LocalUser, ...]:
        """The local user accounts."""

    @abstractmethod
    def group_members(self, sid: str) -> tuple[str, ...]:
        """The members of a local group named by its SID (e.g. ``S-1-5-32-544``)."""

    @abstractmethod
    def service_state(self, name: str) -> tuple[str, str] | None:
        """``(state, start_mode)`` for a service (e.g. ``("Running", "Auto")``), or ``None``
        when it is not installed."""

    @abstractmethod
    def shares(self) -> tuple[ShareInfo, ...]:
        """The file shares on the host."""

    @abstractmethod
    def registry_subkeys(self, path: str) -> tuple[str, ...]:
        """The names of the subkeys under ``HKLM\\<path>``, or ``()`` when it does not exist."""

    @abstractmethod
    def registry_value_names(self, path: str) -> tuple[str, ...]:
        """The value names under ``HKLM\\<path>``, or ``()``. Used to tell whether a value is
        present without reading it (an SNMP community string, say, is never read)."""


class FakeCollector(Collector):
    """A collector that answers from canned values, for unit tests.

    An absent security-policy or registry value reads as "not set" (``None``), the real
    Windows state; an absent privilege or group reads as empty. This lets a test set up only
    the state it cares about.
    """

    def __init__(
        self,
        *,
        os_version: str = "Windows Server 2022 (build 20348)",
        policy: dict[str, str] | None = None,
        privileges: dict[str, tuple[str, ...]] | None = None,
        registry: dict[str, int] | None = None,
        users: tuple[LocalUser, ...] = (),
        groups: dict[str, tuple[str, ...]] | None = None,
        services: dict[str, tuple[str, str]] | None = None,
        shares: tuple[ShareInfo, ...] = (),
        subkeys: dict[str, tuple[str, ...]] | None = None,
        value_names: dict[str, tuple[str, ...]] | None = None,
    ) -> None:
        self._os_version = os_version
        self._policy = policy or {}
        self._privileges = privileges or {}
        self._registry = registry or {}
        self._users = users
        self._groups = groups or {}
        self._services = services or {}
        self._shares = shares
        self._subkeys = subkeys or {}
        self._value_names = value_names or {}

    @staticmethod
    def registry_key(path: str, name: str) -> str:
        """The key the ``registry`` dict uses for one value: ``"path||name"``."""
        return f"{path}||{name}"

    def os_version(self) -> str:
        return self._os_version

    def policy(self, key: str) -> str | None:
        return self._policy.get(key)

    def privilege_holders(self, right: str) -> tuple[str, ...]:
        return self._privileges.get(right, ())

    def registry_dword(self, path: str, name: str) -> int | None:
        return self._registry.get(self.registry_key(path, name))

    def local_users(self) -> tuple[LocalUser, ...]:
        return self._users

    def group_members(self, sid: str) -> tuple[str, ...]:
        return self._groups.get(sid, ())

    def service_state(self, name: str) -> tuple[str, str] | None:
        return self._services.get(name)

    def shares(self) -> tuple[ShareInfo, ...]:
        return self._shares

    def registry_subkeys(self, path: str) -> tuple[str, ...]:
        return self._subkeys.get(path, ())

    def registry_value_names(self, path: str) -> tuple[str, ...]:
        return self._value_names.get(path, ())


class WindowsCollector(Collector):
    """Reads the live Windows host. Works only on Windows.

    The security policy is read once with ``secedit /export``; registry values come from
    ``winreg``; the local users and group members come from PowerShell. Each read is its own
    call, so a failure to read one fact costs only the item that needs it (the run guards
    each check).
    """

    def __init__(self) -> None:
        import os

        if os.name != "nt":  # pragma: no cover - the CLI checks this before constructing
            raise RuntimeError("the Windows audit runs on Windows only")
        self._policy_cache: dict[str, dict[str, str]] | None = None

    # -- security policy ------------------------------------------------------------------

    def _export(self) -> dict[str, dict[str, str]]:  # pragma: no cover - Windows only
        if self._policy_cache is not None:
            return self._policy_cache
        import subprocess
        import tempfile
        from pathlib import Path

        sections: dict[str, dict[str, str]] = {}
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "secpol.cfg"
            subprocess.run(
                ["secedit", "/export", "/cfg", str(cfg), "/quiet"],
                check=True,
                capture_output=True,
                timeout=120,
            )
            text = cfg.read_text(encoding="utf-16")
        current = ""
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("[") and line.endswith("]"):
                current = line[1:-1]
                sections.setdefault(current, {})
            elif "=" in line and current:
                key, _, value = line.partition("=")
                sections[current][key.strip()] = value.strip()
        self._policy_cache = sections
        return sections

    def os_version(self) -> str:  # pragma: no cover - Windows only
        try:
            name = self.registry_sz(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName")
            build = self.registry_sz(
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuild"
            )
            if name:
                return f"{name} (build {build})" if build else name
        except Exception:
            pass
        import platform

        return platform.platform()

    def policy(self, key: str) -> str | None:  # pragma: no cover - Windows only
        sections = self._export()
        for section in ("System Access", "Kerberos Policy"):
            if key in sections.get(section, {}):
                return sections[section][key]
        return None

    def privilege_holders(self, right: str) -> tuple[str, ...]:  # pragma: no cover - Win only
        value = self._export().get("Privilege Rights", {}).get(right)
        if not value:
            return ()
        return tuple(part.strip().lstrip("*") for part in value.split(",") if part.strip())

    # -- registry -------------------------------------------------------------------------

    def _query(self, path: str, name: str) -> Any:  # pragma: no cover - Windows only
        import sys

        if sys.platform != "win32":
            return None
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                value, _ = winreg.QueryValueEx(key, name)
                return value
        except FileNotFoundError:
            return None

    def registry_dword(self, path: str, name: str) -> int | None:  # pragma: no cover - Win
        value = self._query(path, name)
        if value is None:
            return None
        try:
            return int(value)
        except (TypeError, ValueError):
            return None

    def registry_sz(self, path: str, name: str) -> str | None:  # pragma: no cover - Win only
        value = self._query(path, name)
        return None if value is None else str(value)

    # -- accounts and groups (PowerShell) -------------------------------------------------

    def _powershell(self, command: str) -> Any:  # pragma: no cover - Windows only
        import json
        import subprocess

        completed = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                f"{command} | ConvertTo-Json -Compress -Depth 3",
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        output = completed.stdout.strip()
        if not output:
            return []
        data = json.loads(output)
        return data if isinstance(data, list) else [data]

    def local_users(self) -> tuple[LocalUser, ...]:  # pragma: no cover - Windows only
        rows = self._powershell("Get-LocalUser | Select-Object Name,Enabled,SID")
        users = []
        for row in rows:
            sid = row.get("SID")
            sid = sid.get("Value") if isinstance(sid, dict) else sid
            users.append(
                LocalUser(name=row.get("Name", ""), sid=str(sid), enabled=bool(row.get("Enabled")))
            )
        return tuple(users)

    def group_members(self, sid: str) -> tuple[str, ...]:  # pragma: no cover - Windows only
        command = (
            f"$g = Get-LocalGroup -SID '{sid}'; "
            "Get-LocalGroupMember -Group $g.Name | Select-Object Name"
        )
        rows = self._powershell(command)
        return tuple(str(row.get("Name", "")) for row in rows if row.get("Name"))

    def service_state(self, name: str) -> tuple[str, str] | None:  # pragma: no cover - Win
        rows = self._powershell(
            f"Get-CimInstance Win32_Service -Filter \"Name='{name}'\" | "
            "Select-Object State,StartMode"
        )
        if not rows:
            return None
        row = rows[0]
        return str(row.get("State", "")), str(row.get("StartMode", ""))

    def shares(self) -> tuple[ShareInfo, ...]:  # pragma: no cover - Windows only
        command = (
            "Get-SmbShare | ForEach-Object { "
            "$everyone = @(Get-SmbShareAccess -Name $_.Name | "
            "Where-Object { $_.AccountName -eq 'Everyone' }).Count -gt 0; "
            "[pscustomobject]@{ Name=$_.Name; Path=$_.Path; Everyone=$everyone } }"
        )
        rows = self._powershell(command)
        return tuple(
            ShareInfo(
                name=str(row.get("Name", "")),
                path=str(row.get("Path", "")),
                allows_everyone=bool(row.get("Everyone")),
            )
            for row in rows
        )

    def registry_subkeys(self, path: str) -> tuple[str, ...]:  # pragma: no cover - Windows
        import sys

        if sys.platform != "win32":
            return ()
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                count = winreg.QueryInfoKey(key)[0]
                return tuple(winreg.EnumKey(key, i) for i in range(count))
        except FileNotFoundError:
            return ()

    def registry_value_names(self, path: str) -> tuple[str, ...]:  # pragma: no cover - Win
        import sys

        if sys.platform != "win32":
            return ()
        import winreg

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                count = winreg.QueryInfoKey(key)[1]
                return tuple(winreg.EnumValue(key, i)[0] for i in range(count))
        except FileNotFoundError:
            return ()
