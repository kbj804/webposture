"""Read a Cisco IOS ``show running-config`` into a small set of facts.

The audit reads a saved configuration file; it opens no connection to a device. The parser
is deliberately shallow: Cisco groups settings by indentation under a column-0 header (an
interface or a ``line`` section), so this splits the text into global lines and those
sections and offers a few lookups. It does not model the whole grammar.

A running-config omits most settings left at their default, so "a line is absent" does not
by itself mean a feature is off; the checks decide per item, and
:data:`~webposture.netaudit.config.CiscoConfig.has_all` tells whether the input came from
``show running-config all`` (which lists defaults too).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


def mask_secret(line: str) -> str:
    """Hide a password, hash, key or SNMP community string in a line kept as evidence.

    The verdict keeps the directive but never the secret, so a reader sees that a community
    string, key or password is set, not its value. Every evidence line a finding carries is
    run through this (see :func:`~webposture.netaudit.model.finding`), so a check that forgot
    to mask a line still cannot leak a secret.
    """
    patterns = [
        # SNMP community on a community, host or trap line.
        (r"(snmp-server\s+community\s+)(\S+)", r"\1<redacted>"),
        (
            r"(snmp-server\s+host\s+\S+(?:\s+(?:vrf\s+\S+|informs|traps|udp-port\s+\d+))*"
            r"\s+version\s+(?:1|2c|3(?:\s+\S+){0,2})\s+)(\S+)",
            r"\1<redacted>",
        ),
        (r"(snmp-server\s+host\s+(?:\d{1,3}\.){3}\d{1,3}\s+)(\S+)\s*$", r"\1<redacted>"),
        # SNMPv3 auth and priv keys (snmp-server user ...).
        (r"(\bauth\s+(?:sha\d*|md5)\s+)(\S+)", r"\1<redacted>"),
        (r"(\bpriv\s+(?:aes(?:\s+\d+)?|3des|des)\s+)(\S+)", r"\1<redacted>"),
        # Passwords, enable/user secrets and keys.
        (r"(\bsecret\b\s+(?:\d+\s+)?)(\S+)", r"\1<redacted>"),
        (r"(\bpassword\b\s+(?:\d+\s+)?)(\S+)", r"\1<redacted>"),
        (r"(\bkey\s+(?:\d+\s+)?)(\S+)", r"\1<redacted>"),
    ]
    out = line
    for pat, repl in patterns:
        out = re.sub(pat, repl, out, flags=re.IGNORECASE)
    return out


@dataclass(frozen=True)
class Section:
    """A column-0 header line and the indented lines under it."""

    header: str
    body: tuple[str, ...]

    def has(self, pattern: str) -> bool:
        rx = re.compile(pattern, re.IGNORECASE)
        return any(rx.search(line) for line in self.body)

    def find(self, pattern: str) -> list[str]:
        rx = re.compile(pattern, re.IGNORECASE)
        return [line for line in self.body if rx.search(line)]


@dataclass
class CiscoConfig:
    """Facts read from a ``show running-config``."""

    raw: str
    lines: tuple[str, ...] = ()
    globals: tuple[str, ...] = ()
    sections: tuple[Section, ...] = ()
    has_all: bool = False
    extra: dict[str, bool] = field(default_factory=dict)

    @classmethod
    def parse(cls, text: str) -> CiscoConfig:
        lines: list[str] = []
        for raw_line in text.splitlines():
            line = raw_line.rstrip()
            if not line.strip() or line.strip() == "!":
                continue
            lines.append(line)
        globals_: list[str] = []
        sections: list[Section] = []
        current: str | None = None
        body: list[str] = []

        def flush() -> None:
            nonlocal current, body
            if current is not None:
                sections.append(Section(header=current, body=tuple(body)))
            current, body = None, []

        for line in lines:
            if line[:1].isspace():
                if current is not None:
                    body.append(line.strip())
                else:
                    globals_.append(line.strip())
            else:
                flush()
                stripped = line.strip()
                # Interface and line sections carry indented settings; keep them as sections.
                if stripped.startswith(
                    ("interface ", "line ", "router ", "class-map", "policy-map")
                ):
                    current = stripped
                else:
                    globals_.append(stripped)
        flush()
        # "show running-config all" lists defaults, so absent lines can be trusted less.
        has_all = any("no ip source-route" in g or "service pad" in g for g in globals_) and any(
            "no " in g for g in globals_
        )
        return cls(
            raw=text,
            lines=tuple(lines),
            globals=tuple(globals_),
            sections=tuple(sections),
            has_all=False if not text.strip() else has_all,
        )

    # --- lookups ---------------------------------------------------------------------------

    def has(self, pattern: str) -> bool:
        """Whether any line (global or inside a section) matches the regex."""
        rx = re.compile(pattern, re.IGNORECASE)
        return any(rx.search(line) for line in self.lines)

    def has_global(self, pattern: str) -> bool:
        rx = re.compile(pattern, re.IGNORECASE)
        return any(rx.search(line) for line in self.globals)

    def find_global(self, pattern: str) -> list[str]:
        rx = re.compile(pattern, re.IGNORECASE)
        return [line for line in self.globals if rx.search(line)]

    def find(self, pattern: str) -> list[str]:
        rx = re.compile(pattern, re.IGNORECASE)
        return [line for line in self.lines if rx.search(line)]

    def line_sections(self, kind: str) -> list[Section]:
        """The ``line con``/``vty``/``aux`` sections of the given kind (e.g. ``vty``)."""
        return [s for s in self.sections if re.match(rf"line\s+{kind}\b", s.header, re.IGNORECASE)]

    def interfaces(self) -> list[Section]:
        return [s for s in self.sections if s.header.lower().startswith("interface ")]

    def masked(self, lines: list[str]) -> list[str]:
        return [mask_secret(line) for line in lines]
