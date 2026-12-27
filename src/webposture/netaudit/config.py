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

_SNMP_HOST_RE = re.compile(r"(?i)^(\s*snmp-server\s+host\s+\S+)(.*)$")
_SNMP_USER_RE = re.compile(r"(?i)^(\s*snmp-server\s+user\s+\S+\s+\S+)(.*)$")


def _mask_snmp_user(line: str) -> str:
    """Redact the SNMPv3 auth and priv secrets on an ``snmp-server user`` line, failing closed.

    After ``auth`` or ``priv`` comes an algorithm (one or more tokens, e.g. ``sha``,
    ``sha-2 256``, ``aes 128``, ``des56``) and then the secret, and the spellings vary by
    platform. Rather than list every algorithm, this redacts the whole clause value (the
    algorithm and the secret together) up to the next clause (``priv``/``access``) or the end
    of the line. So an algorithm spelling this does not know still cannot leave the key
    exposed; over-redacting the algorithm name is harmless, a leaked key is not.
    """
    m = _SNMP_USER_RE.match(line)
    if not m:
        return line
    head, rest = m.group(1), m.group(2)
    toks = rest.split()
    kept: list[str] = []
    i, n = 0, len(toks)
    while i < n:
        if toks[i].lower() in ("auth", "priv"):
            kept.append(toks[i])
            i += 1
            span = False
            while i < n and toks[i].lower() not in ("priv", "access"):
                span = True
                i += 1
            if span:
                kept.append("<redacted>")
        else:
            kept.append(toks[i])
            i += 1
    tail = (" " + " ".join(kept)) if kept else ""
    return head + tail


def _mask_snmp_host(line: str) -> str:
    """Redact the community (or user) on an ``snmp-server host`` line, failing closed.

    The community on a host line has no preceding keyword: it is the first token after the
    host target and its optional ``vrf``/``informs``/``traps``/``udp-port``/``version``
    clauses, and its grammar varies by platform. Rather than trust a list of every clause,
    this keeps only the recognised structural tokens and redacts the first token it does not
    recognise together with everything after it. So a clause this does not know pushes the
    community into the redacted tail instead of leaking it; over-redacting a trailing keyword
    is harmless, a leaked community is not.
    """
    m = _SNMP_HOST_RE.match(line)
    if not m:
        return line
    head, rest = m.group(1), m.group(2)
    toks = rest.split()
    kept: list[str] = []
    i, n = 0, len(toks)
    while i < n:
        word = toks[i].lower()
        if word in ("vrf", "udp-port") and i + 1 < n:
            kept += [toks[i], toks[i + 1]]
            i += 2
        elif word in ("informs", "traps"):
            kept.append(toks[i])
            i += 1
        elif word == "version" and i + 1 < n:
            level = toks[i + 1].lower()
            kept += [toks[i], toks[i + 1]]
            i += 2
            if level == "3" and i < n and toks[i].lower() in ("auth", "noauth", "priv"):
                kept.append(toks[i])
                i += 1
        else:
            # First token that is not a known clause: the community or user. Redact it and
            # everything after it, so an unknown clause cannot hide a secret further along.
            kept.append("<redacted>")
            break
    tail = (" " + " ".join(kept)) if kept else ""
    return head + tail


def mask_secret(line: str) -> str:
    """Hide a password, hash, key or SNMP community string in a line kept as evidence.

    The verdict keeps the directive but never the secret, so a reader sees that a community
    string, key or password is set, not its value. Every evidence line a finding carries is
    run through this (see :func:`~webposture.netaudit.model.finding`), so a check that forgot
    to mask a line still cannot leak a secret. The only directives that ever reach evidence
    carry their secret after a keyword (``password``, ``secret``, ``key``, ``auth``,
    ``priv``) or are ``snmp-server`` lines; the host line, whose community is positional, is
    handled by :func:`_mask_snmp_host`, and the ``snmp-server user`` auth and priv secrets by
    :func:`_mask_snmp_user`, both of which fail closed.
    """
    out = _mask_snmp_user(_mask_snmp_host(line))
    patterns = [
        # SNMP community on a community or trap line.
        (r"(snmp-server\s+community\s+)(\S+)", r"\1<redacted>"),
        # SNMPv3 auth and priv keys on any other line (user lines are handled above).
        (r"(\bauth\s+(?:sha\d*|md5)\s+)(\S+)", r"\1<redacted>"),
        (r"(\bpriv\s+(?:aes(?:\s+\d+)?|3des|des)\s+)(\S+)", r"\1<redacted>"),
        # Passwords, enable/user secrets, keys and key strings.
        (r"(\bsecret\b\s+(?:\d+\s+)?)(\S+)", r"\1<redacted>"),
        (r"(\bpassword\b\s+(?:\d+\s+)?)(\S+)", r"\1<redacted>"),
        (r"(\bkey-string\s+)(\S+)", r"\1<redacted>"),
        (r"(\bkey\s+(?:\d+\s+)?)(\S+)", r"\1<redacted>"),
    ]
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
