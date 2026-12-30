"""What an inspection records: one verdict per guide item and server."""

from __future__ import annotations

import re
from datetime import datetime
from enum import StrEnum
from typing import Final, Literal

from pydantic import BaseModel, ConfigDict, Field

from webposture.i18n import tr

INSPECTION_KIND: Final = "webposture-inspection"
INSPECTION_SCHEMA_VERSION: Final = "0.1"

MAX_EVIDENCE: Final = 12
MAX_EVIDENCE_CHARACTERS: Final = 2000
"""An evidence line longer than this is cut. No configuration line worth quoting is longer,
and a result must stay small enough to read."""
"""Evidence lines kept for one verdict. The rest is counted, not listed."""


class ItemStatus(StrEnum):
    """The verdict on one guide item. The values are part of the JSON output."""

    PASS = "pass"
    FAIL = "fail"
    REVIEW = "review"
    """The configuration was read, but the item turns on a judgment only the operator can
    make, such as whether a proxy setting is needed. The evidence is listed."""

    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"


def item_status_label(status: ItemStatus) -> str:
    """The status as a person reads it."""
    return {
        ItemStatus.PASS: tr("양호", "Pass"),
        ItemStatus.FAIL: tr("취약", "Fail"),
        ItemStatus.REVIEW: tr("확인 필요", "Needs review"),
        ItemStatus.NOT_APPLICABLE: tr("해당 없음", "Not applicable"),
        ItemStatus.UNKNOWN: tr("점검 불가", "Could not check"),
    }[status]


class ServerKind(StrEnum):
    NGINX = "nginx"
    APACHE = "apache"
    TOMCAT = "tomcat"
    IIS = "iis"


SERVER_NAMES: Final[dict[ServerKind, str]] = {
    ServerKind.NGINX: "Nginx",
    ServerKind.APACHE: "Apache",
    ServerKind.TOMCAT: "Tomcat",
    ServerKind.IIS: "IIS",
}

GUIDE_TARGETS: Final[dict[str, tuple[str, ...]]] = {
    "WEB-01": ("Tomcat", "JEUS"),
    "WEB-02": ("Tomcat", "IIS", "JEUS"),
    "WEB-03": ("Tomcat", "IIS", "JEUS"),
    "WEB-05": ("Apache", "Tomcat", "Nginx", "IIS", "WebtoB"),
    "WEB-06": ("Apache", "Tomcat", "Nginx", "IIS", "WebtoB"),
    "WEB-08": ("Apache", "Tomcat", "Nginx", "IIS", "JEUS", "WebtoB"),
    "WEB-09": ("Apache", "Tomcat", "Nginx", "IIS", "JEUS", "WebtoB"),
    "WEB-10": ("Apache", "Tomcat", "Nginx", "IIS", "JEUS", "WebtoB"),
    "WEB-11": ("Apache", "Tomcat", "Nginx", "IIS", "JEUS", "WebtoB"),
    "WEB-12": ("Apache", "Tomcat", "Nginx", "IIS", "JEUS", "WebtoB"),
    "WEB-13": ("Tomcat", "IIS", "JEUS"),
    "WEB-14": ("Apache", "Tomcat", "Nginx", "IIS", "JEUS", "WebtoB"),
    "WEB-15": ("Tomcat", "IIS", "JEUS"),
    "WEB-17": ("Apache", "Tomcat", "Nginx", "WebtoB"),
    "WEB-19": ("Apache", "Tomcat", "Nginx", "IIS", "WebtoB"),
    "WEB-23": ("Tomcat",),
    "WEB-24": ("Apache", "Tomcat", "Nginx", "IIS", "JEUS", "WebtoB"),
    "WEB-25": ("Apache", "Tomcat", "Nginx", "IIS", "JEUS", "WebtoB"),
    "WEB-26": ("Apache", "Tomcat", "Nginx", "IIS", "JEUS", "WebtoB"),
}
"""The servers the guide names as the target of each item an inspection judges.

Taken from the "대상" line of each item in the 2026 edition of the guide. JEUS and WebtoB
are named here but not inspected yet."""

INSPECTED_CODES: Final[tuple[str, ...]] = tuple(GUIDE_TARGETS)


def targets(code: str, kind: ServerKind) -> bool:
    """Whether the guide names this kind of server as a target of the item."""
    return SERVER_NAMES[kind] in GUIDE_TARGETS.get(code, ())


class Verdict(BaseModel):
    """The verdict on one guide item for one server."""

    model_config = ConfigDict(frozen=True)

    code: str
    server: ServerKind
    status: ItemStatus
    summary: str
    evidence: tuple[str, ...] = ()
    """The lines of configuration, file modes and other facts the verdict rests on.
    Passwords and other secrets are never copied here."""


class ServerInfo(BaseModel):
    """One server whose configuration was read."""

    model_config = ConfigDict(frozen=True)

    kind: ServerKind
    config: str
    """The main configuration file, or for Tomcat its base directory."""

    version: str | None = None
    files: int = 0
    """How many configuration files were read."""


class Inspection(BaseModel):
    """The result of ``webposture inspect``."""

    kind: Literal["webposture-inspection"] = INSPECTION_KIND
    schema_version: str = INSPECTION_SCHEMA_VERSION
    tool_version: str
    inspected_at: datetime
    language: str
    hostname: str
    """The name of the machine the inspection ran on. It is not checked against any
    domain."""

    servers: tuple[ServerInfo, ...] = ()
    verdicts: tuple[Verdict, ...] = ()
    notes: tuple[str, ...] = Field(default=())


_ORDER: Final = (
    ItemStatus.FAIL,
    ItemStatus.REVIEW,
    ItemStatus.UNKNOWN,
    ItemStatus.PASS,
    ItemStatus.NOT_APPLICABLE,
)


def combine(statuses: list[ItemStatus]) -> ItemStatus:
    """One status for an item judged on several servers: the worst of them."""
    for status in _ORDER:
        if status in statuses:
            return status
    return ItemStatus.UNKNOWN


_USERINFO: Final = re.compile(r"(://)[^/]{0,200}@")
_QUERY: Final = re.compile(r"(://[^\s?]{0,2000}\?)\S*")
_SECRET_WORD: Final = r"(?:secret|passw(?:or)?d|pwd|token|key|auth|credential)"
_VALUE: Final = r"(\"[^\"]*\"|'[^']*'|[^\s,\]\"']+)"
# The repeats before a secret word are bounded. Unbounded, a line of some ten thousand
# characters with no secret in it takes these patterns seconds: every position is tried as
# a start and each try runs to the end of the line.
_ASSIGNED: Final = re.compile(
    rf"([\w.-]{{0,64}}{_SECRET_WORD}[\w.-]{{0,64}}\s*=\s*){_VALUE}", re.IGNORECASE
)
_FLAGGED: Final = re.compile(
    rf"((?:--?[\w-]{{0,64}}{_SECRET_WORD}[\w-]{{0,64}}|(?i:authorization))\s+){_VALUE}",
    re.IGNORECASE,
)
_VARIABLE: Final = re.compile(
    rf"(\b[A-Z0-9_]{{0,64}}(?:{_SECRET_WORD.upper()})[A-Z0-9_]{{0,64}}\s+){_VALUE}"
)
_ENVIRONMENT: Final = re.compile(r"\b((?:E|env)=[^:,\]\s]{1,256}:)[^,\]\s]+", re.IGNORECASE)
_PIPED: Final = re.compile(r"(\"?\|\s*\$?\s*[^\s\"]+)[^\"]*")


def redact(line: str) -> str:
    """The line without the secrets a configuration line may carry.

    The user name and password of a URL, the query string of a URL, the value that
    follows a name with ``secret``, ``password``, ``token``, ``key`` and the like in it,
    and values a rewrite rule puts into the environment are replaced. The value counts as
    following when it comes after ``=``, after a command line flag or after a name in
    capitals, as an environment variable has. This is a net for
    the common places a secret sits in a web server configuration, not a guarantee.
    """
    line = _USERINFO.sub(r"\1***@", line)
    line = _QUERY.sub(r"\1***", line)
    line = _ENVIRONMENT.sub(r"\1***", line)
    for pattern in (_ASSIGNED, _FLAGGED, _VARIABLE):
        line = pattern.sub(r"\1***", line)
    return line


def piped(target: str) -> str:
    """A log target that is a pipe, cut down to the program: its arguments may hold secrets."""
    return _PIPED.sub(r"\1 ...", target, count=1)


def cut(lines: list[str]) -> tuple[str, ...]:
    """At most :data:`MAX_EVIDENCE` evidence lines, with a count of the ones left out.

    Credentials inside a URL are replaced on the way.
    """
    # A line is cut before it is masked: a secret past the cut is gone with the rest, and
    # one that the cut goes through still follows its name and is masked.
    lines = [
        redact(
            line if len(line) <= MAX_EVIDENCE_CHARACTERS else line[:MAX_EVIDENCE_CHARACTERS] + "…"
        )
        for line in lines
    ]
    if len(lines) <= MAX_EVIDENCE:
        return tuple(lines)
    left = len(lines) - MAX_EVIDENCE
    return (*lines[:MAX_EVIDENCE], tr(f"외 {left}건", f"and {left} more"))


def hold_back(verdict: Verdict, gaps: list[str]) -> Verdict:
    """A pass that rests on a configuration read only in part becomes "could not check".

    ``gaps`` says what was not read. So does a "not applicable" that a server module
    gives because it found no use of a feature: the use may be in the part not read.
    Any other verdict stands: what was read is enough to fail an item or to ask for a
    review, but not to pass it.
    """
    if not gaps or verdict.status not in {ItemStatus.PASS, ItemStatus.NOT_APPLICABLE}:
        return verdict
    reasons = redact("; ".join(gaps[:3]))
    return Verdict(
        code=verdict.code,
        server=verdict.server,
        status=ItemStatus.UNKNOWN,
        summary=tr(
            f"설정의 일부를 읽지 못해 양호로 판정하지 않았습니다({reasons}). 읽은 범위에서는 "
            f"다음과 같습니다: {verdict.summary}",
            f"Part of the configuration was not read, so the item is not judged a pass "
            f"({reasons}). Within what was read: {verdict.summary}",
        ),
        evidence=verdict.evidence,
    )
