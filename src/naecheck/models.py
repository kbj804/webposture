"""Shared data models.

Probes produce :class:`Observation` (raw facts), checks turn observations into
:class:`Finding` (a verdict), and a :class:`Report` bundles the findings.
Keeping observation and judgement apart lets the judgement be tested without a network.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "0.2"


class Status(StrEnum):
    """Verdict for one check. Wording follows the KISA guide (양호 / 취약)."""

    PASS = "양호"
    FAIL = "취약"
    NOT_APPLICABLE = "해당 없음"
    UNKNOWN = "점검 불가"


class Severity(StrEnum):
    HIGH = "상"
    MEDIUM = "중"
    LOW = "하"


class Target(BaseModel):
    """A host the user asked about, before ownership has been verified."""

    model_config = ConfigDict(frozen=True)

    host: str
    """Host to scan, e.g. ``www.example.co.kr`` (lower-case, ASCII/punycode)."""

    domain: str
    """Registrable domain that ownership is verified for, e.g. ``example.co.kr``."""


class Observation(BaseModel):
    """Raw facts collected by one probe. No verdicts here."""

    probe: str
    data: dict[str, Any] = Field(default_factory=dict)
    error: str | None = None


class Finding(BaseModel):
    """Verdict for one check, with the evidence it is based on."""

    id: str
    title: str
    status: Status
    severity: Severity
    summary: str = ""
    """One Korean sentence saying what was seen. Values that came from the server are
    wrapped in backticks by :func:`naecheck.checks.quote`, so the text is safe in Markdown."""

    observed: dict[str, Any] = Field(default_factory=dict)
    kisa_web: list[str] = Field(default_factory=list)
    kisa_web_related: list[str] = Field(default_factory=list)
    isms_p: list[str] = Field(default_factory=list)
    remediation: str | None = None


class SkippedCheck(BaseModel):
    """A check this version does not run yet. Listed so that silence is not read as a pass."""

    id: str
    title: str
    reason: str


class RequestRecord(BaseModel):
    """One connection the scan made. The report lists them all, so the owner can match
    them against the server's access log."""

    method: str
    url: str
    address: str
    status: int | None = None
    error: str | None = None


class Report(BaseModel):
    """Result of one scan. ``schema_version`` pins the JSON format for the skill and MCP server."""

    schema_version: str = SCHEMA_VERSION
    tool_version: str
    standards_version: str = ""
    host: str
    domain: str
    scanned_at: datetime
    ownership_checked_at: datetime
    findings: list[Finding] = Field(default_factory=list)
    skipped: list[SkippedCheck] = Field(default_factory=list)
    requests: list[RequestRecord] = Field(default_factory=list)
    notes: list[str] = Field(default_factory=list)
    """Things the reader should know before trusting the verdicts, e.g. a redirect to
    another host or a CDN in front of the server."""

    pqc_score: int | None = None
    pqc_grade: str | None = None
