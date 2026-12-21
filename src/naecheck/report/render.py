"""Render a :class:`naecheck.models.Report` as a Korean Markdown report or as JSON."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import cache
from importlib import resources
from typing import Any

import yaml
from jinja2 import Environment, PackageLoader, StrictUndefined

from naecheck import USER_AGENT
from naecheck.checks import quote
from naecheck.models import Finding, Report, Severity, Status
from naecheck.report.remediation import get_remediation

KST = timezone(timedelta(hours=9), "KST")
"""Korea has no daylight saving time, so a fixed offset is exact."""

TOP_FIXES = 3
_SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}


@dataclass(frozen=True)
class Fix:
    finding: Finding
    action: str | None
    nginx: str | None
    note: str | None


def cell(value: object) -> str:
    """Make text safe inside a Markdown table cell."""
    return " ".join(str(value).split()).replace("|", "\\|")


def kst(moment: datetime) -> str:
    return moment.astimezone(KST).strftime("%Y-%m-%d %H:%M")


def kisa_codes(finding: Finding) -> str:
    return ", ".join([*finding.kisa_web, *(f"{code} (관련)" for code in finding.kisa_web_related)])


@cache
def _names(filename: str) -> dict[str, str]:
    text = resources.files("naecheck.standards").joinpath(filename).read_text("utf-8")
    return {str(key): str(value) for key, value in yaml.safe_load(text)["items"].items()}


def _legend(codes: list[str], filename: str) -> list[str]:
    names = _names(filename)
    return [f"{code} {names[code]}" for code in dict.fromkeys(codes) if code in names]


def _fix(finding: Finding) -> Fix:
    remediation = get_remediation(finding.remediation)
    if remediation is None:
        return Fix(finding, None, None, None)
    nginx = remediation.nginx.rstrip() if remediation.nginx else None
    return Fix(finding, remediation.action.strip(), nginx, (remediation.note or "").strip() or None)


def fixes_for(report: Report) -> list[Fix]:
    """Failed checks, most severe first. The order within a severity follows the report."""
    failed = [finding for finding in report.findings if finding.status is Status.FAIL]
    failed.sort(key=lambda finding: _SEVERITY_ORDER[finding.severity])
    return [_fix(finding) for finding in failed]


def summary_counts(report: Report) -> dict[str, int]:
    counts = {status.name.lower(): 0 for status in Status}
    for finding in report.findings:
        counts[finding.status.name.lower()] += 1
    return counts


def fail_breakdown(report: Report) -> str:
    failed = [finding for finding in report.findings if finding.status is Status.FAIL]
    if not failed:
        return ""
    parts = [
        f"{severity.value} {count}"
        for severity in Severity
        if (count := sum(1 for finding in failed if finding.severity is severity))
    ]
    return f" ({', '.join(parts)})"


def _pqc_line(report: Report) -> str:
    if report.pqc_score is None:
        return "아직 측정하지 않아요 (TLS 프로브가 들어오는 다음 버전부터)"
    return f"{report.pqc_score}점 ({report.pqc_grade})"


@cache
def _environment() -> Environment:
    env = Environment(
        loader=PackageLoader("naecheck.report", "templates"),
        autoescape=False,  # The output is Markdown, not HTML. Server text goes through quote().
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
        undefined=StrictUndefined,
    )
    env.filters["cell"] = cell
    env.filters["code"] = quote
    return env


def render_markdown(report: Report) -> str:
    fixes = fixes_for(report)
    if report.host == report.domain:
        target_line = f"`{report.host}`"
    else:
        target_line = f"`{report.host}` (인증한 도메인 `{report.domain}`)"
    context: dict[str, Any] = {
        "report": report,
        "target_line": target_line,
        "scanned_at": kst(report.scanned_at),
        "ownership_at": kst(report.ownership_checked_at),
        "pqc_line": _pqc_line(report),
        "counts": summary_counts(report),
        "fail_breakdown": fail_breakdown(report),
        "top": fixes[:TOP_FIXES],
        "fixes": fixes,
        "kisa": kisa_codes,
        "kisa_legend": _legend(
            [code for f in report.findings for code in (*f.kisa_web, *f.kisa_web_related)],
            "kisa_web.yaml",
        ),
        "isms_legend": _legend([code for f in report.findings for code in f.isms_p], "isms_p.yaml"),
        "user_agent": USER_AGENT,
    }
    text = _environment().get_template("ko/report.md.j2").render(context)
    return re.sub(r"\n{3,}", "\n\n", text).strip() + "\n"


def render_json(report: Report) -> str:
    """The JSON form is the report model itself; ``schema_version`` pins the format."""
    return report.model_dump_json(indent=2) + "\n"
