"""Render a :class:`webposture.models.Report` as a Korean Markdown report or as JSON."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import cache
from importlib import resources
from typing import Any

import yaml
from jinja2 import Environment, PackageLoader, StrictUndefined

from webposture import USER_AGENT
from webposture.checks import quote
from webposture.models import Finding, Report, Severity, Status
from webposture.probes.tls_wire import CLASSIC_GROUPS, HYBRID_GROUPS
from webposture.report.remediation import Example, get_remediation
from webposture.scoring.pqc_score import MAX_CERT_LIFETIME_DAYS, WEIGHTS

KST = timezone(timedelta(hours=9), "KST")
"""Korea has no daylight saving time, so a fixed offset is exact."""

TOP_FIXES = 3
_SEVERITY_ORDER = {Severity.HIGH: 0, Severity.MEDIUM: 1, Severity.LOW: 2}


@dataclass(frozen=True)
class Fix:
    finding: Finding
    action: str | None
    examples: tuple[Example, ...]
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
    text = resources.files("webposture.standards").joinpath(filename).read_text("utf-8")
    return {str(key): str(value) for key, value in yaml.safe_load(text)["items"].items()}


def _legend(codes: list[str], filename: str) -> list[str]:
    names = _names(filename)
    return [f"{code} {names[code]}" for code in dict.fromkeys(codes) if code in names]


def _fix(finding: Finding) -> Fix:
    remediation = get_remediation(finding.remediation)
    if remediation is None:
        return Fix(finding, None, (), None)
    note = (remediation.note or "").strip() or None
    return Fix(finding, remediation.action.strip(), tuple(remediation.examples()), note)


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


def pqc_line(report: Report) -> str:
    if report.pqc_score is None:
        return "계산하지 못했습니다"
    return f"{report.pqc_score}점 ({report.pqc_grade} 등급)"


SCORE_LABELS: dict[str, str] = {
    "tls13": "TLS 1.3 지원",
    "hybrid_supported": "하이브리드 키 교환 지원 (PQC-01)",
    "hybrid_preferred": "하이브리드 우선 선택 (PQC-02)",
    "legacy_tls_disabled": "TLS 1.0, 1.1 꺼짐 (TLS-02)",
    "rsa_kex_disabled": "RSA 키 교환 꺼짐 (TLS-04)",
    "weak_suites_disabled": "약한 암호 스위트 꺼짐 (TLS-03)",
    "cert_key_ok": "인증서 키 길이 충족 (TLS-06)",
    "short_lived_cert": f"인증서 유효기간 {MAX_CERT_LIFETIME_DAYS}일 이하",
}


def score_rows(report: Report) -> list[tuple[str, int, int]]:
    """``(label, points available, points earned)`` for each scoring item."""
    return [(SCORE_LABELS[key], WEIGHTS[key], report.pqc_breakdown.get(key, 0)) for key in WEIGHTS]


def group_lines(report: Report) -> dict[str, str]:
    """Supported groups as text, hybrid and classic apart."""

    def names(source: dict[str, int]) -> str:
        known = {name: report.tls_groups.get(name) for name in source}
        if not report.tls_groups or all(value is None for value in known.values()):
            return "확인하지 못했습니다"
        supported = [name for name, value in known.items() if value]
        return ", ".join(supported) if supported else "없음"

    return {"hybrid": names(HYBRID_GROUPS), "classic": names(CLASSIC_GROUPS)}


@cache
def timeline() -> dict[str, Any]:
    text = resources.files("webposture.standards").joinpath("pqc_timeline.yaml").read_text("utf-8")
    loaded: dict[str, Any] = yaml.safe_load(text)
    return loaded


@cache
def _environment() -> Environment:
    env = Environment(
        loader=PackageLoader("webposture.report", "templates"),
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
        "pqc_line": pqc_line(report),
        "score_rows": score_rows(report),
        "groups": group_lines(report),
        "timeline": timeline(),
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


_UNPRINTABLE = re.compile(r"[\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]")


def _escape_unprintable(text: str) -> str:
    """Write DEL, C1 controls and bidi or zero-width marks as ``\\uXXXX``.

    JSON already escapes the C0 controls. These pass through as raw characters, and a
    header value that carries them could move the cursor or reorder text when the JSON is
    shown in a terminal. Escaped, the value is still the same string to a JSON parser.
    """
    return _UNPRINTABLE.sub(lambda match: f"\\u{ord(match.group()):04x}", text)


def render_json(report: Report) -> str:
    """The JSON form is the report model itself; ``schema_version`` pins the format."""
    return _escape_unprintable(report.model_dump_json(indent=2)) + "\n"
