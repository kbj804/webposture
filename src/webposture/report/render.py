"""Render a :class:`webposture.models.Report` as a Markdown report or as JSON.

The Markdown report is written in the current language (:mod:`webposture.i18n`), from
``templates/ko`` or ``templates/en``. A report is rendered in the run that produced it, so
this is also the language of its sentences (``report.language``).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone
from functools import cache
from importlib import resources
from typing import Any

import yaml
from jinja2 import Environment, PackageLoader, StrictUndefined

from webposture import USER_AGENT
from webposture.checks import quote
from webposture.i18n import Language, get_language, localize, tr
from webposture.models import Finding, Report, Severity, Status, severity_label, status_label
from webposture.probes.tls_wire import (
    CLASSIC_GROUPS,
    HYBRID_GROUPS,
    OBSOLETE_GROUPS,
    OTHER_HYBRID_GROUPS,
    PURE_MLKEM_GROUPS,
)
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


def report_time(moment: datetime) -> str:
    """Korean reports give times in KST, English reports in UTC. The template names the zone."""
    zone = KST if get_language() == "ko" else UTC
    return moment.astimezone(zone).strftime("%Y-%m-%d %H:%M")


def kisa_codes(finding: Finding) -> str:
    related = tr("관련", "related")
    return ", ".join(
        [*finding.kisa_web, *(f"{code} ({related})" for code in finding.kisa_web_related)]
    )


@cache
def _names(filename: str, language: Language) -> dict[str, str]:
    text = resources.files("webposture.standards").joinpath(filename).read_text("utf-8")
    items = localize(yaml.safe_load(text), language)["items"]
    return {str(key): str(value) for key, value in items.items()}


def _legend(codes: list[str], filename: str) -> list[str]:
    names = _names(filename, get_language())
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
        f"{severity_label(severity)} {count}"
        for severity in Severity
        if (count := sum(1 for finding in failed if finding.severity is severity))
    ]
    return f" ({', '.join(parts)})"


def pqc_line(report: Report) -> str:
    if report.pqc_score is None:
        return tr("계산하지 못했습니다", "not calculated")
    return tr(
        f"{report.pqc_score}점 ({report.pqc_grade} 등급)",
        f"{report.pqc_score} points (grade {report.pqc_grade})",
    )


def score_labels() -> dict[str, str]:
    """Names of the scoring items, keyed as in :data:`webposture.scoring.pqc_score.WEIGHTS`."""
    days = MAX_CERT_LIFETIME_DAYS
    return {
        "tls13": tr("TLS 1.3 지원", "TLS 1.3 supported"),
        "hybrid_supported": tr(
            "하이브리드 키 교환 지원 (PQC-01)", "Hybrid key exchange supported (PQC-01)"
        ),
        "hybrid_preferred": tr("하이브리드 우선 선택 (PQC-02)", "Hybrid preferred (PQC-02)"),
        "legacy_tls_disabled": tr(
            "TLS 1.0, 1.1 꺼짐 (TLS-02)", "TLS 1.0 and 1.1 disabled (TLS-02)"
        ),
        "rsa_kex_disabled": tr("RSA 키 교환 꺼짐 (TLS-04)", "RSA key exchange disabled (TLS-04)"),
        "weak_suites_disabled": tr(
            "약한 암호 스위트 꺼짐 (TLS-03)", "Weak cipher suites disabled (TLS-03)"
        ),
        "cert_key_ok": tr(
            "인증서 키 길이 충족 (TLS-06)", "Certificate key length sufficient (TLS-06)"
        ),
        "short_lived_cert": tr(
            f"인증서 유효기간 {days}일 이하", f"Certificate lifetime of {days} days or less"
        ),
    }


def score_rows(report: Report) -> list[tuple[str, int, int]]:
    """``(label, points available, points earned)`` for each scoring item."""
    labels = score_labels()
    return [(labels[key], WEIGHTS[key], report.pqc_breakdown.get(key, 0)) for key in WEIGHTS]


def group_lines(report: Report) -> dict[str, str]:
    """Supported groups as text, hybrid and classic apart."""

    def names(source: dict[str, int]) -> str:
        known = {name: report.tls_groups.get(name) for name in source}
        if not report.tls_groups or all(value is None for value in known.values()):
            return tr("확인하지 못했습니다", "could not be checked")
        supported = [name for name, value in known.items() if value]
        return ", ".join(supported) if supported else tr("없음", "none")

    return {"hybrid": names(HYBRID_GROUPS), "classic": names(CLASSIC_GROUPS)}


IANA_RECOMMENDED_GROUP = "X25519MLKEM768"
"""The one post-quantum group the IANA registry marks "Recommended: Y" (RFC 10024)."""


def group_kind(name: str) -> str:
    """What family a key exchange group belongs to, as shown in the group table."""
    if name == IANA_RECOMMENDED_GROUP:
        return tr("하이브리드, RFC 10024 (IANA 권장)", "Hybrid, RFC 10024 (IANA recommended)")
    if name in HYBRID_GROUPS:
        return tr("하이브리드, RFC 10024", "Hybrid, RFC 10024")
    if name in PURE_MLKEM_GROUPS:
        return tr("ML-KEM 단독, IETF 초안", "ML-KEM alone, IETF draft")
    if name in OTHER_HYBRID_GROUPS:
        return tr("하이브리드, 개인 초안", "Hybrid, individual draft")
    if name in OBSOLETE_GROUPS:
        return tr("폐기된 초안", "Obsolete draft")
    return tr("기존 방식", "Classical")


def group_rows(report: Report) -> list[tuple[str, int, str, str]]:
    """``(group, code point, kind, supported)`` for every group the probe asked about.

    Post-quantum groups come first, in the order the readiness checks care about them.
    A group that is missing from the report (an older probe, or no TLS answer) is shown
    as not checked, never as unsupported.
    """
    answers = {
        True: tr("지원", "Yes"),
        False: tr("미지원", "No"),
        None: tr("확인 불가", "Not checked"),
    }
    ordered = {
        **HYBRID_GROUPS,
        **PURE_MLKEM_GROUPS,
        **OTHER_HYBRID_GROUPS,
        **OBSOLETE_GROUPS,
        **CLASSIC_GROUPS,
    }
    return [
        (name, code, group_kind(name), answers[report.tls_groups.get(name)])
        for name, code in ordered.items()
    ]


@cache
def _timeline(language: Language) -> dict[str, Any]:
    text = resources.files("webposture.standards").joinpath("pqc_timeline.yaml").read_text("utf-8")
    loaded: dict[str, Any] = localize(yaml.safe_load(text), language)
    return loaded


def timeline() -> dict[str, Any]:
    """The migration timeline in the current language."""
    return _timeline(get_language())


def exposure_ran(report: Report) -> bool:
    """True when the report holds verdicts of the exposure checks (``scan --exposure``)."""
    return any(finding.id.startswith("EXP-") for finding in report.findings)


ACTIVE_CHECK_IDS = frozenset({"SI", "XS", "FD", "SF", "CI"})


def active_ran(report: Report) -> bool:
    """True when the report holds verdicts of the active checks (``scan --active``)."""
    return any(finding.id in ACTIVE_CHECK_IDS for finding in report.findings)


def last_exposure_check(report: Report) -> str:
    """The highest exposure check in the report: ``EXP-04`` in a result of 0.4.0."""
    return max(
        (finding.id for finding in report.findings if finding.id.startswith("EXP-")), default=""
    )


def has_checks(report: Report, *check_ids: str) -> bool:
    """True when the report holds a verdict for any of the given checks."""
    return any(finding.id in check_ids for finding in report.findings)


def requests_with(report: Report, method: str) -> int:
    """How many requests of the report used the given HTTP method."""
    return sum(1 for request in report.requests if request.method == method)


def dns_ran(report: Report) -> bool:
    """True when the report holds verdicts of the DNS checks."""
    return any(finding.id.startswith("DNS-") for finding in report.findings)


def zone_transfer_ran(report: Report) -> bool:
    """True when the report holds a verdict of the zone transfer check (``scan --exposure``)."""
    return any(finding.id == "DNS-04" for finding in report.findings)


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
    env.filters["status"] = status_label
    env.filters["severity"] = severity_label
    return env


def render_markdown(report: Report) -> str:
    fixes = fixes_for(report)
    if report.host == report.domain:
        target_line = f"`{report.host}`"
    else:
        target_line = tr(
            f"`{report.host}` (인증한 도메인 `{report.domain}`)",
            f"`{report.host}` (verified domain `{report.domain}`)",
        )
    context: dict[str, Any] = {
        "report": report,
        "target_line": target_line,
        "scanned_at": report_time(report.scanned_at),
        "ownership_at": report_time(report.ownership_checked_at),
        "pqc_line": pqc_line(report),
        "score_rows": score_rows(report),
        "groups": group_lines(report),
        "group_rows": group_rows(report),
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
        "exposure_ran": exposure_ran(report),
        "last_exposure": last_exposure_check(report),
        "error_page_checks_ran": has_checks(report, "EXP-05", "EXP-06"),
        "method_checks_ran": has_checks(report, "EXP-07", "EXP-08"),
        "options_requests": requests_with(report, "OPTIONS"),
        "trace_requests": requests_with(report, "TRACE"),
        "dns_ran": dns_ran(report),
        "zone_transfer_ran": zone_transfer_ran(report),
    }
    text = _environment().get_template(f"{get_language()}/report.md.j2").render(context)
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
