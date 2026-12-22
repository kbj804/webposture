"""Builds ``docs/assets/scan-example.svg`` (English) and ``docs/assets/scan-example.ko.svg``
(Korean): the picture at the top of the README.

The picture shows the command's own summary line and figures taken from the same sample
report as ``docs/sample-report.md``, so a test can keep it in step with the code.
Refresh it with ``WEBPOSTURE_UPDATE_SAMPLE=1 uv run pytest tests/unit/test_sample_report.py``.
"""

from __future__ import annotations

import unicodedata
from pathlib import Path
from xml.sax.saxutils import escape

from webposture.cli import _summary_line
from webposture.i18n import Language, tr
from webposture.models import Report, Severity, Status, severity_label, status_label
from webposture.report.render import fail_breakdown, fixes_for, summary_counts

ASSETS = Path(__file__).resolve().parents[2] / "docs" / "assets"
IMAGE_PATHS: dict[Language, Path] = {
    "en": ASSETS / "scan-example.svg",
    "ko": ASSETS / "scan-example.ko.svg",
}

WIDTH = 920
MARGIN = 28
TERMINAL_COLUMNS = 100
EXAMPLE_COLUMNS = 68
LINE_HEIGHT = 21

MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, 'Liberation Mono', monospace"
SANS = (
    "-apple-system, BlinkMacSystemFont, 'Segoe UI', 'Noto Sans KR', 'Malgun Gothic', "
    "Helvetica, Arial, sans-serif"
)

BACKGROUND = "#0d1117"
PANEL = "#161b22"
BORDER = "#30363d"
TEXT = "#e6edf3"
MUTED = "#8b949e"
GREEN = "#3fb950"
RED = "#f85149"
ORANGE = "#d29922"
BLUE = "#58a6ff"

GRADE_COLORS = {"A": GREEN, "B": BLUE, "C": ORANGE, "D": RED}
SEVERITY_COLORS = {Severity.HIGH: RED, Severity.MEDIUM: ORANGE, Severity.LOW: MUTED}
STATUS_COLORS = {
    Status.FAIL: RED,
    Status.PASS: GREEN,
    Status.UNKNOWN: ORANGE,
    Status.NOT_APPLICABLE: MUTED,
}


def _columns(text: str) -> int:
    """Width of ``text`` in terminal columns. Hangul and other wide characters take two."""
    return sum(2 if unicodedata.east_asian_width(char) in "WF" else 1 for char in text)


def _wrap(text: str, limit: int) -> list[str]:
    """Break ``text`` at spaces so that no line is wider than ``limit`` columns."""
    lines: list[str] = []
    current = ""
    for word in text.split(" "):
        candidate = f"{current} {word}" if current else word
        if current and _columns(candidate) > limit:
            lines.append(current)
            current = word
        else:
            current = candidate
    if current:
        lines.append(current)
    return lines


def _text(
    x: float,
    y: float,
    content: str,
    *,
    size: float = 13,
    fill: str = TEXT,
    family: str = SANS,
    weight: str = "400",
    anchor: str = "start",
) -> str:
    return (
        f'<text x="{x:g}" y="{y:g}" font-family="{family}" font-size="{size:g}" '
        f'font-weight="{weight}" fill="{fill}" text-anchor="{anchor}" '
        f'xml:space="preserve">{escape(content)}</text>'
    )


def _one_line_example(report: Report) -> tuple[str, str, str] | None:
    """Check ID, server name and code of a "fix first" item whose nginx example fits one line."""
    for fix in fixes_for(report)[:3]:
        for example in fix.examples:
            code = example.code
            fits = (
                "\n" not in code and not code.startswith("#") and _columns(code) <= EXAMPLE_COLUMNS
            )
            if example.server == "nginx" and fits:
                return fix.finding.id, example.label, code
    return None


def build_image(report: Report) -> str:
    """The SVG for ``report``, in the current language."""
    parts: list[str] = []
    y = 0.0

    # Window title bar.
    for index, color in enumerate(("#ff5f56", "#ffbd2e", "#27c93f")):
        parts.append(f'<circle cx="{MARGIN + index * 20}" cy="24" r="6" fill="{color}"/>')
    parts.append(_text(WIDTH / 2, 28, "webposture", fill=MUTED, family=MONO, anchor="middle"))
    y = 48
    parts.append(f'<line x1="0" y1="{y:g}" x2="{WIDTH}" y2="{y:g}" stroke="{BORDER}"/>')

    # What the command prints.
    y += 32
    parts.append(_text(MARGIN, y, "$", fill=GREEN, family=MONO, weight="700"))
    parts.append(_text(MARGIN + 18, y, f"webposture scan {report.host}", family=MONO))
    for line in _wrap(_summary_line(report), TERMINAL_COLUMNS):
        y += LINE_HEIGHT
        parts.append(_text(MARGIN, y, line, family=MONO))
    y += LINE_HEIGHT
    parts.append(_text(MARGIN, y, tr("리포트: report.md", "Report: report.md"), family=MONO))

    # The report, as a panel inside the same window.
    y += 26
    panel_top = y
    panel_height = 262
    parts.append(
        f'<rect x="{MARGIN}" y="{panel_top:g}" width="{WIDTH - 2 * MARGIN}" '
        f'height="{panel_height}" rx="8" fill="{PANEL}" stroke="{BORDER}"/>'
    )
    parts.append(
        _text(
            MARGIN + 20,
            panel_top + 28,
            tr("report.md (발췌)", "report.md (excerpt)"),
            fill=MUTED,
            family=MONO,
            size=12,
        )
    )

    # Left column: readiness score and verdict counts.
    left = MARGIN + 20
    row = panel_top + 58
    parts.append(
        _text(left, row, tr("양자내성 준비도", "Post-quantum readiness"), fill=MUTED, size=12)
    )
    grade_color = GRADE_COLORS.get(report.pqc_grade or "", MUTED)
    score = "-" if report.pqc_score is None else str(report.pqc_score)
    row += 50
    parts.append(_text(left, row, score, size=46, weight="700", fill=grade_color))
    score_width = 28 * len(score)
    parts.append(_text(left + score_width + 8, row, "/ 100", size=15, fill=MUTED))
    if report.pqc_grade:
        grade = tr(f"{report.pqc_grade} 등급", f"Grade {report.pqc_grade}")
        badge_x = left + score_width + 62
        badge_width = 12 * _columns(grade) / 1.6 + 20
        parts.append(
            f'<rect x="{badge_x:g}" y="{row - 20:g}" width="{badge_width:g}" height="24" '
            f'rx="12" fill="none" stroke="{grade_color}"/>'
        )
        parts.append(
            _text(
                badge_x + badge_width / 2,
                row - 3,
                grade,
                size=12,
                weight="600",
                fill=grade_color,
                anchor="middle",
            )
        )
    counts = summary_counts(report)
    row += 14
    for status in (Status.FAIL, Status.PASS, Status.UNKNOWN, Status.NOT_APPLICABLE):
        row += 26
        parts.append(
            f'<circle cx="{left + 5}" cy="{row - 4:g}" r="5" fill="{STATUS_COLORS[status]}"/>'
        )
        label = f"{status_label(status)} {counts[status.name.lower()]}"
        if status is Status.FAIL:
            label += fail_breakdown(report)
        parts.append(_text(left + 20, row, label, size=13))

    # Right column: what to fix first, and one configuration example.
    right = MARGIN + 330
    parts.append(
        f'<line x1="{right - 24}" y1="{panel_top + 46:g}" x2="{right - 24}" '
        f'y2="{panel_top + panel_height - 20:g}" stroke="{BORDER}"/>'
    )
    row = panel_top + 58
    parts.append(_text(right, row, tr("우선 조치 항목", "Fix first"), fill=MUTED, size=12))
    for index, fix in enumerate(fixes_for(report)[:3], start=1):
        row += 28
        finding = fix.finding
        parts.append(_text(right, row, f"{index}.", size=13, fill=MUTED))
        parts.append(_text(right + 20, row, f"[{finding.id}]", size=13, family=MONO, fill=BLUE))
        parts.append(_text(right + 92, row, finding.title, size=13, weight="600"))
        severity = tr(
            f"중요도 {severity_label(finding.severity)}",
            f"{severity_label(finding.severity)} severity",
        )
        parts.append(
            _text(
                WIDTH - MARGIN - 20,
                row,
                severity,
                size=12,
                fill=SEVERITY_COLORS[finding.severity],
                anchor="end",
            )
        )
    example = _one_line_example(report)
    if example is not None:
        check_id, server, code = example
        row += 36
        parts.append(
            _text(
                right,
                row,
                tr(f"조치 예시 ({check_id}, {server})", f"Fix example ({check_id}, {server})"),
                fill=MUTED,
                size=12,
            )
        )
        row += 12
        parts.append(
            f'<rect x="{right}" y="{row:g}" width="{WIDTH - MARGIN - 20 - right}" height="34" '
            f'rx="6" fill="{BACKGROUND}" stroke="{BORDER}"/>'
        )
        parts.append(_text(right + 12, row + 22, code, size=12, family=MONO))

    y = panel_top + panel_height + 26
    parts.append(
        _text(
            MARGIN,
            y,
            tr(
                "테스트용 모의 응답으로 생성한 예시입니다. 실제 사이트의 점검 결과가 아닙니다.",
                "Sample generated from mock responses used in tests. "
                "It is not the result of scanning a real site.",
            ),
            fill=MUTED,
            size=11.5,
        )
    )
    height = y + 18

    title = tr(
        "webposture scan 실행 화면과 리포트 요약 예시",
        "Example of the output of webposture scan and a summary of its report",
    )
    head = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height:g}" '
        f'width="{WIDTH}" height="{height:g}" role="img" aria-label="{escape(title)}">\n'
        f"<title>{escape(title)}</title>\n"
        f'<rect x="0.5" y="0.5" width="{WIDTH - 1}" height="{height - 1:g}" rx="10" '
        f'fill="{BACKGROUND}" stroke="{BORDER}"/>\n'
    )
    return head + "\n".join(parts) + "\n</svg>\n"
