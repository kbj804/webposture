"""Render a :class:`webposture.models.Report` as one self-contained HTML file.

The HTML report is laid out as a vulnerability check result document: what was checked,
when, how and against which criteria; the verdicts with the values they rest on; the
results arranged by KISA guide item and by ISMS-P control; a remediation plan to fill in;
and, when an earlier result is given, a comparison that shows what was fixed since.

The file needs nothing else to be read: no script, no font, no image and no request to
another host. Its Content-Security-Policy allows only the one style sheet inside it, by
hash. Every value that came from the scanned server is escaped by the template engine.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from dataclasses import dataclass
from enum import StrEnum
from functools import cache
from importlib import resources
from typing import Any

import yaml
from jinja2 import Environment, PackageLoader, StrictUndefined
from markupsafe import Markup, escape

from webposture import USER_AGENT
from webposture.assessment import Assessment
from webposture.checks import load_checks
from webposture.i18n import Language, get_language, localize, tr
from webposture.models import Finding, Report, Severity, Status, severity_label, status_label
from webposture.report.render import (
    ACTIVE_CHECK_IDS,
    Fix,
    _names,
    active_ran,
    dns_ran,
    exposure_ran,
    fail_breakdown,
    fixes_for,
    group_lines,
    group_rows,
    has_checks,
    last_exposure_check,
    pqc_line,
    report_time,
    requests_with,
    score_rows,
    summary_counts,
    timeline,
    zone_transfer_ran,
)
from webposture.serverside.model import (
    SERVER_NAMES,
    Inspection,
    ItemStatus,
    combine,
    item_status_label,
)

BAR_WIDTH = 1000
"""Width of the summary bar in SVG user units."""

_STATUS_ORDER = (Status.FAIL, Status.PASS, Status.UNKNOWN, Status.NOT_APPLICABLE)
BAR_COLORS = {
    Status.FAIL.value: "#b42318",
    Status.PASS.value: "#067647",
    Status.UNKNOWN.value: "#b54708",
    Status.NOT_APPLICABLE.value: "#98a2b3",
}
"""Fill of each part of the summary bar. Set as an SVG attribute, which needs no style rule."""


# --- text that came from somewhere else ----------------------------------------------------

_CONTROL = re.compile(
    r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]"
)
_CODE_SPAN = re.compile(r"`([^`]+)`")


def clean(text: object) -> str:
    """Show control characters and bidi or zero-width marks as ``\\uXXXX``.

    A header value that carries them could reorder or hide text on the page. Line breaks
    and tabs are kept, because configuration examples need them.
    """
    return _CONTROL.sub(lambda match: f"\\u{ord(match.group()):04x}", str(text))


def rich(text: object) -> Markup:
    """Escape ``text`` for HTML and turn its Markdown code spans into ``<code>``.

    Summaries, notes and remediation texts mark server values and directive names with
    backticks (:func:`webposture.checks.quote`). Everything is escaped first, so the only
    markup that can come out of this function is the ``<code>`` element added here.
    """
    escaped = str(escape(clean(text)))
    return Markup(_CODE_SPAN.sub(r"<code>\1</code>", escaped))


def _scalar(value: object) -> str:
    if value is None:
        return tr("없음", "none")
    if isinstance(value, bool):
        return tr("예", "yes") if value else tr("아니요", "no")
    if isinstance(value, str):
        return clean(value) if value else tr("(빈 값)", "(empty)")
    return clean(value)


def _is_scalar(value: object) -> bool:
    return value is None or isinstance(value, str | int | float | bool)


def _show(value: object) -> str:
    """One observed value as text for the evidence table."""
    if _is_scalar(value):
        return _scalar(value)
    if isinstance(value, list):
        if not value:
            return tr("없음", "none")
        if all(_is_scalar(item) for item in value):
            return ", ".join(_scalar(item) for item in value)
    if isinstance(value, dict):
        if not value:
            return tr("없음", "none")
        if all(_is_scalar(item) for item in value.values()):
            return ", ".join(f"{clean(key)}: {_scalar(item)}" for key, item in value.items())
    return clean(json.dumps(value, ensure_ascii=False))


def evidence(finding: Finding) -> list[tuple[str, str]]:
    """``(name, value)`` rows of what the check observed. The names are those of the JSON."""
    return [(clean(key), _show(value)) for key, value in finding.observed.items()]


# --- the KISA guide ------------------------------------------------------------------------


@cache
def _guide(language: Language) -> dict[str, Any]:
    text = resources.files("webposture.standards").joinpath("kisa_web.yaml").read_text("utf-8")
    loaded: dict[str, Any] = localize(yaml.safe_load(text), language)
    return loaded


def guide() -> dict[str, Any]:
    """``kisa_web.yaml`` in the current language."""
    return _guide(get_language())


@dataclass(frozen=True)
class Verdict:
    code: str
    """A :class:`Status` value, or ``none`` when no check judges the item directly."""

    label: str


@dataclass(frozen=True)
class KisaRow:
    """One item of the KISA guide and the checks that bear on it."""

    code: str
    name: str
    area: str | None
    importance: str | None
    """The importance the guide gives the item, as a label. Not webposture's severity."""

    page: int | None
    criterion: str | None
    scope: str | None
    direct: tuple[Finding, ...]
    related: tuple[Finding, ...]
    verdict: Verdict
    how: str | None = None
    """How the item is confirmed, shown when no check of the report judges it directly."""


@dataclass(frozen=True)
class GuideItem:
    """One item of the KISA guide that no check of the report bears on."""

    code: str
    name: str
    importance: str
    """The importance the guide gives the item, as a label."""

    page: int | None = None
    criterion: str | None = None
    method: str | None = None
    """How the item can be confirmed, as a label: by a check from outside, by an active
    test, or inside the server."""

    how: str | None = None
    """What to look at to confirm the item."""


@dataclass(frozen=True)
class AreaCoverage:
    """How much of one area of the guide the report touches."""

    name: str
    chapter: int
    total: int
    covered: tuple[str, ...]
    uncovered: tuple[GuideItem, ...]
    """The items no check bears on, with how each of them is confirmed."""


def _item_verdict(direct: tuple[Finding, ...]) -> Verdict:
    """The automated result for a guide item, from the checks that judge it directly."""
    statuses = {finding.status for finding in direct}
    if not statuses:
        return Verdict("none", tr("직접 판정 없음", "No direct verdict"))
    if Status.FAIL in statuses:
        return Verdict(Status.FAIL.value, status_label(Status.FAIL))
    if Status.UNKNOWN in statuses:
        return Verdict(Status.UNKNOWN.value, status_label(Status.UNKNOWN))
    if Status.PASS in statuses:
        return Verdict(Status.PASS.value, tr("점검 범위에서 양호", "Pass within the scope checked"))
    return Verdict(Status.NOT_APPLICABLE.value, status_label(Status.NOT_APPLICABLE))


def _importance_label(code: str) -> str | None:
    value = guide()["importance"].get(code)
    return severity_label(Severity(value)) if value else None


def _all_areas() -> list[dict[str, Any]]:
    """The two web areas, then the areas of which only single items are recorded."""
    data = guide()
    return [*data["areas"], *data.get("other_areas", [])]


def _guide_order() -> list[str]:
    return [code for area in _all_areas() for code in area["codes"]]


def kisa_rows(report: Report) -> list[KisaRow]:
    """Guide items that at least one check of the report bears on, in the guide's order."""
    data = guide()
    names: dict[str, str] = data["items"]
    area_of = {code: area["name"] for area in _all_areas() for code in area["codes"]}
    direct: dict[str, list[Finding]] = {}
    related: dict[str, list[Finding]] = {}
    for finding in report.findings:
        for code in finding.kisa_web:
            direct.setdefault(code, []).append(finding)
        for code in finding.kisa_web_related:
            related.setdefault(code, []).append(finding)
    touched = set(direct) | set(related)
    order = [code for code in _guide_order() if code in touched]
    # A result saved by an older version can carry a code this version does not know.
    order += sorted(touched - set(order))
    rows = []
    for code in order:
        detail = data["details"].get(code, {})
        own = tuple(direct.get(code, ()))
        rows.append(
            KisaRow(
                code=code,
                name=names.get(code, ""),
                area=area_of.get(code),
                importance=_importance_label(code),
                page=detail.get("page"),
                criterion=detail.get("criterion"),
                scope=detail.get("scope"),
                direct=own,
                related=tuple(related.get(code, ())),
                verdict=_item_verdict(own),
                how=None if own else detail.get("how"),
            )
        )
    return rows


def _guide_item(code: str, name: str) -> GuideItem:
    data = guide()
    detail = data["details"].get(code, {})
    method = data.get("methods", {}).get(detail.get("method"), {})
    return GuideItem(
        code=code,
        name=name,
        importance=_importance_label(code) or "",
        page=detail.get("page"),
        criterion=detail.get("criterion"),
        method=method.get("label"),
        how=detail.get("how"),
    )


def kisa_coverage(report: Report, judged: frozenset[str] = frozenset()) -> list[AreaCoverage]:
    """For each area of the guide, the items the report touches and the items it does not.

    ``judged`` names the items an inspection or the assessor gave a verdict on. They
    count as covered.
    """
    data = guide()
    names: dict[str, str] = data["items"]
    touched = {
        code
        for finding in report.findings
        for code in (*finding.kisa_web, *finding.kisa_web_related)
    } | judged
    areas = []
    for area in data["areas"]:
        codes: list[str] = area["codes"]
        areas.append(
            AreaCoverage(
                name=area["name"],
                chapter=area["chapter"],
                total=len(codes),
                covered=tuple(code for code in codes if code in touched),
                uncovered=tuple(
                    _guide_item(code, names[code]) for code in codes if code not in touched
                ),
            )
        )
    return areas


def exposure_only_codes(report: Report) -> list[str]:
    """Guide items the report leaves out only because the exposure checks were not run."""
    if exposure_ran(report):
        return []
    touched = {
        code
        for finding in report.findings
        for code in (*finding.kisa_web, *finding.kisa_web_related)
    }
    wanted = {
        code
        for check_id, spec in load_checks().items()
        if check_id.startswith("EXP-")
        for code in spec.kisa_web
    }
    return [code for code in _guide_order() if code in wanted - touched]


def active_only_codes(report: Report) -> list[str]:
    """Guide items the report leaves out only because the active checks were not run."""
    if active_ran(report):
        return []
    touched = {
        code
        for finding in report.findings
        for code in (*finding.kisa_web, *finding.kisa_web_related)
    }
    wanted = {
        code
        for check_id, spec in load_checks().items()
        if check_id in ACTIVE_CHECK_IDS
        for code in spec.kisa_web
    }
    return [code for code in _guide_order() if code in wanted - touched]


# --- KISA: server-side inspection and the assessor's record ----------------------------------


@dataclass(frozen=True)
class ServerVerdict:
    """What the inspection found for one item on one server."""

    server: str
    verdict: Verdict
    summary: str
    evidence: tuple[str, ...]


@dataclass(frozen=True)
class ExtraRow:
    """A guide item judged by the server-side inspection or recorded by the assessor."""

    code: str
    name: str
    area: str | None
    importance: str | None
    page: int | None
    criterion: str | None
    verdict: Verdict
    basis: str
    """Where the verdict comes from, as a label."""

    recorded: str | None
    """The assessor's evidence, when the assessor judged the item."""

    servers: tuple[ServerVerdict, ...]
    how: str | None
    """What to look at, shown while the item still needs a person's judgment."""


@dataclass(frozen=True)
class TallyRow:
    label: str
    counts: dict[str, int]
    total: int


@dataclass(frozen=True)
class Extra:
    """Everything the report shows about the inspection and the assessment."""

    rows: tuple[ExtraRow, ...]
    tally: tuple[TallyRow, ...]
    total: int
    inspection: Inspection | None
    inspected_at: str
    servers: str
    assessment: Assessment | None
    ignored: tuple[str, ...]
    """Items the assessor recorded although an outside check judges them. The outside
    result stands."""

    judged: frozenset[str]


TALLY_STATUSES = (
    ItemStatus.PASS,
    ItemStatus.FAIL,
    ItemStatus.REVIEW,
    ItemStatus.UNKNOWN,
    ItemStatus.NOT_APPLICABLE,
)


def _extra_verdict(status: ItemStatus) -> Verdict:
    return Verdict(status.value, item_status_label(status))


def kisa_extra(
    report: Report, inspection: Inspection | None, assessment: Assessment | None
) -> Extra | None:
    """The items judged on the server or by the assessor, and the tally over the guide."""
    if inspection is None and assessment is None:
        return None
    data = guide()
    names: dict[str, str] = data["items"]
    area_of = {code: area["name"] for area in data["areas"] for code in area["codes"]}
    codes = list(area_of)
    direct: dict[str, list[Finding]] = {}
    for finding in report.findings:
        for code in finding.kisa_web:
            direct.setdefault(code, []).append(finding)

    inspected: dict[str, list[ServerVerdict]] = {}
    if inspection is not None:
        for verdict in inspection.verdicts:
            inspected.setdefault(verdict.code, []).append(
                ServerVerdict(
                    server=SERVER_NAMES[verdict.server],
                    verdict=_extra_verdict(verdict.status),
                    summary=verdict.summary,
                    evidence=verdict.evidence,
                )
            )
    entries = assessment.by_code() if assessment is not None else {}
    ignored = tuple(code for code in codes if code in entries and code in direct)

    outside = tr("외부 점검", "Outside check")
    on_server = tr("서버 설정 점검", "Server-side inspection")
    by_assessor = tr("담당자 확인", "Assessor's record")
    unjudged = tr("판정 없음", "No verdict")
    tally: dict[str, dict[str, int]] = {
        label: {status.value: 0 for status in TALLY_STATUSES}
        for label in (outside, on_server, by_assessor)
    }
    without = 0
    rows = []
    for code in codes:
        own = inspected.get(code, [])
        entry = entries.get(code)
        if code in direct:
            tally[outside][_item_verdict(tuple(direct[code])).code] += 1
            continue
        if entry is None and not own:
            without += 1
            continue
        applicable = [item for item in own if item.verdict.code != ItemStatus.NOT_APPLICABLE.value]
        shown = applicable or own
        if entry is not None:
            status, basis = entry.status, by_assessor
        else:
            status = combine([ItemStatus(item.verdict.code) for item in own])
            basis = on_server
        tally[basis][status.value] += 1
        detail = data["details"].get(code, {})
        open_ = status in {ItemStatus.REVIEW, ItemStatus.UNKNOWN}
        rows.append(
            ExtraRow(
                code=code,
                name=names.get(code, ""),
                area=area_of.get(code),
                importance=_importance_label(code),
                page=detail.get("page"),
                criterion=detail.get("criterion"),
                verdict=_extra_verdict(status),
                basis=basis,
                recorded=entry.evidence if entry is not None else None,
                servers=tuple(shown),
                how=detail.get("how") if open_ else None,
            )
        )
    tally_rows = [TallyRow(label, counts, sum(counts.values())) for label, counts in tally.items()]
    tally_rows.append(TallyRow(unjudged, {}, without))
    servers = ""
    if inspection is not None:
        servers = ", ".join(
            SERVER_NAMES[server.kind] + (f" ({server.version})" if server.version else "")
            for server in inspection.servers
        )
    return Extra(
        rows=tuple(rows),
        tally=tuple(tally_rows),
        total=len(codes),
        inspection=inspection,
        inspected_at=report_time(inspection.inspected_at) if inspection is not None else "",
        servers=servers,
        assessment=assessment,
        ignored=ignored,
        # An item nothing could be read for is still an item the report does not cover.
        judged=frozenset(row.code for row in rows if row.verdict.code != ItemStatus.UNKNOWN.value),
    )


# --- ISMS-P --------------------------------------------------------------------------------


@dataclass(frozen=True)
class IsmsRow:
    number: str
    name: str
    findings: tuple[Finding, ...]
    counts: dict[str, int]


def _number_key(number: str) -> tuple[int, ...]:
    return tuple(int(part) if part.isdigit() else 0 for part in number.split("."))


def isms_rows(report: Report) -> list[IsmsRow]:
    """ISMS-P controls the report's checks are mapped to, with the verdicts under each."""
    names = _names("isms_p.yaml", get_language())
    grouped: dict[str, list[Finding]] = {}
    for finding in report.findings:
        for number in finding.isms_p:
            grouped.setdefault(number, []).append(finding)
    rows = []
    for number in sorted(grouped, key=_number_key):
        findings = tuple(grouped[number])
        counts = {status.value: 0 for status in Status}
        for finding in findings:
            counts[finding.status.value] += 1
        rows.append(IsmsRow(number, names.get(number, ""), findings, counts))
    return rows


# --- comparison with an earlier result -----------------------------------------------------


class ComparisonError(Exception):
    """The earlier result cannot be compared with this one. The message says why."""


class Change(StrEnum):
    RESOLVED = "resolved"
    REGRESSED = "regressed"
    STILL_FAILING = "still_failing"
    STILL_PASSING = "still_passing"
    CHANGED = "changed"
    UNCHANGED = "unchanged"
    NEW_CHECK = "new_check"
    REMOVED_CHECK = "removed_check"


def change_label(change: Change) -> str:
    return {
        Change.RESOLVED: tr("조치됨", "Fixed"),
        Change.REGRESSED: tr("새로 취약", "Newly failing"),
        Change.STILL_FAILING: tr("계속 취약", "Still failing"),
        Change.STILL_PASSING: tr("양호 유지", "Still passing"),
        Change.CHANGED: tr("판정 변경", "Verdict changed"),
        Change.UNCHANGED: tr("변화 없음", "No change"),
        Change.NEW_CHECK: tr("이전 점검에 없던 항목", "Not in the earlier scan"),
        Change.REMOVED_CHECK: tr("이번 점검에 없는 항목", "Not in this scan"),
    }[change]


@dataclass(frozen=True)
class ChangeRow:
    id: str
    title: str
    before: Status | None
    after: Status | None
    change: Change


@dataclass(frozen=True)
class Comparison:
    baseline: Report
    rows: tuple[ChangeRow, ...]
    counts: dict[str, int]
    same_criteria: bool
    """Whether both results were made with the same tool version and check criteria."""


def _change(before: Status | None, after: Status | None) -> Change:
    if before is None:
        return Change.NEW_CHECK
    if after is None:
        return Change.REMOVED_CHECK
    if before is Status.FAIL and after is Status.PASS:
        return Change.RESOLVED
    if before is not Status.FAIL and after is Status.FAIL:
        return Change.REGRESSED
    if before is Status.FAIL and after is Status.FAIL:
        return Change.STILL_FAILING
    if before is Status.PASS and after is Status.PASS:
        return Change.STILL_PASSING
    return Change.UNCHANGED if before is after else Change.CHANGED


def compare(report: Report, baseline: Report) -> Comparison:
    """What changed between ``baseline`` (the earlier scan) and ``report``.

    The two must be scans of the same host, the baseline the earlier one. Anything else is
    not a follow-up check, and a table built from it would mislead.
    """
    if baseline.host != report.host:
        raise ComparisonError(
            tr(
                f"이전 결과는 {baseline.host}의 점검 결과이고 이번 결과는 {report.host}의 "
                "점검 결과입니다. 같은 호스트의 결과끼리만 비교합니다.",
                f"The earlier result is a scan of {baseline.host} and this one is a scan of "
                f"{report.host}. Only results for the same host are compared.",
            )
        )
    if baseline.scanned_at >= report.scanned_at:
        raise ComparisonError(
            tr(
                "이전 결과의 점검 일시가 이번 결과보다 이르지 않습니다. "
                "--baseline에는 먼저 점검한 결과를 지정하십시오.",
                "The earlier result was not scanned before this one. "
                "Give --baseline the result of the scan that was made first.",
            )
        )
    before = {finding.id: finding for finding in baseline.findings}
    after = {finding.id: finding for finding in report.findings}
    rows = [
        ChangeRow(
            finding.id,
            finding.title,
            before[finding.id].status if finding.id in before else None,
            finding.status,
            _change(before[finding.id].status if finding.id in before else None, finding.status),
        )
        for finding in report.findings
    ]
    rows += [
        ChangeRow(finding.id, finding.title, finding.status, None, Change.REMOVED_CHECK)
        for finding in baseline.findings
        if finding.id not in after
    ]
    counts = {change.value: 0 for change in Change}
    for row in rows:
        counts[row.change.value] += 1
    same = (
        baseline.tool_version == report.tool_version
        and baseline.standards_version == report.standards_version
    )
    return Comparison(baseline, tuple(rows), counts, same)


# --- the page ------------------------------------------------------------------------------


def bar_segments(counts: dict[str, int]) -> list[tuple[str, int, int]]:
    """``(status, x, width)`` of each part of the summary bar, in SVG user units."""
    total = sum(counts[status.name.lower()] for status in _STATUS_ORDER)
    segments = []
    x = 0
    for index, status in enumerate(_STATUS_ORDER):
        count = counts[status.name.lower()]
        if not total or not count:
            continue
        last = not any(counts[later.name.lower()] for later in _STATUS_ORDER[index + 1 :])
        width = BAR_WIDTH - x if last else round(BAR_WIDTH * count / total)
        segments.append((status.value, x, width))
        x += width
    return segments


def _scope_limits(
    exposure: bool, last: str = "EXP-08", error_pages: bool = True, methods: bool = True
) -> list[str]:
    """Which pages the verdicts rest on. Longer when the exposure checks ran.

    ``last`` is the highest exposure check of the report, and the two flags say whether the
    error page checks and the method checks are in it: a result of 0.4.0 has neither.
    """
    if not exposure:
        return [
            tr(
                "첫 페이지의 응답 헤더로 판정합니다. 로그인 이후 페이지, 다른 경로, 다른 하위 "
                "도메인은 점검하지 않았습니다.",
                "Verdicts rest on the response headers of the first page. Pages behind a "
                "login, other paths and other subdomains were not checked.",
            )
        ]
    limits = [
        tr(
            f"노출 점검(EXP-01부터 {last})을 제외한 항목은 첫 페이지의 응답 헤더로 판정합니다. "
            "로그인 이후 페이지와 다른 하위 도메인은 점검하지 않았습니다.",
            f"Apart from the exposure checks (EXP-01 to {last}), verdicts rest on the response "
            "headers of the first page. Pages behind a login and other subdomains were not "
            "checked.",
        ),
        tr(
            "EXP-01부터 EXP-04는 첫 페이지 밖의 정해진 경로만 확인합니다. 양호는 그 경로에서 "
            "발견되지 않았음을 뜻하며, 다른 경로에 같은 문제가 없음을 뜻하지 않습니다. 파일 "
            "이름을 추측하거나 링크를 따라가지 않았고, 로그인은 시도하지 않았습니다.",
            "EXP-01 to EXP-04 look only at a fixed list of paths beyond the first page. A pass "
            "means nothing was found on those paths. It does not mean that no other path has "
            "the same problem. No file names were guessed, no links were followed, and no "
            "login was attempted.",
        ),
        tr(
            "EXP-04는 로그인 화면이나 인증 요청이 외부에 응답하는지만 확인합니다. 접근 "
            "제한이나 2차 인증의 적용 여부는 확인할 수 없으므로, 취약 판정은 운용 상황을 "
            "확인하여 최종 판단해야 합니다.",
            "EXP-04 only looks at whether a login form or an authentication prompt answers "
            "from outside. Whether access restrictions or a second authentication factor apply "
            "cannot be seen, so a Fail verdict needs a final judgement on how the page is "
            "operated.",
        ),
    ]
    if error_pages:
        limits.append(
            tr(
                "EXP-05와 EXP-06은 존재하지 않는 경로 하나의 응답으로 판정합니다. 다른 에러 "
                "코드(400, 403, 500 등)의 페이지와 잘못된 입력으로 발생하는 오류 화면은 확인하지 "
                "않았습니다.",
                "EXP-05 and EXP-06 rest on the answer to one path that does not exist. The pages "
                "for other error codes (400, 403, 500 and so on) and the pages shown when wrong "
                "input causes an error were not checked.",
            )
        )
    if methods:
        limits.append(
            tr(
                "EXP-07과 EXP-08은 OPTIONS 요청(첫 페이지와 존재하지 않는 경로)과 TRACE 요청(첫 "
                "페이지)의 응답으로 판정합니다. "
                "OPTIONS 응답에 드러나지 않는 WebDAV 설정(예: nginx의 dav_methods)과 다른 "
                "디렉터리의 설정은 확인할 수 없습니다. PUT과 DELETE는 서버의 내용을 바꾸므로 "
                "보내지 않았으며, 그 메서드가 동작하는지는 확인하지 않았습니다.",
                "EXP-07 and EXP-08 rest on the answers to OPTIONS requests (the first page and a "
                "path that does not exist) and a TRACE request (the first page). A WebDAV "
                "setting that does not show in an answer to OPTIONS, such as "
                "dav_methods in nginx, and the settings of other directories cannot be seen. PUT "
                "and DELETE change what is on the server, so they were not sent, and whether they "
                "work was not checked.",
            )
        )
    return limits


def _dns_limits(zone_transfer: bool = False) -> list[str]:
    """How the DNS checks were made and what they leave out."""
    mail = tr(
        "메일 관련 레코드(SPF, DMARC 등)는 점검하지 않습니다.",
        "Mail records (SPF, DMARC and the like) are not checked.",
    )
    if zone_transfer:
        transfers = [
            tr(
                "DNS-04는 인증한 도메인의 네임서버마다 TCP 53번 포트로 영역 전송(AXFR) 요청을 "
                "한 번 보내 거부되는지 확인했습니다. 요청한 영역은 인증한 도메인 하나이며, "
                "네임서버는 최대 8개까지 요청했습니다. 응답은 DNS 메시지의 헤더(응답 코드와 "
                "레코드 수)만 읽었고, 영역의 레코드는 읽거나 저장하지 않았습니다. 결과는 점검을 "
                "실행한 주소에서 본 것이며, 전송이 허용된 대상의 목록과 네임서버 목록에 없는 "
                "서버는 확인하지 않았습니다.",
                "For DNS-04, one zone transfer (AXFR) request was sent on TCP port 53 to each "
                "name server of the verified domain, to see whether it is refused. The only "
                "zone asked for was the verified domain, and at most 8 name servers were "
                "asked. Only the header of the answer (response code and number of records) "
                "was read; the records of the zone were not read or stored. The result is the "
                "view from the address the scan ran on; the list of hosts allowed to transfer, "
                "and servers that are not in the list of name servers, were not checked.",
            )
        ]
    else:
        transfers = []
        mail += " " + tr(
            "영역 전송 허용 여부(DNS-04)는 요청한 경우에만 확인하며(scan --exposure), "
            "이 점검에서는 확인하지 않았습니다.",
            "Whether zone transfers are allowed (DNS-04) is checked only when asked for "
            "(scan --exposure), and was not checked in this scan.",
        )
    return [
        tr(
            "DNS 항목(DNS-01부터 DNS-03)은 공개 DNS 리졸버 두 곳(Cloudflare, Google)에 DNS "
            "over HTTPS로 조회하여 판정했습니다. 이 항목을 위해 점검 대상 서버나 도메인의 "
            "네임서버에 보낸 요청은 없습니다. 두 리졸버의 응답이 다르면 점검 불가로 판정합니다.",
            "The DNS checks (DNS-01 to DNS-03) were judged from lookups made over DNS over "
            "HTTPS at two public DNS resolvers (Cloudflare, Google). No request was sent for "
            "them to the scanned server or to the domain's name servers. When the two "
            'resolvers answer differently, the verdict is "Could not check".',
        ),
        tr(
            "DNS-01은 호스트 이름에서 상위 이름으로 올라가며 처음 나오는 CAA 레코드를 "
            "확인했습니다. 서버가 사용 중인 인증서의 발급 인증기관이 레코드에 포함되어 있는지는 "
            "대조하지 않았습니다. DNS-02의 검증 여부는 두 리졸버의 판단이며, DNS-03은 등록 "
            "도메인의 DS와 DNSKEY 레코드만 확인했습니다." + f" {mail}",
            "DNS-01 looked for the first CAA records found when climbing from the host name "
            "to its parent names. Whether the authority that issued the certificate in use is "
            "among them was not compared. Whether an answer validates (DNS-02) is the "
            "judgement of the two resolvers, and DNS-03 looked only at the DS and DNSKEY "
            "records of the registrable domain." + f" {mail}",
        ),
        *transfers,
    ]


def check_families(report: Report) -> str:
    """The families of checks the report holds verdicts for, as one line."""
    families = (
        ("TLS-", "TLS"),
        ("HDR-", tr("보안 헤더", "security headers")),
        ("CKY-", tr("쿠키", "cookies")),
        ("PQC-", tr("양자내성", "post-quantum")),
        ("DNS-", "DNS"),
        ("EXP-", tr("노출", "exposure")),
    )
    return ", ".join(
        name
        for prefix, name in families
        if any(finding.id.startswith(prefix) for finding in report.findings)
    )


def method_limits(
    exposure: bool = False,
    dns: bool = False,
    zone_transfer: bool = False,
    *,
    last_exposure: str = "EXP-08",
    error_pages: bool = True,
    methods: bool = True,
) -> list[str]:
    """What the scan looked at and what it did not, as in the Markdown report."""
    return [
        *_scope_limits(exposure, last_exposure, error_pages, methods),
        tr(
            "다른 호스트로 가는 리다이렉트는 따라가지 않습니다. 소유 인증을 확인한 호스트에만 "
            "요청을 보냅니다.",
            "Redirects to another host are not followed. Requests go only to the host whose "
            "ownership was verified.",
        ),
        *(_dns_limits(zone_transfer) if dns else []),
        tr(
            "쿠키는 이름과 속성만 확인했습니다. 쿠키 값은 저장하지 않습니다. CKY-02의 세션 "
            "쿠키는 쿠키 이름으로 추정합니다.",
            "For cookies only names and attributes were read. Cookie values are not stored. "
            "For CKY-02, session cookies are identified by name, which is an estimate.",
        ),
        tr(
            "HDR-06은 요청에 `Origin` 헤더로 존재하지 않는 출처를 넣어 서버의 응답을 확인했습니다.",
            "For HDR-06, a request was sent with an `Origin` header naming an origin that does "
            "not exist, and the server's response was examined.",
        ),
        tr(
            "HTML의 `meta` 태그로 지정한 정책은 점검하지 않습니다.",
            "Policies set with an HTML `meta` tag are not checked.",
        ),
        tr(
            "TLS 항목은 조건을 하나씩 바꾼 ClientHello를 보내고 서버가 ServerHello로 답하는지, "
            "경고(alert)로 거절하는지 확인했습니다. 접속한 주소 한 곳의 결과이며, 주소마다 "
            "설정이 다르면 결과도 다를 수 있습니다.",
            "For the TLS checks, ClientHellos that each change one condition were sent, to see "
            "whether the server answers with a ServerHello or refuses with an alert. The result "
            "is for the one address contacted, and may differ if addresses are configured "
            "differently.",
        ),
        tr(
            "하이브리드 그룹은 키 공유를 비운 TLS 1.3 ClientHello에 서버가 HelloRetryRequest로 "
            "해당 그룹을 선택하는지로 판단합니다. 실제 브라우저의 선택은 브라우저가 보내는 "
            "키 공유에 따라 다를 수 있습니다.",
            "A hybrid group is judged by whether the server selects it in a HelloRetryRequest "
            "when sent a TLS 1.3 ClientHello with an empty key share. What a real browser "
            "negotiates can differ, depending on the key shares the browser sends.",
        ),
        tr(
            "인증서는 Mozilla 루트 인증서 목록으로 검증했습니다. 서버가 제시한 인증서 한 장만 "
            "확인했습니다. RSA와 ECDSA 인증서를 함께 사용하는 서버에는 다른 인증서가 더 있을 "
            "수 있습니다.",
            "The certificate was verified against the Mozilla root certificate list. Only the "
            "one certificate the server presented was examined. A server that uses both RSA "
            "and ECDSA certificates may have another.",
        ),
        tr(
            "SSL 3.0 이하는 별도로 점검하지 않습니다.",
            "SSL 3.0 and earlier are not checked separately.",
        ),
        tr(
            "판정 근거가 불확실한 항목은 취약이 아니라 점검 불가로 표시합니다.",
            'When the basis for a verdict is uncertain, the check is marked "Could not check", '
            'not "Fail".',
        ),
    ]


def _sections(report: Report, comparison: Comparison | None) -> list[tuple[str, str]]:
    """``(anchor, title)`` of the numbered sections, in order."""
    sections = [
        ("overview", tr("점검 개요", "Scan overview")),
        ("summary", tr("결과 요약", "Summary")),
    ]
    if comparison is not None:
        sections.append(("comparison", tr("이전 점검과 비교", "Comparison with the earlier scan")))
    sections += [
        ("kisa", tr("KISA 가이드 항목별 결과", "Results by KISA guide item")),
        ("isms-p", tr("ISMS-P 인증기준별 결과", "Results by ISMS-P control")),
        ("details", tr("점검 항목별 상세 결과", "Detailed results by check")),
        ("plan", tr("조치 계획 및 이행 확인", "Remediation plan and follow-up")),
        ("pqc", tr("양자내성 준비도", "Post-quantum readiness")),
        ("appendix", tr("부록", "Appendix")),
    ]
    return sections


@cache
def _style() -> str:
    css = resources.files("webposture.report").joinpath("templates/report.css").read_text("utf-8")
    if "</" in css:  # The style sheet goes into the page as it is.
        raise ValueError("report.css must not contain a closing tag")
    return css


def style_hash() -> str:
    """The SHA-256 of the report's style sheet in base64, for the ``style-src`` of its CSP."""
    digest = hashlib.sha256(_style().encode("utf-8")).digest()
    return base64.b64encode(digest).decode("ascii")


@cache
def _environment() -> Environment:
    env = Environment(
        loader=PackageLoader("webposture.report", "templates"),
        autoescape=True,
        trim_blocks=True,
        lstrip_blocks=True,
        undefined=StrictUndefined,
    )
    env.filters["rich"] = rich
    env.filters["status"] = status_label
    env.filters["severity"] = severity_label
    env.filters["change"] = change_label
    env.globals["tr"] = tr
    return env


def _request_counts(report: Report) -> tuple[int, int, int]:
    """Requests by kind: HTTP, TLS handshakes, zone transfer requests to name servers."""
    tls = sum(1 for request in report.requests if request.method == "TLS")
    transfers = sum(1 for request in report.requests if request.method == "AXFR")
    return len(report.requests) - tls - transfers, tls, transfers


def render_html(
    report: Report,
    baseline: Report | None = None,
    *,
    inspection: Inspection | None = None,
    assessment: Assessment | None = None,
) -> str:
    """The report as an HTML document.

    ``baseline`` adds a comparison with an earlier scan. ``inspection`` and ``assessment``
    add the guide items judged on the server and those the assessor recorded.
    """
    extra = kisa_extra(report, inspection, assessment)
    comparison = compare(report, baseline) if baseline is not None else None
    fixes = fixes_for(report)
    counts = summary_counts(report)
    specs = load_checks()
    sections = _sections(report, comparison)
    http_requests, tls_handshakes, zone_requests = _request_counts(report)
    data = guide()
    context: dict[str, Any] = {
        "report": report,
        "language": get_language(),
        "zone": tr("KST", "UTC"),
        "scanned_at": report_time(report.scanned_at),
        "ownership_at": report_time(report.ownership_checked_at),
        "counts": counts,
        "total": len(report.findings),
        "fail_breakdown": fail_breakdown(report),
        "segments": bar_segments(counts),
        "bar_width": BAR_WIDTH,
        "bar_colors": BAR_COLORS,
        "pqc_line": pqc_line(report),
        "score_rows": score_rows(report),
        "groups": group_lines(report),
        "group_rows": group_rows(report),
        "timeline": timeline(),
        "fixes": fixes,
        "fix_for": {fix.finding.id: fix for fix in fixes},
        "criteria": {check_id: spec.pass_criteria for check_id, spec in specs.items()},
        "evidence": evidence,
        "kisa_rows": kisa_rows(report),
        "kisa_coverage": kisa_coverage(report, extra.judged if extra else frozenset()),
        "kisa_extra": extra,
        "tally_statuses": [(status.value, item_status_label(status)) for status in TALLY_STATUSES],
        "kisa_names": data["items"],
        "isms_rows": isms_rows(report),
        "isms_names": _names("isms_p.yaml", get_language()),
        "guide": data["guide"],
        "comparison": comparison,
        "baseline_at": report_time(comparison.baseline.scanned_at) if comparison else "",
        "http_requests": http_requests,
        "tls_handshakes": tls_handshakes,
        "zone_requests": zone_requests,
        "zone_transfer_ran": zone_transfer_ran(report),
        "limits": method_limits(
            exposure_ran(report),
            dns_ran(report),
            zone_transfer_ran(report),
            last_exposure=last_exposure_check(report),
            error_pages=has_checks(report, "EXP-05", "EXP-06"),
            methods=has_checks(report, "EXP-07", "EXP-08"),
        ),
        "options_requests": requests_with(report, "OPTIONS"),
        "trace_requests": requests_with(report, "TRACE"),
        "exposure_ran": exposure_ran(report),
        "dns_ran": dns_ran(report),
        "families": check_families(report),
        "exposure_only_codes": exposure_only_codes(report),
        "active_only_codes": active_only_codes(report),
        "sections": sections,
        "number": {anchor: index for index, (anchor, _) in enumerate(sections, start=1)},
        "title_of": dict(sections),
        "user_agent": USER_AGENT,
        "style": Markup(_style()),
        "style_hash": style_hash(),
    }
    text = _environment().get_template("report.html.j2").render(context)
    return text.strip() + "\n"


__all__ = [
    "AreaCoverage",
    "Change",
    "ChangeRow",
    "Comparison",
    "ComparisonError",
    "Extra",
    "ExtraRow",
    "Fix",
    "GuideItem",
    "IsmsRow",
    "KisaRow",
    "Verdict",
    "bar_segments",
    "change_label",
    "clean",
    "compare",
    "evidence",
    "isms_rows",
    "kisa_coverage",
    "kisa_extra",
    "kisa_rows",
    "render_html",
    "rich",
    "style_hash",
]
