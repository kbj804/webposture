"""Checks CI, SI, XS, SF, FD: the KISA web-application items that need crafted input.

They read what :mod:`webposture.probes.active` saw. The probe sends a benign marker into an
input the site exposes and keeps only which fixed sign the answer showed; these checks turn
that into a verdict. A sign of unsafe handling is reported as 취약 for the three items where
the sign is specific (SQL injection, cross-site scripting, file download) and for code
evaluation; for a server-side-request lead, where the probe can only tell that a parameter
is URL-shaped, the verdict is 점검 불가 with a note to confirm by hand. When the home page
exposes no input to test, the verdict is 점검 불가, because nothing was tested, never 양호.

The probe sends GET only. When the pages it read have forms submitted by POST, or Livewire
components (whose update requests are sent by POST), the summary ends with a sentence saying
that this input was seen and not tested. The sentence changes no verdict.
"""

from __future__ import annotations

from webposture.checks import make_finding, quote
from webposture.i18n import tr
from webposture.models import Finding, Status
from webposture.probes.active import (
    CLEAR,
    INDICATOR,
    NO_INPUTS,
    ActiveObservation,
    ItemResult,
)


def _parameters(item: ItemResult) -> str:
    """The parameters a sign was seen on, as a quoted list for the summary."""
    return ", ".join(quote(f"{hit.parameter} ({hit.path})") for hit in item.hits)


def _untested(check_id: str, observed: ActiveObservation) -> str:
    """What the probe saw on the pages it read but does not test, to end a summary with.

    The probe sends GET only. A clean result therefore says nothing about input a page sends
    by POST, and the summary says so when such input was seen: forms submitted by POST, for
    every item, and Livewire components, whose update requests are sent by POST, for the
    code injection item. Nothing is added when neither was seen or the probe did not run.
    """
    if not observed.ran:
        return ""
    notes = ""
    if observed.post_forms_seen:
        notes += tr(
            " 읽은 페이지에서 POST로 제출하는 폼이 {count}개 확인되었습니다. 이 점검은 POST로 "
            "보내는 입력을 시험하지 않으므로 해당 입력은 취약점 진단에서 확인하십시오.",
            " Forms submitted by POST seen on the pages read: {count}. This check does not "
            "test input sent by POST, so confirm those inputs in vulnerability testing.",
        ).format(count=observed.post_forms_seen)
    if check_id == "CI" and observed.livewire_seen:
        notes += tr(
            " 읽은 페이지에 Livewire 컴포넌트가 있습니다. 이 점검은 Livewire의 갱신 요청(POST)을 "
            "시험하지 않으며 설치된 버전은 페이지에 나타나지 않으므로, 서버에서 버전을 확인하여 "
            "Livewire의 보안 권고와 대조하십시오.",
            " A page read carries Livewire components. This check does not test Livewire's "
            "update requests (POST), and the installed version is not shown in the page, so "
            "check the version on the server against Livewire's security advisories.",
        )
    return notes


def _not_run(check_id: str, observed: ActiveObservation) -> Finding | None:
    """The verdict when the probe tested nothing, or ``None`` when it did test."""
    if observed.ran and observed.parameters_found:
        return None
    if not observed.ran:
        reason = observed.reason or tr(
            "능동 점검이 실행되지 않았습니다.", "The active check did not run."
        )
    else:
        reason = tr(
            "홈 페이지에서 시험할 입력(쿼리 파라미터나 폼 필드)을 찾지 못했습니다. "
            "입력을 받는 페이지에서 직접 시험하십시오.",
            "No input to test (a query parameter or a form field) was found on the home "
            "page. Test on a page that takes input yourself.",
        )
    return make_finding(check_id, Status.UNKNOWN, reason + _untested(check_id, observed))


def _active_finding(
    check_id: str,
    observed: ActiveObservation,
    item: ItemResult,
    *,
    found: str,
    clean: str,
    indicator_status: Status = Status.FAIL,
) -> Finding:
    early = tr(
        " 서버가 요청을 중단시켜 일부만 시험했습니다.",
        " The server stopped the requests, so only part was tested.",
    )
    tail = early if observed.stopped_early else ""
    untested = _untested(check_id, observed)
    not_run = _not_run(check_id, observed)
    if not_run is not None:
        return not_run
    if item.verdict == INDICATOR:
        return make_finding(
            check_id,
            indicator_status,
            found.format(parameters=_parameters(item)) + tail + untested,
        )
    if item.verdict == CLEAR:
        if observed.stopped_early:
            # The run was cut short (budget or a 429), so some inputs were never reached.
            # A clean result over only part of them is not a pass; report it as could-not-check.
            return make_finding(
                check_id,
                Status.UNKNOWN,
                tr(
                    "서버가 요청을 중단시켜 일부 입력만 시험했고, 시험한 범위에서는 징후가 "
                    "없었습니다. 전체를 확인하려면 직접 시험하십시오.",
                    "The server stopped the requests, so only some inputs were tested; no "
                    "sign appeared in those. Test the rest yourself to confirm.",
                )
                + untested,
            )
        return make_finding(
            check_id,
            Status.PASS,
            clean.format(count=observed.parameters_tested) + untested,
        )
    # NO_INPUTS for this item although other items had inputs, or any other label.
    return make_finding(
        check_id,
        Status.UNKNOWN,
        tr(
            "이 항목으로 시험할 입력을 찾지 못했습니다. 직접 확인하십시오.",
            "No input to test for this item was found. Confirm it yourself.",
        )
        + untested,
    )


def check_sql_injection(observed: ActiveObservation) -> Finding:
    return _active_finding(
        "SI",
        observed,
        observed.sql_injection,
        found=tr(
            "작은따옴표를 넣었을 때 데이터베이스 오류가 응답에 나타났습니다. SQL 인젝션 "
            "가능성이 있으니 확인하십시오: {parameters}.",
            "A single quote made a database error appear in the answer, a sign of possible "
            "SQL injection to confirm: {parameters}.",
        ),
        clean=tr(
            "시험한 입력 {count}개에서 데이터베이스 오류가 나타나지 않았습니다. 시험한 "
            "범위에서의 결과입니다.",
            "No database error appeared in the {count} inputs tested. This is the result "
            "within what was tested.",
        ),
    )


def check_cross_site_scripting(observed: ActiveObservation) -> Finding:
    return _active_finding(
        "XS",
        observed,
        observed.cross_site_scripting,
        found=tr(
            "넣은 값이 꺾쇠괄호까지 그대로 응답에 다시 나타났습니다. 출력 인코딩이 없어 "
            "교차 사이트 스크립팅 가능성이 있으니 확인하십시오: {parameters}.",
            "The value sent came back in the answer with its angle brackets intact. Output "
            "is not encoded, a sign of possible cross-site scripting to confirm: "
            "{parameters}.",
        ),
        clean=tr(
            "시험한 입력 {count}개에서 넣은 값이 인코딩 없이 그대로 나타나지 않았습니다. "
            "시험한 범위에서의 결과입니다.",
            "In the {count} inputs tested, the value sent did not come back unencoded. This "
            "is the result within what was tested.",
        ),
    )


def check_file_download(observed: ActiveObservation) -> Finding:
    return _active_finding(
        "FD",
        observed,
        observed.file_download,
        found=tr(
            "상위 경로 표기를 넣었을 때 웹 루트 밖 파일의 시작이 응답에 나타났습니다. 경로 "
            "순회로 파일을 내려받을 수 있으니 확인하십시오: {parameters}.",
            "A traversal sequence made the start of a file outside the web root appear in "
            "the answer, a sign that files can be downloaded by path traversal, to confirm: "
            "{parameters}.",
        ),
        clean=tr(
            "시험한 입력 {count}개에서 웹 루트 밖 파일이 나타나지 않았습니다. 시험한 "
            "범위에서의 결과입니다.",
            "In the {count} inputs tested, no file outside the web root appeared. This is "
            "the result within what was tested.",
        ),
    )


def check_code_injection(observed: ActiveObservation) -> Finding:
    return _active_finding(
        "CI",
        observed,
        observed.code_injection,
        found=tr(
            "넣은 식이 서버에서 계산된 결과로 응답에 나타났습니다. 입력이 코드나 템플릿으로 "
            "실행될 수 있으니 확인하십시오: {parameters}.",
            "An expression sent came back as its computed result, a sign that input may run "
            "as code or a template, to confirm: {parameters}.",
        ),
        clean=tr(
            "시험한 입력 {count}개에서 넣은 식이 계산되어 나타나지 않았습니다. 시험한 "
            "범위에서의 결과입니다.",
            "In the {count} inputs tested, an expression sent did not come back computed. "
            "This is the result within what was tested.",
        ),
    )


def check_server_side_request(observed: ActiveObservation) -> Finding:
    # The probe cannot confirm a server-side request without reaching other hosts, which it
    # will not do. It only tells that a parameter is URL-shaped, so the lead is a review item.
    return _active_finding(
        "SF",
        observed,
        observed.server_side_request,
        found=tr(
            "URL을 값으로 받는 것으로 보이는 파라미터가 있습니다. 서버 측 요청 위조(SSRF)는 "
            "내부 주소로의 요청을 수반하므로 자동으로 확인하지 않습니다. 이 파라미터가 서버에서 "
            "URL을 가져오는지 직접 확인하십시오: {parameters}.",
            "A parameter looks like it takes a URL as its value. Server-side request forgery "
            "involves requests to internal addresses, so it is not confirmed automatically. "
            "Check by hand whether this parameter makes the server fetch a URL: {parameters}.",
        ),
        clean=tr(
            "시험한 입력 {count}개에서 URL을 받는 것으로 보이는 파라미터가 없었습니다. "
            "시험한 범위에서의 결과입니다.",
            "None of the {count} inputs tested looked like it takes a URL. This is the "
            "result within what was tested.",
        ),
        indicator_status=Status.UNKNOWN,
    )


__all__ = [
    "NO_INPUTS",
    "check_code_injection",
    "check_cross_site_scripting",
    "check_file_download",
    "check_server_side_request",
    "check_sql_injection",
]
