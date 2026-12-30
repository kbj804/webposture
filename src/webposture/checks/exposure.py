"""Checks EXP-01 to EXP-08: things that answer from outside and should not.

They read what :mod:`webposture.probes.exposure` saw. EXP-01 to EXP-04 judge its fixed
list of paths: a verdict of 양호 there means "nothing was found on that list", and the
summary of every finding says how many paths that was. EXP-05 and EXP-06 read the answer
to a path that cannot exist as the site's error page. EXP-07 and EXP-08 read the answers
to two ``OPTIONS`` requests and one ``TRACE`` request. A request the probe could not get
an answer to makes the verdict 점검 불가, because an unanswered question is not a clean
answer.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from webposture.checks import make_finding, quote
from webposture.i18n import tr
from webposture.models import Finding, Status
from webposture.probes.exposure import (
    ADMIN,
    DEFAULTS,
    FILES,
    LISTING,
    WRITING_METHODS,
    ErrorPageObservation,
    ExposureObservation,
    OptionsAnswer,
    PathObservation,
)

EXPOSED = "exposed"
ABSENT = "absent"
UNCLEAR = "unclear"
UNANSWERED = "unanswered"


def _paths(items: list[PathObservation]) -> str:
    return ", ".join(quote(item.path) for item in items)


def _no_answer(check_id: str, observed: ExposureObservation) -> Finding | None:
    """The finding for a probe that could not ask anything, or ``None`` when it could."""
    if observed.scheme is not None:
        return None
    reason = observed.error or observed.stopped or tr("응답이 없습니다", "no response")
    return make_finding(
        check_id,
        Status.UNKNOWN,
        tr(
            f"사이트에 접속하지 못해 확인하지 못했습니다. 이유: {reason}.",
            f"Could not check because the site could not be reached. Reason: {reason}.",
        ),
    )


def _unanswered_text(observed: ExposureObservation, unanswered: list[PathObservation]) -> str:
    why = (
        tr(f" 중단 이유: {observed.stopped}.", f" Why the scan stopped: {observed.stopped}.")
        if observed.stopped
        else ""
    )
    return tr(
        f"경로 {len(unanswered)}개는 응답을 확인하지 못했습니다: {_paths(unanswered)}.{why}",
        f"{len(unanswered)} path(s) could not be checked: {_paths(unanswered)}.{why}",
    )


def marked_state(item: PathObservation) -> str:
    """Where one path of a mark-based check stands."""
    if not item.sent or item.error is not None or item.status is None or item.status == 429:
        return UNANSWERED
    if item.mark is not None:
        return EXPOSED
    if 200 <= item.status < 300 and not item.body_read:
        return UNANSWERED
    return ABSENT


def _seen(items: list[PathObservation], states: dict[str, str]) -> dict[str, Any]:
    return {
        "paths": [
            {
                "path": item.path,
                "status": item.status,
                "result": states[item.path],
                **({"mark": item.mark} if item.mark else {}),
            }
            for item in items
        ]
    }


def _marked_check(
    check_id: str,
    group: str,
    observed: ExposureObservation,
    *,
    found: str | Callable[[list[PathObservation]], str],
    clean: str,
) -> Finding:
    """Shared verdict for the checks that look for a mark in the body.

    ``found`` and ``clean`` are sentence templates in the language of the report.
    ``found`` takes ``{paths}``, ``clean`` takes ``{count}``. ``found`` may also be a
    function that writes the sentence from the exposed paths, for a check whose marks do
    not all mean the same thing.
    """
    silent = _no_answer(check_id, observed)
    if silent is not None:
        return silent
    items = observed.of(group)
    states = {item.path: marked_state(item) for item in items}
    seen = _seen(items, states)
    exposed = [item for item in items if states[item.path] == EXPOSED]
    unanswered = [item for item in items if states[item.path] == UNANSWERED]
    if exposed:
        summary = found(exposed) if callable(found) else found.format(paths=_paths(exposed))
        return make_finding(check_id, Status.FAIL, summary, seen)
    if unanswered:
        answered = len(items) - len(unanswered)
        rest = tr(
            f"응답을 확인한 경로 {answered}개에서는 발견되지 않았습니다.",
            f"Nothing was found on the {answered} path(s) that answered.",
        )
        return make_finding(
            check_id, Status.UNKNOWN, f"{_unanswered_text(observed, unanswered)} {rest}", seen
        )
    return make_finding(check_id, Status.PASS, clean.format(count=len(items)), seen)


def check_directory_listing(observed: ExposureObservation) -> Finding:
    return _marked_check(
        "EXP-01",
        LISTING,
        observed,
        found=tr(
            "디렉터리의 파일 목록이 응답으로 표시됩니다: {paths}.",
            "The server answers with a list of the files in a directory: {paths}.",
        ),
        clean=tr(
            "확인한 디렉터리 경로 {count}개에서 파일 목록이 표시되지 않았습니다.",
            "None of the {count} directory paths checked showed a file listing.",
        ),
    )


def check_repository_files(observed: ExposureObservation) -> Finding:
    return _marked_check(
        "EXP-02",
        FILES,
        observed,
        found=tr(
            "저장소 또는 환경 설정 파일을 외부에서 내려받을 수 있습니다: {paths}. "
            "파일의 내용은 리포트에 기록하지 않습니다.",
            "Repository or environment files can be downloaded from outside: {paths}. "
            "The report does not record their contents.",
        ),
        clean=tr(
            "확인한 파일 경로 {count}개가 외부에서 열리지 않았습니다.",
            "None of the {count} file paths checked could be opened from outside.",
        ),
    )


DEV_CLIENT_MARK = "vite-dev-client"
DEV_BLOCKED_MARK = "vite-blocked-host"
DEV_SERVER_MARKS = (DEV_CLIENT_MARK, DEV_BLOCKED_MARK)
"""Marks of EXP-03 that mean a development server answered, not a page left from installation."""


def _default_pages_found(exposed: list[PathObservation]) -> str:
    """The summary of a failing EXP-03: default pages and a development server read differently."""
    pages = [item for item in exposed if item.mark not in DEV_SERVER_MARKS]
    client = [item for item in exposed if item.mark == DEV_CLIENT_MARK]
    blocked = [item for item in exposed if item.mark == DEV_BLOCKED_MARK]
    parts: list[str] = []
    if pages:
        parts.append(
            tr(
                "서버 소프트웨어의 상태 페이지 또는 기본 설치 페이지가 외부에 열려 있습니다: "
                f"{_paths(pages)}.",
                "Status pages or default pages of the server software are open to the outside: "
                f"{_paths(pages)}.",
            )
        )
    if client:
        parts.append(
            tr(
                f"Vite 개발 서버의 클라이언트 모듈이 외부에 응답합니다: {_paths(client)}. "
                "개발 서버가 외부에 열려 있습니다.",
                "The client module of a Vite development server answers from outside: "
                f"{_paths(client)}. The development server is open to the outside.",
            )
        )
    if blocked:
        parts.append(
            tr(
                "Vite 개발 서버가 이 호스트 이름의 요청을 거부하는 페이지로 응답했습니다: "
                f"{_paths(blocked)}. 개발 서버가 외부에서 닿는 위치에 있으며, 이 제한"
                "(server.allowedHosts)은 IP 주소로 보낸 요청에는 적용되지 않습니다.",
                "A Vite development server answered with its page that refuses requests for "
                f"this host name: {_paths(blocked)}. The development server can be reached "
                "from outside, and this restriction (server.allowedHosts) does not apply to "
                "requests sent to an IP address.",
            )
        )
    return " ".join(parts)


def check_default_pages(observed: ExposureObservation) -> Finding:
    return _marked_check(
        "EXP-03",
        DEFAULTS,
        observed,
        found=_default_pages_found,
        clean=tr(
            "확인한 경로 {count}개에서 상태 페이지, 기본 설치 페이지, 개발 서버가 발견되지 "
            "않았습니다.",
            "None of the {count} paths checked showed a status page, a default page or a "
            "development server.",
        ),
    )


# --- EXP-04 administrator pages ------------------------------------------------------


def admin_state(item: PathObservation) -> tuple[str, str]:
    """Where one administrator path stands, and the reason code that goes in ``observed``."""
    if not item.sent or item.error is not None or item.status is None or item.status == 429:
        return UNANSWERED, "no_answer"
    status = item.final_status if item.final_status is not None else item.status
    if item.same_as_missing and (status < 400 or status == 401):
        return ABSENT, "same_as_missing_page"
    if status == 401 and item.auth_scheme:
        return EXPOSED, "auth_prompt"
    if 200 <= status < 300:
        if item.password_field:
            return EXPOSED, "login_form"
        return UNCLEAR, "page_answers"
    if 300 <= status < 400:
        return UNCLEAR, "redirect_elsewhere" if item.external else "redirect"
    return ABSENT, "refused" if status in (401, 403) else "not_found"


def _admin_reason(item: PathObservation, reason: str) -> str:
    """One administrator path with what was seen there, for a summary sentence."""
    where = quote(item.path)
    if item.final_path and item.final_path != item.path:
        where = tr(
            f"{where}({quote(item.final_path)}로 이동)",
            f"{where} (which redirects to {quote(item.final_path)})",
        )
    texts = {
        "login_form": tr("로그인 화면", "a login form"),
        "auth_prompt": tr(
            f"인증 요청(401 {item.auth_scheme})",
            f"an authentication prompt (401 {item.auth_scheme})",
        ),
        "page_answers": tr("페이지가 응답함", "a page answers"),
        "redirect": tr("리다이렉트가 이어짐", "the redirects continue"),
        "redirect_elsewhere": tr("다른 호스트로 이동", "a redirect to another host"),
    }
    return f"{where}: {texts[reason]}"


def check_admin_pages(observed: ExposureObservation) -> Finding:
    check_id = "EXP-04"
    silent = _no_answer(check_id, observed)
    if silent is not None:
        return silent
    items = observed.of(ADMIN)
    judged = {item.path: admin_state(item) for item in items}
    seen: dict[str, Any] = {
        "missing_page_status": observed.missing_status,
        "paths": [
            {
                "path": item.path,
                "status": item.status,
                **({"final_path": item.final_path} if item.final_path else {}),
                **({"final_status": item.final_status} if item.final_status is not None else {}),
                "result": judged[item.path][0],
                "reason": judged[item.path][1],
            }
            for item in items
        ],
    }

    def described(state: str) -> str:
        return "; ".join(
            _admin_reason(item, judged[item.path][1])
            for item in items
            if judged[item.path][0] == state
        )

    exposed = [item for item in items if judged[item.path][0] == EXPOSED]
    unclear = [item for item in items if judged[item.path][0] == UNCLEAR]
    unanswered = [item for item in items if judged[item.path][0] == UNANSWERED]
    if exposed:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"유추하기 쉬운 경로에서 로그인 화면이나 인증 요청이 외부에 응답합니다. "
                f"{described(EXPOSED)}. 접근 제한이나 2차 인증의 적용 여부는 이 점검으로 "
                "확인할 수 없습니다.",
                f"A login form or an authentication prompt answers from outside on a path "
                f"that is easy to guess. {described(EXPOSED)}. Whether access restrictions "
                "or a second authentication factor apply cannot be seen by this check.",
            ),
            seen,
        )
    if unclear or unanswered:
        parts = []
        if unclear:
            parts.append(
                tr(
                    f"없는 페이지와 다르게 응답하는 경로가 있으나 관리자 페이지인지는 확인하지 "
                    f"못했습니다. {described(UNCLEAR)}. 브라우저에서 직접 확인하십시오.",
                    f"Some paths answer differently from a page that does not exist, but "
                    f"whether they are administrator pages could not be told. "
                    f"{described(UNCLEAR)}. Open them in a browser to confirm.",
                )
            )
        if unanswered:
            parts.append(_unanswered_text(observed, unanswered))
        return make_finding(check_id, Status.UNKNOWN, " ".join(parts), seen)
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"확인한 관리자 경로 {len(items)}개에서 로그인 화면이나 인증 요청이 응답하지 "
            "않았습니다.",
            f"None of the {len(items)} administrator paths checked answered with a login form "
            "or an authentication prompt.",
        ),
        seen,
    )


# --- EXP-05 and EXP-06 error pages ---------------------------------------------------


def _error_page_software(mark: str) -> str:
    """The software whose built-in error page a mark stands for."""
    names = {
        "nginx-error-page": tr("nginx 계열", "nginx or a server built on it"),
        "apache-error-document": "Apache HTTP Server",
        "tomcat-error-report": "Apache Tomcat",
        "iis-error-page": "IIS",
        "python-http-server": tr("Python 내장 서버", "Python's built-in server"),
    }
    return names.get(mark, mark)


def _leak_text(mark: str) -> str:
    """What a leak mark means, for a summary sentence."""
    texts = {
        "server-version": tr("서버 소프트웨어의 버전", "the version of the server software"),
        "stack-trace": tr("스택 트레이스 또는 오류 메시지", "a stack trace or an error message"),
        "file-path": tr("서버의 파일 경로", "a path of the server's file system"),
        "debug-page": tr("디버그 페이지", "a debug page"),
    }
    return texts.get(mark, mark)


def _error_page(
    check_id: str, observed: ExposureObservation
) -> tuple[ErrorPageObservation | None, Finding | None]:
    """The error page to judge, or the finding that says why there is none to judge."""
    silent = _no_answer(check_id, observed)
    if silent is not None:
        return None, silent
    page = observed.error_page
    if page is None or page.status is None:
        return None, make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                "존재하지 않는 경로의 응답을 확인하지 못했습니다.",
                "The answer to a path that does not exist could not be checked.",
            ),
        )
    seen: dict[str, Any] = {"status": page.status}
    if page.status == 429:
        return None, make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                "서버가 요청이 너무 많다고 응답하여(429) 에러 페이지를 확인하지 못했습니다.",
                "The server answered that there were too many requests (429), so the error "
                "page could not be checked.",
            ),
            seen,
        )
    if 300 <= page.status < 400:
        return None, make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"존재하지 않는 경로의 요청이 {page.status} 응답으로 다른 주소에 넘겨져 "
                "에러 페이지를 확인하지 못했습니다.",
                f"A request for a path that does not exist is sent on to another address "
                f"with a {page.status} response, so the error page could not be checked.",
            ),
            seen,
        )
    if page.status < 400:
        return None, make_finding(
            check_id,
            Status.NOT_APPLICABLE,
            tr(
                f"존재하지 않는 경로에 에러 응답이 아닌 {page.status} 응답을 반환하므로 "
                "확인할 에러 페이지가 없습니다.",
                f"A path that does not exist is answered with {page.status}, not with an "
                "error response, so there is no error page to check.",
            ),
            seen,
        )
    if not page.body_read:
        return None, make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"에러 응답({page.status})의 본문을 읽지 못해 확인하지 못했습니다.",
                f"The body of the error response ({page.status}) could not be read, so this "
                "was not checked.",
            ),
            seen,
        )
    return page, None


def check_default_error_page(observed: ExposureObservation) -> Finding:
    """EXP-05: the site answers a missing page with a page of its own."""
    check_id = "EXP-05"
    page, finding = _error_page(check_id, observed)
    if page is None:
        assert finding is not None
        return finding
    seen: dict[str, Any] = {"status": page.status, "default_page": page.default_page}
    if page.default_page is not None:
        software = _error_page_software(page.default_page)
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"존재하지 않는 경로에 서버 소프트웨어({software})의 기본 에러 페이지가 "
                f"표시됩니다(응답 {page.status}).",
                f"A path that does not exist is answered with the default error page of "
                f"the server software ({software}), with status {page.status}.",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"존재하지 않는 경로의 응답({page.status})은 식별 대상인 서버 소프트웨어(nginx 계열, "
            "Apache HTTP Server, Apache Tomcat, IIS, Python 내장 서버)의 기본 에러 페이지가 "
            "아닙니다. 그 밖의 소프트웨어의 기본 페이지는 식별하지 못합니다.",
            f"The answer to a path that does not exist ({page.status}) is not the default "
            "error page of the server software this check recognizes (nginx and servers "
            "built on it, Apache HTTP Server, Apache Tomcat, IIS, Python's built-in server). "
            "Default pages of other software are not recognized.",
        ),
        seen,
    )


def check_error_page_details(observed: ExposureObservation) -> Finding:
    """EXP-06: the error page gives nothing away about the server."""
    check_id = "EXP-06"
    page, finding = _error_page(check_id, observed)
    if page is None:
        assert finding is not None
        return finding
    seen: dict[str, Any] = {"status": page.status, "leaks": list(page.leaks)}
    if page.leaks:
        shown = ", ".join(_leak_text(mark) for mark in page.leaks)
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"존재하지 않는 경로의 에러 페이지(응답 {page.status})에 다음 정보가 "
                f"표시됩니다: {shown}. 표시된 내용은 리포트에 기록하지 않습니다.",
                f"The error page for a path that does not exist (status {page.status}) "
                f"shows the following: {shown}. The report does not record what was shown.",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"존재하지 않는 경로의 에러 페이지(응답 {page.status})에서 정해진 형식의 서버 버전, "
            "파일 경로, 스택 트레이스가 발견되지 않았습니다. 서버 오류(500)가 발생했을 때의 "
            "화면은 확인하지 않았습니다.",
            f"The error page for a path that does not exist (status {page.status}) shows "
            "no server version, file path or stack trace in the forms this check looks "
            "for. The page shown on a server error (500) was not checked.",
        ),
        seen,
    )


# --- EXP-07 and EXP-08 methods -------------------------------------------------------


def _settled(status: int | None) -> bool:
    """True when a status is the server's own answer to the method that was asked.

    A redirect only points somewhere else, and 429 or a server error says the request was
    not served, so none of them shows what the server does with the method. 501 is the
    exception among the server errors: it means the method is not implemented.
    """
    if status is None or status == 429 or 300 <= status < 400:
        return False
    return status < 500 or status == 501


def _options_answered(answer: OptionsAnswer) -> bool:
    return answer.sent and answer.error is None and _settled(answer.status)


def _stopped_text(observed: ExposureObservation) -> str:
    if not observed.stopped:
        return ""
    return tr(f" 중단 이유: {observed.stopped}.", f" Why the scan stopped: {observed.stopped}.")


def check_webdav(observed: ExposureObservation) -> Finding:
    """EXP-07: no answer to ``OPTIONS`` announces WebDAV."""
    check_id = "EXP-07"
    silent = _no_answer(check_id, observed)
    if silent is not None:
        return silent
    options = observed.methods.options if observed.methods is not None else []
    seen: dict[str, Any] = {
        "options": [
            {"path": item.path, "status": item.status, "dav": item.dav, "allow": item.allow}
            for item in options
        ]
    }
    announced = [item for item in options if _options_answered(item) and item.dav]
    unanswered = [item for item in options if not _options_answered(item)]
    if announced:
        where = ", ".join(quote(item.path) for item in announced)
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"OPTIONS 요청의 응답에 WebDAV를 알리는 헤더(DAV)가 있습니다: {where}. "
                "WebDAV가 활성화되어 있습니다.",
                f"The answer to an OPTIONS request carries the header that announces WebDAV "
                f"(DAV): {where}. WebDAV is enabled.",
            ),
            seen,
        )
    if not any(item.sent for item in options):
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"OPTIONS 요청을 보내지 못해 확인하지 못했습니다.{_stopped_text(observed)}",
                f"The OPTIONS requests were not sent, so this was not checked."
                f"{_stopped_text(observed)}",
            ),
            seen,
        )
    if unanswered:
        answered = len(options) - len(unanswered)
        rest = (
            tr(
                f" 답을 얻은 요청 {answered}개에는 DAV 헤더가 없었습니다.",
                f" The {answered} request(s) that were answered carried no DAV header.",
            )
            if answered
            else ""
        )
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"OPTIONS 요청 {len(unanswered)}개에서 서버의 답을 얻지 못했습니다(응답 없음, "
                f"리다이렉트, 429 또는 서버 오류).{_stopped_text(observed)}{rest}",
                f"{len(unanswered)} OPTIONS request(s) got no answer from the server itself "
                f"(no response, a redirect, a 429 or a server error)."
                f"{_stopped_text(observed)}{rest}",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"OPTIONS 요청 {len(options)}개의 응답에 WebDAV를 알리는 헤더가 없습니다. "
            "OPTIONS 응답에 드러나지 않는 WebDAV 설정(예: nginx의 dav_methods)은 이 점검으로 "
            "확인할 수 없습니다.",
            f"None of the {len(options)} answers to OPTIONS carries a header that announces "
            "WebDAV. A WebDAV setting that does not show in an answer to OPTIONS, such as "
            "dav_methods in nginx, cannot be seen by this check.",
        ),
        seen,
    )


def _writing_methods(observed: ExposureObservation) -> list[str]:
    """Methods that write, as far as an ``Allow`` header of the site lists them."""
    options = observed.methods.options if observed.methods is not None else []
    listed = {name for item in options for name in item.allow}
    return [name for name in WRITING_METHODS if name in listed]


def check_http_methods(observed: ExposureObservation) -> Finding:
    """EXP-08: the server does not send a ``TRACE`` request back."""
    check_id = "EXP-08"
    silent = _no_answer(check_id, observed)
    if silent is not None:
        return silent
    trace = observed.methods.trace if observed.methods is not None else None
    writing = _writing_methods(observed)
    seen: dict[str, Any] = {
        "trace": {
            "status": trace.status if trace is not None else None,
            "echoed": trace.echoed if trace is not None else False,
        },
        "allow_writing": writing,
    }
    listed = ""
    if writing:
        names = ", ".join(writing)
        listed = tr(
            f" OPTIONS 응답의 Allow 헤더에 저장된 내용을 바꾸는 메서드가 있습니다: {names}. "
            "이 메서드가 실제로 동작하는지는 요청을 보내 확인하지 않았으므로 서버 설정에서 "
            "확인하십시오.",
            f" The Allow header of an answer to OPTIONS lists methods that change what is "
            f"stored: {names}. Whether they work was not tried, so check the server "
            "configuration.",
        )
    if trace is None or not trace.sent:
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"TRACE 요청을 보내지 못해 확인하지 못했습니다.{_stopped_text(observed)}{listed}",
                f"The TRACE request was not sent, so this was not checked."
                f"{_stopped_text(observed)}{listed}",
            ),
            seen,
        )
    if trace.error is None and trace.status is not None and not _settled(trace.status):
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"TRACE 요청에 {trace.status} 응답을 반환하여 서버가 TRACE를 처리하는지 확인하지 "
                f"못했습니다. 리다이렉트, 요청 과다(429), 서버 오류 응답으로는 TRACE의 처리 "
                f"여부를 알 수 없습니다.{_stopped_text(observed)}{listed}",
                f"The TRACE request was answered with {trace.status}, which does not show "
                f"whether the server handles TRACE: a redirect, a 429 or a server error says "
                f"nothing about it.{_stopped_text(observed)}{listed}",
            ),
            seen,
        )
    if trace.status is None or trace.error is not None:
        reason = trace.error or tr("응답이 없습니다", "no response")
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"TRACE 요청의 응답을 확인하지 못했습니다. 이유: {reason}."
                f"{_stopped_text(observed)}{listed}",
                f"The answer to the TRACE request could not be checked. Reason: {reason}."
                f"{_stopped_text(observed)}{listed}",
            ),
            seen,
        )
    if trace.echoed:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"TRACE 요청에 서버가 요청 내용을 그대로 돌려줍니다(응답 {trace.status}).{listed}",
                f"The server sends a TRACE request back as it received it "
                f"(status {trace.status}).{listed}",
            ),
            seen,
        )
    if trace.status is not None and 200 <= trace.status < 300 and not trace.body_read:
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"TRACE 요청에 {trace.status} 응답을 반환했으나 본문을 읽지 못해 요청 내용을 "
                f"돌려주는지 확인하지 못했습니다.{listed}",
                f"The TRACE request was answered with {trace.status}, but the body could not "
                f"be read, so it could not be told whether the request is sent back.{listed}",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"TRACE 요청에 서버가 요청 내용을 돌려주지 않습니다(응답 {trace.status}).{listed}",
            f"The server does not send a TRACE request back (status {trace.status}).{listed}",
        ),
        seen,
    )
