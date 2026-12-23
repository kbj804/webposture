"""Checks EXP-01 to EXP-04: things that answer from outside and should not.

They read what :mod:`webposture.probes.exposure` saw on its fixed list of paths. A verdict
of 양호 here means "nothing was found on that list", and the summary of every finding says
how many paths that was. A path the probe could not ask about makes the verdict 점검 불가,
because an unanswered question is not a clean answer.
"""

from __future__ import annotations

from typing import Any

from webposture.checks import make_finding, quote
from webposture.i18n import tr
from webposture.models import Finding, Status
from webposture.probes.exposure import (
    ADMIN,
    DEFAULTS,
    FILES,
    LISTING,
    ExposureObservation,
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
    found: str,
    clean: str,
) -> Finding:
    """Shared verdict for the checks that look for a mark in the body.

    ``found`` and ``clean`` are sentence templates in the language of the report.
    ``found`` takes ``{paths}``, ``clean`` takes ``{count}``.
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
        return make_finding(check_id, Status.FAIL, found.format(paths=_paths(exposed)), seen)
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


def check_default_pages(observed: ExposureObservation) -> Finding:
    return _marked_check(
        "EXP-03",
        DEFAULTS,
        observed,
        found=tr(
            "서버 소프트웨어의 상태 페이지 또는 기본 설치 페이지가 외부에 열려 있습니다: {paths}.",
            "Status pages or default pages of the server software are open to the outside: "
            "{paths}.",
        ),
        clean=tr(
            "확인한 경로 {count}개에서 상태 페이지나 기본 설치 페이지가 표시되지 않았습니다.",
            "None of the {count} paths checked showed a status page or a default page.",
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
