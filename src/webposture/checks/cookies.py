"""Checks CKY-01 to CKY-03: cookie Secure, HttpOnly and SameSite.

Only cookies that the first page sets are visible. Cookies handed out after a login are
outside what a read-only scan can see, and the report says so.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from webposture.checks import make_finding, quote
from webposture.checks.page import no_https_summary
from webposture.i18n import tr
from webposture.models import Finding, Status
from webposture.probes.http import HttpObservation

_SESSION_NAME = re.compile(r"sess|sid\b|^sid|auth|token|jwt|login|remember", re.IGNORECASE)
# Double-submit CSRF tokens are read by JavaScript on purpose, so HttpOnly does not apply.
_CSRF_NAME = re.compile(r"csrf|xsrf", re.IGNORECASE)


def no_cookies() -> str:
    return tr(
        "첫 페이지가 쿠키를 설정하지 않습니다. "
        "로그인 이후에 설정되는 쿠키는 이 점검으로 확인할 수 없습니다.",
        "The first page does not set any cookies. "
        "Cookies that are set after login cannot be checked by this check.",
    )


@dataclass(frozen=True)
class Cookie:
    name: str
    secure: bool
    http_only: bool
    same_site: str | None
    """Lower-case value of the SameSite attribute, or ``None`` when it is absent."""

    @property
    def looks_like_session(self) -> bool:
        return bool(_SESSION_NAME.search(self.name)) and not _CSRF_NAME.search(self.name)


def parse_set_cookie(header: str) -> Cookie | None:
    pair, _, rest = header.partition(";")
    name = pair.partition("=")[0].strip()
    if not name:
        return None
    attributes: dict[str, str] = {}
    for part in rest.split(";"):
        key, _, value = part.strip().partition("=")
        if key:
            attributes[key.strip().lower()] = value.strip()
    same_site = attributes.get("samesite")
    return Cookie(
        name=name,
        secure="secure" in attributes,
        http_only="httponly" in attributes,
        same_site=same_site.lower() if same_site is not None else None,
    )


def cookies_of(observed: HttpObservation) -> list[Cookie]:
    """Cookies set anywhere on the HTTPS chain. A later cookie replaces an earlier one."""
    found: dict[str, Cookie] = {}
    for exchange in observed.secure:
        for header in exchange.values("set-cookie"):
            cookie = parse_set_cookie(header)
            if cookie is not None:
                found[cookie.name] = cookie
    return list(found.values())


def _names(cookies: list[Cookie]) -> str:
    return ", ".join(quote(cookie.name) for cookie in cookies)


def _same_site_text(cookie: Cookie) -> str:
    if cookie.same_site is None:
        return tr("SameSite 없음", "no SameSite")
    return quote(f"SameSite={cookie.same_site}")


def _seen(cookies: list[Cookie]) -> dict[str, object]:
    return {
        "cookies": [
            {
                "name": cookie.name,
                "secure": cookie.secure,
                "http_only": cookie.http_only,
                "same_site": cookie.same_site,
            }
            for cookie in cookies
        ]
    }


def check_secure(observed: HttpObservation) -> Finding:
    check_id = "CKY-01"
    if not observed.secure:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))
    cookies = cookies_of(observed)
    if not cookies:
        return make_finding(check_id, Status.NOT_APPLICABLE, no_cookies())

    bad = [cookie for cookie in cookies if not cookie.secure]
    if bad:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"Secure 속성이 없는 쿠키가 있습니다: {_names(bad)}.",
                f"There are cookies without the Secure attribute: {_names(bad)}.",
            ),
            _seen(cookies),
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"쿠키 {len(cookies)}개 모두 Secure 속성이 있습니다.",
            f"All cookies ({len(cookies)}) have the Secure attribute.",
        ),
        _seen(cookies),
    )


def check_http_only(observed: HttpObservation) -> Finding:
    check_id = "CKY-02"
    if not observed.secure:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))
    cookies = cookies_of(observed)
    if not cookies:
        return make_finding(check_id, Status.NOT_APPLICABLE, no_cookies())

    sessions = [cookie for cookie in cookies if cookie.looks_like_session]
    if not sessions:
        return make_finding(
            check_id,
            Status.NOT_APPLICABLE,
            tr(
                f"이름으로 볼 때 세션 쿠키로 보이는 쿠키가 없습니다. 받은 쿠키: {_names(cookies)}.",
                "Judging by name, no cookie looks like a session cookie. "
                f"Cookies received: {_names(cookies)}.",
            ),
            _seen(cookies),
        )
    bad = [cookie for cookie in sessions if not cookie.http_only]
    if bad:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"세션 쿠키로 보이는 쿠키에 HttpOnly 속성이 없습니다: {_names(bad)}.",
                "Cookies that look like session cookies have no HttpOnly attribute: "
                f"{_names(bad)}.",
            ),
            _seen(cookies),
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"세션 쿠키로 보이는 쿠키({_names(sessions)})에 HttpOnly 속성이 있습니다.",
            f"The cookies that look like session cookies ({_names(sessions)}) "
            "have the HttpOnly attribute.",
        ),
        _seen(cookies),
    )


def check_same_site(observed: HttpObservation) -> Finding:
    check_id = "CKY-03"
    if not observed.secure:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))
    cookies = cookies_of(observed)
    if not cookies:
        return make_finding(check_id, Status.NOT_APPLICABLE, no_cookies())

    bad = [cookie for cookie in cookies if cookie.same_site not in {"lax", "strict"}]
    if bad:
        details = ", ".join(
            tr(
                f"{quote(cookie.name)}({_same_site_text(cookie)})",
                f"{quote(cookie.name)} ({_same_site_text(cookie)})",
            )
            for cookie in bad
        )
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"SameSite가 Lax나 Strict가 아닌 쿠키가 있습니다: {details}.",
                f"There are cookies whose SameSite is neither Lax nor Strict: {details}.",
            ),
            _seen(cookies),
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"쿠키 {len(cookies)}개 모두 SameSite가 Lax나 Strict입니다.",
            f"All cookies ({len(cookies)}) have SameSite set to Lax or Strict.",
        ),
        _seen(cookies),
    )
