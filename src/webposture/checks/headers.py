"""Checks HDR-01 to HDR-06.

CSP, nosniff, clickjacking protection, referrer policy, server banner and CORS.
Every check reads the HTTP probe's observation and nothing else.
"""

from __future__ import annotations

import re
from typing import Any

from webposture.checks import make_finding, quote
from webposture.checks.page import Page, no_https_summary, page_of
from webposture.i18n import tr
from webposture.models import Finding, Status
from webposture.probes.http import HttpObservation

CSP = "content-security-policy"
CSP_REPORT_ONLY = "content-security-policy-report-only"

Policy = dict[str, list[str]]


def _missing(check_id: str, page: Page, message: str, seen: dict[str, Any]) -> Finding:
    """Verdict for an absent header: 취약 on a normal page, 점검 불가 otherwise."""
    if page.reliable:
        return make_finding(check_id, Status.FAIL, message, seen)
    return make_finding(check_id, Status.UNKNOWN, page.caveat, seen)


# --- HDR-01 Content-Security-Policy -------------------------------------------------


def parse_csp(values: list[str]) -> list[Policy]:
    """Parse header values into policies. Several policies may arrive comma-separated."""
    policies: list[Policy] = []
    for value in values:
        for serialized in value.split(","):
            policy: Policy = {}
            for part in serialized.split(";"):
                tokens = part.split()
                if tokens:
                    # The first occurrence of a directive wins (CSP3, "parse a policy").
                    policy.setdefault(tokens[0].lower(), [t.lower() for t in tokens[1:]])
            if policy:
                policies.append(policy)
    return policies


def script_weakness(policy: Policy) -> str | None:
    """Why this policy does not stop inline script, or ``None`` when it does."""
    if "script-src" in policy:
        sources = policy["script-src"]
    elif "default-src" in policy:
        sources = policy["default-src"]
    else:
        return "no-script-directive"
    if "'unsafe-inline'" not in sources:
        return None
    # Browsers ignore 'unsafe-inline' when a nonce, a hash or 'strict-dynamic' is present.
    overridden = any(
        source.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-"))
        or source == "'strict-dynamic'"
        for source in sources
    )
    return None if overridden else "unsafe-inline"


def check_csp(observed: HttpObservation) -> Finding:
    check_id = "HDR-01"
    page = page_of(observed)
    if page is None:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))

    enforced = page.values(CSP)
    report_only = page.values(CSP_REPORT_ONLY)
    seen: dict[str, Any] = {"header": enforced or None, "report_only": report_only or None}
    policies = parse_csp(enforced)
    if not policies:
        if report_only:
            return _missing(
                check_id,
                page,
                tr(
                    "Content-Security-Policy-Report-Only만 있습니다. 보고만 하고 막지는 않습니다.",
                    "Only Content-Security-Policy-Report-Only is present. "
                    "It only reports and does not block.",
                ),
                seen,
            )
        return _missing(
            check_id,
            page,
            tr(
                "Content-Security-Policy 헤더가 없습니다.",
                "There is no Content-Security-Policy header.",
            ),
            seen,
        )

    weaknesses = [script_weakness(policy) for policy in policies]
    seen["script_weakness"] = weaknesses
    # Every policy is enforced together, so one policy that blocks inline script is enough.
    if None in weaknesses:
        return make_finding(
            check_id,
            Status.PASS,
            tr(
                "정책이 있고 인라인 스크립트를 허용하지 않습니다.",
                "A policy is present and inline script is not allowed.",
            ),
            seen,
        )
    if "unsafe-inline" in weaknesses:
        message = tr(
            "정책은 있지만 스크립트에 'unsafe-inline'을 허용합니다.",
            "A policy is present, but 'unsafe-inline' is allowed for scripts.",
        )
    else:
        message = tr(
            "정책에 script-src나 default-src가 없어서 인라인 스크립트를 막지 못합니다.",
            "The policy has neither script-src nor default-src, so it cannot block inline script.",
        )
    return make_finding(check_id, Status.FAIL, message, seen)


# --- HDR-02 X-Content-Type-Options ---------------------------------------------------


def check_nosniff(observed: HttpObservation) -> Finding:
    check_id = "HDR-02"
    page = page_of(observed)
    if page is None:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))

    value = page.first("x-content-type-options")
    seen = {"header": value}
    if value is None:
        return _missing(
            check_id,
            page,
            tr(
                "X-Content-Type-Options 헤더가 없습니다.",
                "There is no X-Content-Type-Options header.",
            ),
            seen,
        )
    if value.strip().lower() == "nosniff":
        return make_finding(
            check_id,
            Status.PASS,
            tr(
                "X-Content-Type-Options: nosniff가 있습니다.",
                "X-Content-Type-Options: nosniff is present.",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.FAIL,
        tr(
            f"X-Content-Type-Options 값이 {quote(value)}입니다. nosniff여야 합니다.",
            f"The X-Content-Type-Options value is {quote(value)}. It must be nosniff.",
        ),
        seen,
    )


# --- HDR-03 clickjacking -------------------------------------------------------------

_BROAD_ANCESTORS = {"*", "http:", "https:"}


def check_frame_options(observed: HttpObservation) -> Finding:
    check_id = "HDR-03"
    page = page_of(observed)
    if page is None:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))

    xfo_values = page.values("x-frame-options")
    ancestors = [
        policy["frame-ancestors"]
        for policy in parse_csp(page.values(CSP))
        if "frame-ancestors" in policy
    ]
    seen: dict[str, Any] = {
        "x_frame_options": xfo_values or None,
        "frame_ancestors": ancestors or None,
    }

    # Several values, or values joined by a comma, are invalid and browsers ignore them.
    xfo = xfo_values[0].strip().upper() if len(xfo_values) == 1 else None
    if xfo in {"DENY", "SAMEORIGIN"}:
        return make_finding(
            check_id,
            Status.PASS,
            tr(f"X-Frame-Options: {xfo}가 있습니다.", f"X-Frame-Options: {xfo} is present."),
            seen,
        )

    tight = [sources for sources in ancestors if not _BROAD_ANCESTORS & set(sources)]
    if tight:
        shown = quote("frame-ancestors " + " ".join(tight[0]))
        return make_finding(
            check_id,
            Status.PASS,
            tr(f"CSP에 {shown}가 있습니다.", f"The CSP contains {shown}."),
            seen,
        )

    if ancestors:
        shown = quote("frame-ancestors " + " ".join(ancestors[0]))
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"CSP {shown}가 아무 사이트나 이 페이지를 프레임에 넣게 허용합니다.",
                f"CSP {shown} allows any site to put this page in a frame.",
            ),
            seen,
        )
    if xfo_values:
        shown = quote(", ".join(xfo_values))
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"X-Frame-Options 값 {shown}은 브라우저가 무시합니다. "
                "DENY나 SAMEORIGIN이어야 합니다.",
                f"Browsers ignore the X-Frame-Options value {shown}. "
                "It must be DENY or SAMEORIGIN.",
            ),
            seen,
        )
    return _missing(
        check_id,
        page,
        tr(
            "X-Frame-Options도 CSP frame-ancestors도 없습니다.",
            "There is neither X-Frame-Options nor CSP frame-ancestors.",
        ),
        seen,
    )


# --- HDR-04 Referrer-Policy ----------------------------------------------------------

_SAFE_REFERRER = {
    "no-referrer",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
}
_LEAKY_REFERRER = {"unsafe-url", "no-referrer-when-downgrade"}


def effective_referrer_policy(values: list[str]) -> str | None:
    """The last token a browser recognises wins; unknown tokens are skipped."""
    effective: str | None = None
    for value in values:
        for token in value.split(","):
            name = token.strip().lower()
            if name in _SAFE_REFERRER or name in _LEAKY_REFERRER:
                effective = name
    return effective


def check_referrer_policy(observed: HttpObservation) -> Finding:
    check_id = "HDR-04"
    page = page_of(observed)
    if page is None:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))

    values = page.values("referrer-policy")
    effective = effective_referrer_policy(values)
    seen = {"header": values or None, "effective": effective}
    if not values:
        return _missing(
            check_id,
            page,
            tr(
                "Referrer-Policy 헤더가 없어서 브라우저 기본값에 맡겨져 있습니다.",
                "There is no Referrer-Policy header, so the policy is left to the browser default.",
            ),
            seen,
        )
    if effective is None:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"Referrer-Policy 값 {quote(', '.join(values))}에 브라우저가 아는 정책이 없습니다.",
                f"The Referrer-Policy value {quote(', '.join(values))} "
                "contains no policy that browsers recognize.",
            ),
            seen,
        )
    if effective in _LEAKY_REFERRER:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"Referrer-Policy가 {effective}라서 다른 사이트로 전체 주소를 보냅니다.",
                f"Referrer-Policy is {effective}, so the full address is sent to other sites.",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(f"Referrer-Policy가 {effective}입니다.", f"Referrer-Policy is {effective}."),
        seen,
    )


# --- HDR-05 server banner ------------------------------------------------------------

_VERSION = re.compile(r"\d+\.\d+|/\d")
_BANNER_HEADERS = ("server", "x-powered-by")
_VERSION_ONLY_HEADERS = ("x-aspnet-version", "x-aspnetmvc-version")


def check_server_banner(observed: HttpObservation) -> Finding:
    check_id = "HDR-05"
    page = page_of(observed)
    if page is None:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))

    seen: dict[str, Any] = {}
    leaks: list[str] = []
    for name in _BANNER_HEADERS:
        for value in page.values(name):
            seen.setdefault(name, []).append(value)
            if _VERSION.search(value):
                leaks.append(f"{name}: {value}")
    for name in _VERSION_ONLY_HEADERS:
        for value in page.values(name):
            seen.setdefault(name, []).append(value)
            leaks.append(f"{name}: {value}")

    if leaks:
        shown = ", ".join(quote(leak) for leak in leaks)
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"응답 헤더에 버전이 노출됩니다: {shown}.",
                f"The response headers expose a version: {shown}.",
            ),
            seen,
        )
    if seen:
        shown = ", ".join(quote(f"{name}: {values[0]}") for name, values in seen.items())
        return make_finding(
            check_id,
            Status.PASS,
            tr(
                f"헤더는 있지만 버전은 없습니다: {shown}.",
                f"The headers are present but contain no version: {shown}.",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr("Server, X-Powered-By 헤더가 없습니다.", "There is no Server or X-Powered-By header."),
        seen,
    )


# --- HDR-06 CORS ---------------------------------------------------------------------


def check_cors(observed: HttpObservation) -> Finding:
    check_id = "HDR-06"
    answer = observed.cors
    if answer is None:
        reason = observed.cors_error or no_https_summary(observed)
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"CORS 응답을 확인하지 못했습니다. 이유: {reason}.",
                f"Could not check the CORS response. Reason: {reason}.",
            ),
        )

    allow_origin = answer.first("access-control-allow-origin")
    credentials = (answer.first("access-control-allow-credentials") or "").strip().lower()
    with_credentials = credentials == "true"
    seen = {
        "sent_origin": observed.cors_origin,
        "allow_origin": allow_origin,
        "allow_credentials": with_credentials,
    }
    if allow_origin is None:
        return make_finding(
            check_id,
            Status.PASS,
            tr(
                "다른 출처의 요청에 Access-Control-Allow-Origin을 반환하지 않습니다.",
                "Access-Control-Allow-Origin is not returned for a request from another origin.",
            ),
            seen,
        )

    origin = allow_origin.strip()
    reflected = origin.lower() == observed.cors_origin.lower()
    anyone = reflected or origin in {"*", "null"}
    if anyone and with_credentials:
        if reflected:
            how = tr(
                "요청에 넣은 임의의 출처를 그대로 허용하면서",
                "The arbitrary origin sent in the request is allowed unchanged, and",
            )
        else:
            how = tr(
                f"출처 {quote(origin)}을 허용하면서", f"The origin {quote(origin)} is allowed, and"
            )
        note = ""
        if origin == "*":
            note = tr(
                " 브라우저는 * 조합을 막지만 설정 의도를 확인하십시오.",
                " Browsers block the combination with *, "
                "but verify the intent of the configuration.",
            )
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"{how} 자격 증명(쿠키)도 허용합니다.{note}",
                f"{how} credentials (cookies) are also allowed.{note}",
            ),
            seen,
        )
    if anyone:
        return make_finding(
            check_id,
            Status.PASS,
            tr(
                "임의의 출처를 허용하지만 자격 증명(쿠키)은 허용하지 않습니다.",
                "Any origin is allowed, but credentials (cookies) are not allowed.",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"정해진 출처 {quote(origin)}만 허용합니다.",
            f"Only the specified origin {quote(origin)} is allowed.",
        ),
        seen,
    )
