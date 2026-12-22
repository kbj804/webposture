"""Checks HDR-01 to HDR-08.

CSP, nosniff, clickjacking protection, referrer policy, server banner, CORS,
Permissions-Policy and Cross-Origin-Opener-Policy.
Every check reads the HTTP probe's observation and nothing else.
"""

from __future__ import annotations

import re
from typing import Any

from webposture.checks import make_finding, quote
from webposture.checks.page import Page, no_https_summary, page_of
from webposture.i18n import tr
from webposture.models import Finding, Status
from webposture.probes.http import (
    DEPRECATED_HEADERS,
    PRODUCT_HEADERS,
    VERSION_HEADERS,
    HttpObservation,
)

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


def check_server_banner(observed: HttpObservation) -> Finding:
    check_id = "HDR-05"
    page = page_of(observed)
    if page is None:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))

    seen: dict[str, Any] = {}
    leaks: list[str] = []
    for name in PRODUCT_HEADERS:
        for value in page.values(name):
            seen.setdefault(name, []).append(value)
            if _VERSION.search(value):
                leaks.append(f"{name}: {value}")
    for name in VERSION_HEADERS:
        for value in page.values(name):
            seen.setdefault(name, []).append(value)
            if value.strip():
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
        tr(
            "Server, X-Powered-By처럼 제품을 알리는 헤더가 없습니다.",
            "There is no header that names a product, such as Server or X-Powered-By.",
        ),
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


# --- HDR-07 Permissions-Policy -------------------------------------------------------

PERMISSIONS_POLICY = "permissions-policy"
FEATURE_POLICY = "feature-policy"

# Features that reach a device or a payment. An allowlist of "*" grants one to every origin.
_POWERFUL_FEATURES = (
    "camera",
    "microphone",
    "geolocation",
    "display-capture",
    "payment",
    "usb",
    "serial",
    "bluetooth",
    "hid",
    "midi",
)

_KEY = r"[a-z*][a-z0-9_\-.*]*"
_BARE = (
    r"\"(?:[^\"\\]|\\.)*\""  # a quoted string
    r"|[A-Za-z*][!#$%&'*+\-.^_`|~0-9A-Za-z:/]*"  # a token such as self or *
    r"|-?\d[\d.]*|\?[01]"  # a number or a boolean
)
_PARAMETERS = rf"(?:\s*;\s*{_KEY}(?:=(?:{_BARE}))?)*"
_SF_KEY = re.compile(_KEY)
_SF_BARE_ITEM = re.compile(_BARE)
_SF_ITEM = re.compile(rf"(?:{_BARE}){_PARAMETERS}")
_SF_PARAMETERS = re.compile(_PARAMETERS)


def _split_outside(text: str, separator: str) -> list[str] | None:
    """Split on ``separator`` outside quoted strings and parentheses.

    ``None`` when a quote or a parenthesis is left open, or parentheses are nested.
    """
    parts: list[str] = []
    current: list[str] = []
    quoted = False
    depth = 0
    index = 0
    while index < len(text):
        char = text[index]
        if quoted:
            if char == "\\" and index + 1 < len(text):
                current.append(text[index : index + 2])
                index += 2
                continue
            if char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == "(":
            depth += 1
            if depth > 1:
                return None
        elif char == ")":
            depth -= 1
            if depth < 0:
                return None
        elif char == separator and depth == 0:
            parts.append("".join(current))
            current = []
            index += 1
            continue
        current.append(char)
        index += 1
    if quoted or depth:
        return None
    parts.append("".join(current))
    return parts


def _closing_parenthesis(value: str) -> int:
    """Index of the ``)`` that closes the inner list opened by ``value[0]``, or ``-1``."""
    quoted = False
    index = 1
    while index < len(value):
        char = value[index]
        if quoted:
            if char == "\\":
                index += 1
            elif char == '"':
                quoted = False
        elif char == '"':
            quoted = True
        elif char == ")":
            return index
        index += 1
    return -1


def _allowlist(value: str) -> str | None:
    """Normalise one member value: ``*``, ``()``, ``(self "https://a.example")``.

    Parameters are dropped. ``None`` when the value is neither an item nor an inner list
    of items, which makes the whole header invalid.
    """
    value = value.strip()
    if not value.startswith("("):
        match = _SF_BARE_ITEM.match(value)
        if match is None or _SF_PARAMETERS.fullmatch(value[match.end() :]) is None:
            return None
        return match.group()
    close = _closing_parenthesis(value)
    if close < 0 or _SF_PARAMETERS.fullmatch(value[close + 1 :]) is None:
        return None
    items = [item for item in (_split_outside(value[1:close], " ") or []) if item]
    if any(_SF_ITEM.fullmatch(item) is None for item in items):
        return None
    bare = [match.group() for item in items if (match := _SF_BARE_ITEM.match(item))]
    return "*" if "*" in bare else f"({' '.join(bare)})"


def parse_permissions_policy(values: list[str]) -> dict[str, str] | None:
    """``camera=(), geolocation=(self)`` as ``{"camera": "()", "geolocation": "(self)"}``.

    The header is a structured field dictionary (RFC 8941): ``feature=allowlist`` members
    separated by commas, several header lines joined, the last occurrence of a feature
    winning. A browser that cannot parse the dictionary ignores the whole header, so the
    result is ``None`` then. That covers the older Feature-Policy syntax
    (``camera 'none'; microphone 'none'``) sent under this name, upper-case feature names,
    members joined with ``;`` and a trailing comma.

    An allowlist that is ``*`` or contains ``*`` comes back as ``"*"``.
    """
    members = _split_outside(", ".join(values), ",")
    if members is None:
        return None
    features: dict[str, str] = {}
    for member in members:
        member = member.strip()
        key, separator, value = member.partition("=")
        key_match = _SF_KEY.match(key)
        if key_match is None:
            return None
        if not separator or key_match.end() != len(key):
            # A bare key, with or without parameters, is a boolean and not an allowlist.
            if _SF_PARAMETERS.fullmatch(member[key_match.end() :]) is None:
                return None
            features[key_match.group()] = "?1"
            continue
        allowlist = _allowlist(value)
        if allowlist is None:
            return None
        features[key] = allowlist
    return features


def check_permissions_policy(observed: HttpObservation) -> Finding:
    check_id = "HDR-07"
    page = page_of(observed)
    if page is None:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))

    values = page.values(PERMISSIONS_POLICY)
    old_name = page.values(FEATURE_POLICY)
    seen: dict[str, Any] = {"header": values or None, "feature_policy": old_name or None}
    if not values:
        if old_name:
            return _missing(
                check_id,
                page,
                tr(
                    "Feature-Policy 헤더만 있습니다. 이 헤더는 Permissions-Policy로 대체되었고 "
                    "문법도 다릅니다.",
                    "Only the Feature-Policy header is present. It was replaced by "
                    "Permissions-Policy, which has a different syntax.",
                ),
                seen,
            )
        return _missing(
            check_id,
            page,
            tr(
                "Permissions-Policy 헤더가 없습니다.",
                "There is no Permissions-Policy header.",
            ),
            seen,
        )

    parsed = parse_permissions_policy(values)
    # Only a member with an allowlist says anything about a feature.
    features = {
        name: allowlist
        for name, allowlist in (parsed or {}).items()
        if allowlist in {"*", "self"} or allowlist.startswith("(")
    }
    seen["features"] = len(features)
    if not features:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"Permissions-Policy 값 {quote(', '.join(values))}에서 정책을 읽을 수 없습니다. "
                "기능=(허용 목록)을 쉼표로 구분한 형식이어야 하며, 형식에 맞지 않으면 "
                "브라우저가 헤더 전체를 무시합니다.",
                f"No policy can be read from the Permissions-Policy value "
                f"{quote(', '.join(values))}. The format is feature=(allowlist), separated "
                "by commas, and browsers ignore the whole header when it does not parse.",
            ),
            seen,
        )
    open_to_all = [name for name in _POWERFUL_FEATURES if features.get(name) == "*"]
    seen["open_to_all"] = open_to_all
    if open_to_all:
        names = ", ".join(open_to_all)
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"Permissions-Policy가 {names} 기능을 모든 출처(*)에 허용합니다.",
                f"Permissions-Policy allows {names} for every origin (*).",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"Permissions-Policy로 기능 {len(features)}개의 사용 범위를 정했습니다.",
            f"Permissions-Policy sets the allowed use of {len(features)} "
            f"{'feature' if len(features) == 1 else 'features'}.",
        ),
        seen,
    )


# --- HDR-08 Cross-Origin-Opener-Policy -----------------------------------------------

COOP = "cross-origin-opener-policy"
COOP_REPORT_ONLY = "cross-origin-opener-policy-report-only"
_ISOLATING_COOP = {"same-origin", "same-origin-allow-popups", "noopener-allow-popups"}


def coop_value(header: str) -> str:
    """The policy token, without parameters such as ``; report-to="..."``.

    The token is compared as written. Structured field tokens are case-sensitive, and a
    browser that does not recognise the value falls back to unsafe-none.
    """
    return header.split(";", 1)[0].strip()


def check_opener_policy(observed: HttpObservation) -> Finding:
    check_id = "HDR-08"
    page = page_of(observed)
    if page is None:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))

    values = page.values(COOP)
    report_only = page.values(COOP_REPORT_ONLY)
    seen: dict[str, Any] = {"header": values or None, "report_only": report_only or None}
    if not values:
        if report_only:
            return _missing(
                check_id,
                page,
                tr(
                    "Cross-Origin-Opener-Policy-Report-Only만 있습니다. "
                    "보고만 하고 창을 분리하지는 않습니다.",
                    "Only Cross-Origin-Opener-Policy-Report-Only is present. "
                    "It only reports and does not separate windows.",
                ),
                seen,
            )
        return _missing(
            check_id,
            page,
            tr(
                "Cross-Origin-Opener-Policy 헤더가 없습니다.",
                "There is no Cross-Origin-Opener-Policy header.",
            ),
            seen,
        )
    # A response with several values, or with a value joined by commas, is not a valid
    # policy, and the browser falls back to unsafe-none.
    policy = coop_value(values[0]) if len(values) == 1 else None
    seen["policy"] = policy
    if policy in _ISOLATING_COOP:
        return make_finding(
            check_id,
            Status.PASS,
            tr(
                f"Cross-Origin-Opener-Policy가 {policy}입니다.",
                f"Cross-Origin-Opener-Policy is {policy}.",
            ),
            seen,
        )
    if policy == "unsafe-none":
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                "Cross-Origin-Opener-Policy가 unsafe-none이라 다른 출처의 창과 분리되지 않습니다.",
                "Cross-Origin-Opener-Policy is unsafe-none, so the page is not separated "
                "from windows of other origins.",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.FAIL,
        tr(
            f"Cross-Origin-Opener-Policy 값 {quote(', '.join(values))}은 브라우저가 아는 "
            "정책이 아닙니다.",
            f"The Cross-Origin-Opener-Policy value {quote(', '.join(values))} "
            "is not a policy that browsers recognize.",
        ),
        seen,
    )


# --- deprecated headers (mentioned in the report, not judged) --------------------------


def deprecated_headers(observed: HttpObservation) -> list[str]:
    """Names of headers on the first page that are deprecated or have been replaced.

    ``X-XSS-Protection: 0`` is left out: it switches the old filter off, which is what
    current guidance asks for.
    """
    exchange = observed.page
    if exchange is None:
        return []
    found: list[str] = []
    for name in DEPRECATED_HEADERS:
        values = exchange.values(name)
        if not values:
            continue
        if name == "x-xss-protection" and all(v.split(";", 1)[0].strip() == "0" for v in values):
            continue
        found.append(name)
    return found
