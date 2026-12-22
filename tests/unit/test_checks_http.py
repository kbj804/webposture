"""Verdicts of the HTTP-based checks. Pure functions, no network."""

from __future__ import annotations

from collections.abc import Sequence

import pytest
from conftest import exchange, page

from webposture.checks import cookies, headers, quote, tls
from webposture.checks.cookies import parse_set_cookie
from webposture.checks.headers import (
    deprecated_headers,
    effective_referrer_policy,
    parse_csp,
    parse_permissions_policy,
    script_weakness,
)
from webposture.checks.tls import parse_hsts, preload_ready
from webposture.models import Status
from webposture.probes.http import CORS_TEST_ORIGIN, HttpObservation
from webposture.scan import HTTP_CHECKS, evaluate_http

PASS, FAIL, NA, UNKNOWN = Status.PASS, Status.FAIL, Status.NOT_APPLICABLE, Status.UNKNOWN

Headers = Sequence[tuple[str, str]]


# --- TLS-01 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "location", "expected"),
    [
        (301, "https://example.com/", PASS),
        (308, "HTTPS://www.example.com/", PASS),
        (302, "http://example.com/home", FAIL),
        (301, "/home", FAIL),
        (200, None, FAIL),
        (403, None, UNKNOWN),
        (503, None, UNKNOWN),
    ],
)
def test_https_redirect(status: int, location: str | None, expected: Status) -> None:
    headers_ = [("location", location)] if location else []
    observed = HttpObservation(
        host="example.com", plain=exchange(status, headers_, url="http://example.com/")
    )
    assert tls.check_https_redirect(observed).status is expected


def test_https_redirect_when_port_80_is_closed_or_unreachable() -> None:
    closed = HttpObservation(
        host="example.com", plain_error="연결을 거부했습니다", plain_refused=True
    )
    assert tls.check_https_redirect(closed).status is PASS
    timeout = HttpObservation(host="example.com", plain_error="연결 시간이 초과되었습니다")
    finding = tls.check_https_redirect(timeout)
    assert finding.status is UNKNOWN
    assert "연결 시간이 초과되었습니다" in finding.summary


# --- TLS-07 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("max-age=31536000; includeSubDomains; preload", PASS),
        ("max-age=15552000", PASS),
        ('MAX-AGE="63072000"', PASS),
        ("max-age=15551999", FAIL),
        ("max-age=0", FAIL),
        ("includeSubDomains", FAIL),
        ("max-age=abc", FAIL),
    ],
)
def test_hsts_values(value: str, expected: Status) -> None:
    assert tls.check_hsts(page([("strict-transport-security", value)])).status is expected


def test_hsts_missing() -> None:
    assert tls.check_hsts(page()).status is FAIL
    # A redirect without the header is a real gap: browsers read HSTS on redirects too.
    assert tls.check_hsts(page(status=301)).status is FAIL
    # An error page proves nothing about the normal pages.
    assert tls.check_hsts(page(status=503)).status is UNKNOWN
    assert tls.check_hsts(HttpObservation(host="example.com", secure_error="x")).status is UNKNOWN


def test_hsts_summary_says_where_the_header_stands_for_preloading() -> None:
    def summary(value: str) -> tuple[str, bool]:
        finding = tls.check_hsts(page([("strict-transport-security", value)]))
        assert finding.status is PASS
        return finding.summary, finding.observed["preload_ready"]

    text, ready = summary("max-age=63072000; includeSubDomains; preload")
    assert ready and "HSTS preload 목록이 헤더에 요구하는 조건을 갖추었습니다" in text
    assert "등록되었는지는 확인하지 않았습니다" in text

    # The directive alone does not make a domain eligible. The verdict stays a pass.
    text, ready = summary("max-age=15552000; preload")
    assert not ready
    assert "다음이 빠져 있습니다: 1년 이상의 max-age, includeSubDomains." in text
    text, ready = summary("max-age=31536000; preload")
    assert not ready and "다음이 빠져 있습니다: includeSubDomains." in text

    text, ready = summary("max-age=31536000; includeSubDomains")
    assert not ready and text.endswith("includeSubDomains가 설정되어 있습니다.")
    text, ready = summary("max-age=31536000")
    assert not ready and "preload" not in text and "includeSubDomains" not in text


def test_preload_ready_needs_all_three() -> None:
    assert preload_ready(parse_hsts("max-age=31536000; includeSubDomains; preload"))
    assert not preload_ready(parse_hsts("max-age=31535999; includeSubDomains; preload"))
    assert not preload_ready(parse_hsts("includeSubDomains; preload"))


def test_hsts_on_an_earlier_redirect_counts() -> None:
    observed = HttpObservation(
        host="example.com",
        secure=[
            exchange(302, [("strict-transport-security", "max-age=31536000")]),
            exchange(200),
        ],
    )
    assert tls.check_hsts(observed).status is PASS


def test_parse_hsts() -> None:
    hsts = parse_hsts(" max-age=10 ; includeSubDomains;preload ")
    assert (hsts.max_age, hsts.include_subdomains, hsts.preload) == (10, True, True)
    assert parse_hsts("max-age=1; max-age=99").max_age == 1


# --- HDR-01 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        ("default-src 'self'", PASS),
        ("default-src 'self'; script-src 'self' https://cdn.example.com", PASS),
        ("script-src 'nonce-abc123' 'unsafe-inline' 'strict-dynamic'", PASS),
        ("script-src 'sha256-AbCd' 'unsafe-inline'", PASS),
        ("default-src 'self' 'unsafe-inline'", FAIL),
        ("default-src 'self'; script-src 'self' 'UNSAFE-INLINE'", FAIL),
        ("frame-ancestors 'self'", FAIL),
        ("upgrade-insecure-requests", FAIL),
        # default-src allows inline, but script-src overrides it for scripts.
        ("default-src 'unsafe-inline'; script-src 'self'", PASS),
        # Only style is loosened. Scripts are still restricted.
        ("default-src 'self'; style-src 'self' 'unsafe-inline'", PASS),
    ],
)
def test_csp_policies(policy: str, expected: Status) -> None:
    assert headers.check_csp(page([("content-security-policy", policy)])).status is expected


def test_csp_missing_or_report_only() -> None:
    assert headers.check_csp(page()).status is FAIL
    report_only = headers.check_csp(
        page([("content-security-policy-report-only", "default-src 'self'")])
    )
    assert report_only.status is FAIL
    assert "Report-Only" in report_only.summary


def test_csp_two_policies_are_enforced_together() -> None:
    observed = page(
        [
            ("content-security-policy", "frame-ancestors 'none'"),
            ("content-security-policy", "default-src 'self'"),
        ]
    )
    assert headers.check_csp(observed).status is PASS
    joined = page([("content-security-policy", "frame-ancestors 'none', default-src 'self'")])
    assert headers.check_csp(joined).status is PASS


def test_parse_csp_and_script_weakness() -> None:
    (policy,) = parse_csp(["Default-Src 'self'; default-src *;; script-src"])
    assert policy == {"default-src": ["'self'"], "script-src": []}
    assert script_weakness(policy) is None
    assert script_weakness({"img-src": ["*"]}) == "no-script-directive"
    assert script_weakness({"script-src": ["'unsafe-inline'"]}) == "unsafe-inline"


# --- HDR-02 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers_", "expected"),
    [
        ([("x-content-type-options", "nosniff")], PASS),
        ([("x-content-type-options", " NoSniff ")], PASS),
        ([("x-content-type-options", "sniff")], FAIL),
        ([], FAIL),
    ],
)
def test_nosniff(headers_: Headers, expected: Status) -> None:
    assert headers.check_nosniff(page(headers_)).status is expected


# --- HDR-03 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers_", "expected"),
    [
        ([("x-frame-options", "DENY")], PASS),
        ([("x-frame-options", "sameorigin")], PASS),
        ([("content-security-policy", "frame-ancestors 'none'")], PASS),
        ([("content-security-policy", "frame-ancestors 'self' https://partner.example")], PASS),
        ([("content-security-policy", "frame-ancestors *")], FAIL),
        ([("content-security-policy", "frame-ancestors https:")], FAIL),
        ([("x-frame-options", "ALLOW-FROM https://a.example")], FAIL),
        ([("x-frame-options", "DENY, SAMEORIGIN")], FAIL),
        ([("x-frame-options", "DENY"), ("x-frame-options", "SAMEORIGIN")], FAIL),
        ([("content-security-policy", "default-src 'self'")], FAIL),
        ([], FAIL),
        # A broad frame-ancestors does not undo a valid X-Frame-Options in older browsers,
        # and a tight frame-ancestors covers a broken X-Frame-Options.
        (
            [
                ("x-frame-options", "nonsense"),
                ("content-security-policy", "frame-ancestors 'self'"),
            ],
            PASS,
        ),
    ],
)
def test_frame_options(headers_: Headers, expected: Status) -> None:
    assert headers.check_frame_options(page(headers_)).status is expected


# --- HDR-04 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers_", "expected"),
    [
        ([("referrer-policy", "strict-origin-when-cross-origin")], PASS),
        ([("referrer-policy", "no-referrer")], PASS),
        ([("referrer-policy", "same-origin")], PASS),
        ([("referrer-policy", "unsafe-url")], FAIL),
        ([("referrer-policy", "no-referrer-when-downgrade")], FAIL),
        # The last value a browser knows wins.
        ([("referrer-policy", "no-referrer, unsafe-url")], FAIL),
        ([("referrer-policy", "unsafe-url, strict-origin")], PASS),
        ([("referrer-policy", "unsafe-url"), ("referrer-policy", "origin")], PASS),
        ([("referrer-policy", "strict-origin, some-future-policy")], PASS),
        ([("referrer-policy", "bogus")], FAIL),
        ([], FAIL),
    ],
)
def test_referrer_policy(headers_: Headers, expected: Status) -> None:
    assert headers.check_referrer_policy(page(headers_)).status is expected


def test_effective_referrer_policy() -> None:
    assert effective_referrer_policy(["Origin , UNSAFE-URL"]) == "unsafe-url"
    assert effective_referrer_policy(["bogus"]) is None


# --- HDR-05 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers_", "expected"),
    [
        ([("server", "nginx")], PASS),
        ([("server", "cloudflare")], PASS),
        ([("x-powered-by", "Express")], PASS),
        ([], PASS),
        ([("server", "nginx/1.18.0 (Ubuntu)")], FAIL),
        ([("server", "Apache/2")], FAIL),
        ([("server", "Microsoft-IIS/10.0")], FAIL),
        ([("server", "nginx"), ("x-powered-by", "PHP/8.2.1")], FAIL),
        ([("x-aspnet-version", "4.0.30319")], FAIL),
    ],
)
def test_server_banner(headers_: Headers, expected: Status) -> None:
    assert headers.check_server_banner(page(headers_)).status is expected


def test_server_banner_is_judged_even_on_an_error_page() -> None:
    finding = headers.check_server_banner(page([("server", "nginx/1.18.0")], status=404))
    assert finding.status is FAIL


@pytest.mark.parametrize(
    ("headers_", "expected"),
    [
        # Names from the OWASP Secure Headers Project's list of headers to remove.
        ([("x-generator", "Drupal 10 (https://www.drupal.org)")], PASS),
        ([("x-generator", "WordPress 6.4.2")], FAIL),
        ([("x-powered-cms", "Bitrix Site Manager")], PASS),
        ([("x-powered-by-plesk", "PleskLin")], PASS),
        ([("liferay-portal", "Liferay Community Edition Portal 7.4.3")], FAIL),
        ([("x-php-version", "8")], FAIL),
        ([("x-joomla-version", "4.2.9")], FAIL),
        ([("x-mod-pagespeed", "1.13.35.2-0")], FAIL),
        ([("x-mod-pagespeed", "")], PASS),
    ],
)
def test_server_banner_reads_other_product_headers(headers_: Headers, expected: Status) -> None:
    assert headers.check_server_banner(page(headers_)).status is expected


# --- HDR-07 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers_", "expected"),
    [
        ([("permissions-policy", "camera=(), microphone=(), geolocation=()")], PASS),
        ([("permissions-policy", "geolocation=(self), camera=()")], PASS),
        ([("permissions-policy", 'geolocation=(self "https://maps.example.com")')], PASS),
        ([("permissions-policy", "camera=()"), ("permissions-policy", "usb=()")], PASS),
        ([("permissions-policy", 'camera=();report-to="main", usb=()')], PASS),
        # A feature that reaches no device may be open to everyone.
        ([("permissions-policy", "fullscreen=*, camera=()")], PASS),
        # A comma or an equals sign inside a quoted origin is not a new member.
        ([("permissions-policy", 'geolocation=(self "https://a.example/?x=1,camera=*")')], PASS),
        ([], FAIL),
        # The old header alone, or the old syntax under the new name: browsers apply neither.
        ([("feature-policy", "camera 'none'; microphone 'none'")], FAIL),
        ([("permissions-policy", "camera 'none'; microphone 'none'")], FAIL),
        ([("permissions-policy", "")], FAIL),
        # Not a valid dictionary, so a browser ignores the whole header.
        ([("permissions-policy", "camera=();microphone=()")], FAIL),
        ([("permissions-policy", "camera=(),")], FAIL),
        ([("permissions-policy", "Camera=()")], FAIL),
        ([("permissions-policy", "camera=(self")], FAIL),
        ([("permissions-policy", "camera=<junk>")], FAIL),
        # A bare name is a boolean, not an allowlist.
        ([("permissions-policy", "camera")], FAIL),
        # Open to every origin, however it is written.
        ([("permissions-policy", "camera=*, microphone=()")], FAIL),
        ([("permissions-policy", "geolocation=*")], FAIL),
        ([("permissions-policy", "camera=(*)")], FAIL),
        ([("permissions-policy", "camera=(self *)")], FAIL),
        ([("permissions-policy", 'camera=*;report-to="main"')], FAIL),
        # The last occurrence of a feature wins, across header lines too.
        ([("permissions-policy", "camera=(), camera=*")], FAIL),
        ([("permissions-policy", "camera=()"), ("permissions-policy", "camera=*")], FAIL),
        ([("permissions-policy", "camera=*, camera=()")], PASS),
    ],
)
def test_permissions_policy(headers_: Headers, expected: Status) -> None:
    assert headers.check_permissions_policy(page(headers_)).status is expected


def test_permissions_policy_summaries() -> None:
    wide = headers.check_permissions_policy(
        page([("permissions-policy", "camera=*, microphone=*, fullscreen=*")])
    )
    assert "camera, microphone 기능을 모든 출처(*)에 허용합니다" in wide.summary
    assert wide.observed["open_to_all"] == ["camera", "microphone"]
    old = headers.check_permissions_policy(page([("feature-policy", "camera 'none'")]))
    assert "Feature-Policy 헤더만 있습니다" in old.summary
    good = headers.check_permissions_policy(page([("permissions-policy", "camera=(), usb=()")]))
    assert "기능 2개" in good.summary
    broken = headers.check_permissions_policy(page([("permissions-policy", "camera 'none'")]))
    assert "브라우저가 헤더 전체를 무시합니다" in broken.summary


def test_parse_permissions_policy() -> None:
    assert parse_permissions_policy(["camera=(), geolocation=(self)", "usb=()"]) == {
        "camera": "()",
        "geolocation": "(self)",
        "usb": "()",
    }
    assert parse_permissions_policy(["camera=(), camera=*"]) == {"camera": "*"}
    assert parse_permissions_policy(['a=(self "https://x.example/?q=1,b=*")']) == {
        "a": '(self "https://x.example/?q=1,b=*")'
    }
    assert parse_permissions_policy(["camera=(self;x=1 *)"]) == {"camera": "*"}
    for invalid in (
        "camera 'none'; microphone 'none'",
        "camera=() usb=()",
        "camera=((self))",
        "Camera=()",
        "",
    ):
        assert parse_permissions_policy([invalid]) is None, invalid


def test_missing_permissions_policy_on_an_error_page_is_unknown() -> None:
    finding = headers.check_permissions_policy(page([], status=403))
    assert finding.status is UNKNOWN


# --- HDR-08 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers_", "expected"),
    [
        ([("cross-origin-opener-policy", "same-origin")], PASS),
        ([("cross-origin-opener-policy", "same-origin-allow-popups")], PASS),
        # The token is case-sensitive, and a browser falls back to unsafe-none.
        ([("cross-origin-opener-policy", "Same-Origin")], FAIL),
        ([("cross-origin-opener-policy", "noopener-allow-popups")], PASS),
        ([("cross-origin-opener-policy", 'same-origin; report-to="coop"')], PASS),
        ([], FAIL),
        ([("cross-origin-opener-policy", "unsafe-none")], FAIL),
        ([("cross-origin-opener-policy", "same-site")], FAIL),
        ([("cross-origin-opener-policy-report-only", "same-origin")], FAIL),
        # Two header lines are not a valid policy.
        (
            [
                ("cross-origin-opener-policy", "same-origin"),
                ("cross-origin-opener-policy", "unsafe-none"),
            ],
            FAIL,
        ),
    ],
)
def test_opener_policy(headers_: Headers, expected: Status) -> None:
    assert headers.check_opener_policy(page(headers_)).status is expected


def test_missing_opener_policy_on_an_error_page_is_unknown() -> None:
    assert headers.check_opener_policy(page([], status=500)).status is UNKNOWN


# --- deprecated headers ---------------------------------------------------------------


def test_deprecated_headers_are_listed_and_a_disabled_xss_filter_is_not() -> None:
    seen = page(
        [
            ("x-xss-protection", "1; mode=block"),
            ("expect-ct", "max-age=0"),
            ("feature-policy", "camera 'none'"),
        ]
    )
    assert deprecated_headers(seen) == ["x-xss-protection", "expect-ct", "feature-policy"]
    assert deprecated_headers(page([("x-xss-protection", "0")])) == []
    assert deprecated_headers(page([("x-xss-protection", "01")])) == ["x-xss-protection"]
    assert deprecated_headers(page([])) == []
    assert deprecated_headers(HttpObservation(host="example.com")) == []


# --- HDR-06 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers_", "expected"),
    [
        ([], PASS),
        ([("access-control-allow-origin", "*")], PASS),
        ([("access-control-allow-origin", CORS_TEST_ORIGIN)], PASS),
        ([("access-control-allow-origin", "https://app.example.com")], PASS),
        (
            [
                ("access-control-allow-origin", "https://app.example.com"),
                ("access-control-allow-credentials", "true"),
            ],
            PASS,
        ),
        (
            [
                ("access-control-allow-origin", CORS_TEST_ORIGIN),
                ("access-control-allow-credentials", "true"),
            ],
            FAIL,
        ),
        (
            [
                ("access-control-allow-origin", "null"),
                ("access-control-allow-credentials", "TRUE"),
            ],
            FAIL,
        ),
        (
            [
                ("access-control-allow-origin", "*"),
                ("access-control-allow-credentials", "true"),
            ],
            FAIL,
        ),
        (
            [
                ("access-control-allow-origin", CORS_TEST_ORIGIN),
                ("access-control-allow-credentials", "false"),
            ],
            PASS,
        ),
    ],
)
def test_cors(headers_: Headers, expected: Status) -> None:
    observed = page(cors=exchange(200, headers_))
    assert headers.check_cors(observed).status is expected


def test_cors_unknown_when_the_request_failed() -> None:
    finding = headers.check_cors(page(cors_error="응답 시간이 초과되었습니다"))
    assert finding.status is UNKNOWN


# --- cookies --------------------------------------------------------------------------


def cookie_page(*set_cookie: str) -> HttpObservation:
    return page([("set-cookie", value) for value in set_cookie])


def test_no_cookies_means_not_applicable() -> None:
    for check in (cookies.check_secure, cookies.check_http_only, cookies.check_same_site):
        assert check(page()).status is NA


@pytest.mark.parametrize(
    ("set_cookie", "secure", "http_only", "same_site"),
    [
        (["sessionid=x; Secure; HttpOnly; SameSite=Lax"], PASS, PASS, PASS),
        (["sessionid=x; secure; httponly; samesite=STRICT"], PASS, PASS, PASS),
        (["sessionid=x"], FAIL, FAIL, FAIL),
        (["PHPSESSID=x; Secure; SameSite=None"], PASS, FAIL, FAIL),
        (["connect.sid=x; HttpOnly"], FAIL, PASS, FAIL),
        # No session-looking cookie: HttpOnly has nothing to judge.
        (["theme=dark; Secure; SameSite=Lax"], PASS, NA, PASS),
        # A CSRF token is meant to be read by scripts.
        (["XSRF-TOKEN=x; Secure; SameSite=Strict"], PASS, NA, PASS),
        (["sessionid=x; Secure; HttpOnly; SameSite=Lax", "ad=1"], FAIL, PASS, FAIL),
    ],
)
def test_cookie_checks(
    set_cookie: list[str], secure: Status, http_only: Status, same_site: Status
) -> None:
    observed = cookie_page(*set_cookie)
    assert cookies.check_secure(observed).status is secure
    assert cookies.check_http_only(observed).status is http_only
    assert cookies.check_same_site(observed).status is same_site


def test_cookies_set_on_a_redirect_are_judged_and_later_ones_replace_earlier() -> None:
    observed = HttpObservation(
        host="example.com",
        secure=[
            exchange(302, [("set-cookie", "sessionid=x")]),
            exchange(200, [("set-cookie", "sessionid=y; Secure; HttpOnly; SameSite=Lax")]),
        ],
    )
    assert cookies.check_secure(observed).status is PASS


def test_parse_set_cookie() -> None:
    cookie = parse_set_cookie("a=b=c; Path=/; SECURE; SameSite=Lax; Max-Age=3600")
    assert cookie is not None
    assert (cookie.name, cookie.secure, cookie.http_only, cookie.same_site) == (
        "a",
        True,
        False,
        "lax",
    )
    assert parse_set_cookie("=nameless") is None
    # "secure" inside a value or a path is not the attribute.
    insecure = parse_set_cookie("a=secure; Path=/secure")
    assert insecure is not None and insecure.secure is False


# --- shared behaviour -----------------------------------------------------------------

PAGE_HEADER_CHECKS = ["HDR-01", "HDR-02", "HDR-03", "HDR-04"]


@pytest.mark.parametrize("check_id", PAGE_HEADER_CHECKS)
def test_a_missing_header_on_an_error_page_is_unknown_not_fail(check_id: str) -> None:
    finding = HTTP_CHECKS[check_id](page(status=403))
    assert finding.status is UNKNOWN
    assert "403" in finding.summary


@pytest.mark.parametrize("check_id", PAGE_HEADER_CHECKS)
def test_a_redirect_to_another_host_is_unknown(check_id: str) -> None:
    observed = page(
        [("location", "https://www.example.com/")],
        status=301,
        external_redirect="https://www.example.com/",
    )
    finding = HTTP_CHECKS[check_id](observed)
    assert finding.status is UNKNOWN
    assert "www.example.com" in finding.summary


def test_a_good_header_on_an_error_page_still_passes() -> None:
    observed = page([("x-content-type-options", "nosniff")], status=404)
    assert headers.check_nosniff(observed).status is PASS


def test_everything_is_unknown_when_https_did_not_answer() -> None:
    observed = HttpObservation(
        host="example.com",
        plain=exchange(200, url="http://example.com/"),
        secure_error="인증서를 검증하지 못했습니다 (certificate has expired)",
        cors_error="HTTPS로 접속하지 못해 확인하지 않았습니다",
    )
    findings = {finding.id: finding for finding in evaluate_http(observed)}
    assert findings["TLS-01"].status is FAIL
    for check_id, finding in findings.items():
        if check_id != "TLS-01":
            assert finding.status is UNKNOWN, check_id
    assert "certificate has expired" in findings["TLS-07"].summary


def test_findings_carry_the_mapping_from_checks_yaml() -> None:
    findings = evaluate_http(page())
    assert [finding.id for finding in findings] == list(HTTP_CHECKS)
    hsts = next(finding for finding in findings if finding.id == "TLS-07")
    assert (hsts.title, hsts.severity.value) == ("HSTS", "medium")
    assert hsts.kisa_web_related == ["SN"]
    assert hsts.isms_p == ["2.10.3"]
    assert hsts.remediation == "hsts"


def test_server_text_in_summaries_is_quoted() -> None:
    hostile = "nginx/1.0 `|` <script>alert(1)</script>\n## heading " + "A" * 300
    finding = headers.check_server_banner(page([("server", hostile)]))
    assert "`|`" not in finding.summary
    assert "\n" not in finding.summary
    assert len(finding.summary) < 250
    assert quote("a`b\x00c\nd") == "`a'b c d`"
    assert quote("") == "(빈 값)"
