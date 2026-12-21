"""Checks TLS-01 to TLS-07.

HTTPS redirect, protocol versions, cipher suites, forward secrecy, certificate validity,
certificate key and HSTS. TLS-01 and TLS-07 read the HTTP probe; the rest read the TLS
probes.
"""

from __future__ import annotations

from dataclasses import dataclass

from naecheck.checks import make_finding, quote
from naecheck.checks.page import no_https_summary
from naecheck.models import Finding, Status
from naecheck.probes.http import HttpObservation

HSTS_MIN_MAX_AGE = 15_552_000
"""180 days in seconds ("six months")."""


def check_https_redirect(observed: HttpObservation) -> Finding:
    """TLS-01: a plain HTTP request must be sent on to HTTPS."""
    check_id = "TLS-01"
    plain = observed.plain
    if plain is None:
        if observed.plain_refused:
            return make_finding(
                check_id,
                Status.PASS,
                "80번 포트가 닫혀 있어 HTTP로는 서비스하지 않아요.",
                {"port_80": "closed"},
            )
        reason = observed.plain_error or "응답이 없어요"
        return make_finding(
            check_id,
            Status.UNKNOWN,
            f"HTTP(80번 포트)로 접속하지 못해 확인하지 못했어요. 이유: {reason}.",
            {"error": reason},
        )

    location = plain.first("location")
    seen = {"status": plain.status, "location": location}
    if 300 <= plain.status < 400 and location:
        if location.lower().startswith("https://"):
            return make_finding(
                check_id,
                Status.PASS,
                f"HTTP 요청을 {plain.status} 응답으로 {quote(location)}에 넘겨요.",
                seen,
            )
        return make_finding(
            check_id,
            Status.FAIL,
            f"HTTP 요청을 {quote(location)}로 넘기는데 HTTPS 주소가 아니에요.",
            seen,
        )
    if 200 <= plain.status < 300:
        return make_finding(
            check_id,
            Status.FAIL,
            f"HTTP 요청에 {plain.status} 응답으로 페이지를 그대로 내줘요. HTTPS로 넘기지 않아요.",
            seen,
        )
    return make_finding(
        check_id,
        Status.UNKNOWN,
        f"HTTP 요청에 {plain.status} 응답을 줘서 HTTPS로 넘기는지 판단하지 못했어요.",
        seen,
    )


@dataclass(frozen=True)
class Hsts:
    max_age: int | None
    include_subdomains: bool
    preload: bool


def parse_hsts(value: str) -> Hsts:
    max_age: int | None = None
    include_subdomains = False
    preload = False
    for part in value.split(";"):
        name, _, raw = part.strip().partition("=")
        name = name.strip().lower()
        if name == "max-age" and max_age is None:
            digits = raw.strip().strip('"')
            max_age = int(digits) if digits.isdigit() else None
        elif name == "includesubdomains":
            include_subdomains = True
        elif name == "preload":
            preload = True
    return Hsts(max_age=max_age, include_subdomains=include_subdomains, preload=preload)


def check_hsts(observed: HttpObservation) -> Finding:
    """TLS-07: ``Strict-Transport-Security`` with ``max-age`` of six months or more."""
    check_id = "TLS-07"
    if not observed.secure:
        return make_finding(check_id, Status.UNKNOWN, no_https_summary(observed))

    # A browser honours the header on any HTTPS response, redirects included, and only
    # the first header line of a response counts (RFC 6797 section 8.1).
    header = next(
        (
            value
            for exchange in observed.secure
            if (value := exchange.first("strict-transport-security")) is not None
        ),
        None,
    )
    if header is None:
        page = observed.secure[-1]
        if page.status >= 400:
            return make_finding(
                check_id,
                Status.UNKNOWN,
                f"첫 페이지가 {page.status} 응답이라 정상 페이지의 헤더를 보지 못했어요.",
                {"status": page.status},
            )
        return make_finding(
            check_id, Status.FAIL, "Strict-Transport-Security 헤더가 없어요.", {"header": None}
        )

    hsts = parse_hsts(header)
    seen = {
        "header": header,
        "max_age": hsts.max_age,
        "include_subdomains": hsts.include_subdomains,
        "preload": hsts.preload,
    }
    if hsts.max_age is None:
        return make_finding(
            check_id,
            Status.FAIL,
            f"Strict-Transport-Security 값 {quote(header)}에서 max-age를 읽을 수 없어요.",
            seen,
        )
    days = hsts.max_age // 86_400
    if hsts.max_age < HSTS_MIN_MAX_AGE:
        return make_finding(
            check_id,
            Status.FAIL,
            f"max-age가 {hsts.max_age}초(약 {days}일)라 6개월(180일)에 못 미쳐요.",
            seen,
        )
    extra = ", includeSubDomains 있음" if hsts.include_subdomains else ""
    return make_finding(
        check_id, Status.PASS, f"max-age가 {hsts.max_age}초(약 {days}일)예요{extra}.", seen
    )
