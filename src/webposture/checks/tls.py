"""Checks TLS-01 to TLS-07.

HTTPS redirect, protocol versions, cipher suites, forward secrecy, certificate validity,
certificate key and HSTS. TLS-01 and TLS-07 read the HTTP probe; the rest read the TLS
probes.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from webposture.checks import make_finding, quote
from webposture.checks.page import no_https_summary
from webposture.models import Finding, Status
from webposture.probes.http import HttpObservation
from webposture.probes.tls_cert import CertObservation
from webposture.probes.tls_hello import TlsHelloObservation

KST = timezone(timedelta(hours=9), "KST")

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


# --- checks that read the TLS probes ---------------------------------------------------

LEGACY = ("TLS 1.0", "TLS 1.1")
MIN_RSA_BITS = 2048
MIN_EC_BITS = 256


def no_tls_summary(hello: TlsHelloObservation) -> str:
    return f"443번 포트에 TLS로 접속하지 못해 확인하지 못했어요. 이유: {hello.error}."


def supports_tls13(hello: TlsHelloObservation, cert: CertObservation | None) -> bool | None:
    """TLS 1.3 support, from the hello test or from an ordinary handshake that used it."""
    if cert is not None and cert.negotiated_version == "TLSv1.3":
        return True
    return hello.versions.get("TLS 1.3")


def check_protocol_versions(
    hello: TlsHelloObservation, cert: CertObservation | None = None
) -> Finding:
    """TLS-02: only TLS 1.2 and later are accepted, and TLS 1.3 is supported."""
    check_id = "TLS-02"
    if hello.error:
        return make_finding(check_id, Status.UNKNOWN, no_tls_summary(hello))

    versions = dict(hello.versions)
    versions["TLS 1.3"] = supports_tls13(hello, cert)
    accepted = [name for name, ok in versions.items() if ok]
    shown = ", ".join(sorted(accepted)) or "없음"
    seen = {"versions": versions}

    old = [name for name in ("SSL 3.0", *LEGACY) if versions.get(name)]
    if old:
        return make_finding(
            check_id,
            Status.FAIL,
            f"오래된 {', '.join(old)}을 받아요. 받는 버전: {shown}.",
            seen,
        )
    unknown = [name for name in (*LEGACY, "TLS 1.3") if versions.get(name) is None]
    if unknown:
        return make_finding(
            check_id,
            Status.UNKNOWN,
            f"{', '.join(unknown)}을 받는지 확인하지 못했어요. 확인한 범위에서 받는 버전: {shown}.",
            seen,
        )
    if not versions["TLS 1.3"]:
        return make_finding(
            check_id, Status.FAIL, f"TLS 1.3을 지원하지 않아요. 받는 버전: {shown}.", seen
        )
    return make_finding(check_id, Status.PASS, f"받는 버전: {shown}.", seen)


def check_weak_suites(hello: TlsHelloObservation) -> Finding:
    """TLS-03: no RC4, DES, 3DES, NULL or export suites."""
    check_id = "TLS-03"
    if hello.error:
        return make_finding(check_id, Status.UNKNOWN, no_tls_summary(hello))
    suites = hello.weak_suites
    if suites is None:
        return make_finding(
            check_id, Status.UNKNOWN, "약한 스위트를 받는지 서버가 답하지 않아 확인하지 못했어요."
        )
    seen = {"accepted": suites}
    if suites:
        names = ", ".join(quote(name) for name in suites)
        return make_finding(check_id, Status.FAIL, f"약한 스위트를 받아요: {names}.", seen)
    return make_finding(
        check_id, Status.PASS, "RC4, DES, 3DES, NULL, EXPORT 스위트를 받지 않아요.", seen
    )


def check_forward_secrecy(hello: TlsHelloObservation) -> Finding:
    """TLS-04: no cipher suite with plain RSA key exchange."""
    check_id = "TLS-04"
    if hello.error:
        return make_finding(check_id, Status.UNKNOWN, no_tls_summary(hello))
    suites = hello.rsa_key_exchange
    if suites is None:
        return make_finding(
            check_id,
            Status.UNKNOWN,
            "RSA 키 교환 스위트를 받는지 서버가 답하지 않아 확인하지 못했어요.",
        )
    seen = {"accepted": suites}
    if suites:
        names = ", ".join(quote(name) for name in suites)
        return make_finding(check_id, Status.FAIL, f"RSA 키 교환 스위트를 받아요: {names}.", seen)
    return make_finding(check_id, Status.PASS, "RSA 키 교환 스위트를 받지 않아요.", seen)


def check_certificate(cert: CertObservation, now: datetime) -> Finding:
    """TLS-05: not expired, chain trusted, host name matches."""
    check_id = "TLS-05"
    seen = {
        "subject": cert.subject,
        "issuer": cert.issuer,
        "not_before": cert.not_before.isoformat() if cert.not_before else None,
        "not_after": cert.not_after.isoformat() if cert.not_after else None,
        "verify_code": cert.verify_code,
    }
    if cert.verified is None:
        reason = cert.error or "TLS 연결을 맺지 못했어요"
        return make_finding(
            check_id, Status.UNKNOWN, f"인증서를 검증하지 못했어요. 이유: {reason}.", seen
        )
    if not cert.verified:
        reason = cert.verify_reason or "검증에 실패했어요"
        return make_finding(
            check_id, Status.FAIL, f"브라우저가 받아들이지 않을 인증서예요. {reason}.", seen
        )
    if cert.not_after is None:
        return make_finding(check_id, Status.PASS, "체인과 호스트 이름이 맞고 만료 전이에요.", seen)
    days_left = (cert.not_after - now).days
    expires = cert.not_after.astimezone(KST).strftime("%Y-%m-%d")
    issuer = f", 발급자 {quote(cert.issuer)}" if cert.issuer else ""
    return make_finding(
        check_id,
        Status.PASS,
        f"체인과 호스트 이름이 맞아요. 만료일 {expires}({days_left}일 남음){issuer}.",
        {**seen, "days_left": days_left},
    )


def check_certificate_key(cert: CertObservation) -> Finding:
    """TLS-06: RSA 2048 bits or more, or ECDSA P-256 or stronger."""
    check_id = "TLS-06"
    seen = {
        "key_type": cert.key_type,
        "key_bits": cert.key_bits,
        "curve": cert.curve,
        "signature_algorithm": cert.signature_algorithm,
    }
    if cert.key_type is None:
        reason = cert.error or "인증서를 읽지 못했어요"
        return make_finding(
            check_id, Status.UNKNOWN, f"인증서 키를 확인하지 못했어요. 이유: {reason}.", seen
        )
    signature = (
        f" 서명 알고리즘은 {quote(cert.signature_algorithm)}예요."
        if cert.signature_algorithm
        else ""
    )
    bits = cert.key_bits or 0
    if cert.key_type == "RSA":
        status = Status.PASS if bits >= MIN_RSA_BITS else Status.FAIL
        return make_finding(check_id, status, f"RSA {bits}비트 키예요.{signature}", seen)
    if cert.key_type == "ECDSA":
        status = Status.PASS if bits >= MIN_EC_BITS else Status.FAIL
        curve = f" ({quote(cert.curve)})" if cert.curve else ""
        return make_finding(check_id, status, f"ECDSA {bits}비트 키{curve}예요.{signature}", seen)
    if cert.key_type in {"Ed25519", "Ed448"}:
        return make_finding(check_id, Status.PASS, f"{cert.key_type} 키예요.{signature}", seen)
    if cert.key_type == "DSA":
        return make_finding(
            check_id,
            Status.FAIL,
            f"DSA {bits}비트 키예요. 브라우저가 받지 않아요.{signature}",
            seen,
        )
    return make_finding(
        check_id, Status.UNKNOWN, f"알 수 없는 종류의 키라서 판단하지 못했어요.{signature}", seen
    )
