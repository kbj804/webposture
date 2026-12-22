"""Checks TLS-01 to TLS-07.

HTTPS redirect, protocol versions, cipher suites, forward secrecy, certificate validity,
certificate key and HSTS. TLS-01 and TLS-07 read the HTTP probe; the rest read the TLS
probes.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone

from webposture.checks import make_finding, quote
from webposture.checks.page import no_https_summary
from webposture.i18n import get_language, tr
from webposture.models import Finding, Status
from webposture.probes.http import HttpObservation
from webposture.probes.tls_cert import CertObservation
from webposture.probes.tls_hello import TlsHelloObservation

KST = timezone(timedelta(hours=9), "KST")

HSTS_MIN_MAX_AGE = 15_552_000
"""180 days in seconds ("six months")."""

HSTS_PRELOAD_MIN_MAX_AGE = 31_536_000
"""One year in seconds, the minimum max-age hstspreload.org accepts."""


def _days(count: int) -> str:
    """``1 day``, ``2 days``: the English wording for a number of days."""
    return "1 day" if count == 1 else f"{count} days"


def check_https_redirect(observed: HttpObservation) -> Finding:
    """TLS-01: a plain HTTP request must be sent on to HTTPS."""
    check_id = "TLS-01"
    plain = observed.plain
    if plain is None:
        if observed.plain_refused:
            return make_finding(
                check_id,
                Status.PASS,
                tr(
                    "80번 포트가 닫혀 있어 HTTP로는 서비스하지 않습니다.",
                    "Port 80 is closed, so the site is not served over HTTP.",
                ),
                {"port_80": "closed"},
            )
        reason = observed.plain_error or tr("응답이 없습니다", "no response")
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"HTTP(80번 포트)로 접속하지 못해 확인하지 못했습니다. 이유: {reason}.",
                f"Could not check because the connection over HTTP (port 80) failed. "
                f"Reason: {reason}.",
            ),
            {"error": reason},
        )

    location = plain.first("location")
    seen = {"status": plain.status, "location": location}
    if 300 <= plain.status < 400 and location:
        if location.lower().startswith("https://"):
            return make_finding(
                check_id,
                Status.PASS,
                tr(
                    f"HTTP 요청을 {plain.status} 응답으로 {quote(location)}에 리다이렉트합니다.",
                    f"HTTP requests are redirected to {quote(location)} "
                    f"with a {plain.status} response.",
                ),
                seen,
            )
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"HTTP 요청을 {quote(location)}로 리다이렉트하지만 HTTPS 주소가 아닙니다.",
                f"HTTP requests are redirected to {quote(location)}, "
                "which is not an HTTPS address.",
            ),
            seen,
        )
    if 200 <= plain.status < 300:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"HTTP 요청에 {plain.status} 응답으로 페이지를 그대로 제공합니다. "
                "HTTPS로 리다이렉트하지 않습니다.",
                f"HTTP requests are answered with the page itself ({plain.status}). "
                "There is no redirect to HTTPS.",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.UNKNOWN,
        tr(
            f"HTTP 요청에 {plain.status} 응답을 반환해 "
            "HTTPS로 리다이렉트하는지 판단하지 못했습니다.",
            f"HTTP requests are answered with {plain.status}, so it could not be decided "
            "whether they are redirected to HTTPS.",
        ),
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
                tr(
                    f"첫 페이지가 {page.status} 응답이라 정상 페이지의 헤더를 보지 못했습니다.",
                    f"The first page answered {page.status}, "
                    "so the headers of a normal page were not seen.",
                ),
                {"status": page.status},
            )
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                "Strict-Transport-Security 헤더가 없습니다.",
                "There is no Strict-Transport-Security header.",
            ),
            {"header": None},
        )

    hsts = parse_hsts(header)
    seen = {
        "header": header,
        "max_age": hsts.max_age,
        "include_subdomains": hsts.include_subdomains,
        "preload": hsts.preload,
        "preload_ready": preload_ready(hsts),
    }
    if hsts.max_age is None:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"Strict-Transport-Security 값 {quote(header)}에서 max-age를 읽을 수 없습니다.",
                f"No max-age can be read from the Strict-Transport-Security value {quote(header)}.",
            ),
            seen,
        )
    days = hsts.max_age // 86_400
    if hsts.max_age < HSTS_MIN_MAX_AGE:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"max-age가 {hsts.max_age}초(약 {days}일)라 6개월(180일)에 미치지 못합니다.",
                f"max-age is {hsts.max_age} seconds (about {_days(days)}), "
                "which is less than six months (180 days).",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"max-age가 {hsts.max_age}초(약 {days}일)입니다.",
            f"max-age is {hsts.max_age} seconds (about {_days(days)}).",
        )
        + _preload_remark(hsts),
        seen,
    )


def preload_ready(hsts: Hsts) -> bool:
    """Does the header meet what hstspreload.org asks of the header itself?

    The list has further conditions (a valid certificate, the redirect on the same host,
    HTTPS on every subdomain), and whether the domain is on the list is not looked up.
    """
    return (
        hsts.max_age is not None
        and hsts.max_age >= HSTS_PRELOAD_MIN_MAX_AGE
        and hsts.include_subdomains
        and hsts.preload
    )


def _preload_remark(hsts: Hsts) -> str:
    """A sentence about includeSubDomains and preload. It explains and changes no verdict."""
    if preload_ready(hsts):
        return tr(
            " includeSubDomains와 preload가 있어 HSTS preload 목록이 헤더에 요구하는 조건을 "
            "갖추었습니다. 목록에 등록되었는지는 확인하지 않았습니다.",
            " With includeSubDomains and preload, the header meets what the HSTS preload "
            "list requires of it. Whether the domain is on the list was not checked.",
        )
    if hsts.preload:
        missing: list[str] = []
        if hsts.max_age is None or hsts.max_age < HSTS_PRELOAD_MIN_MAX_AGE:
            missing.append(tr("1년 이상의 max-age", "a max-age of one year or more"))
        if not hsts.include_subdomains:
            missing.append("includeSubDomains")
        joined = tr(", ", " and ").join(missing)
        return tr(
            " preload 지시어가 있지만 HSTS preload 목록이 헤더에 요구하는 조건 가운데 "
            f"다음이 빠져 있습니다: {joined}.",
            f" The preload directive is present, but the header lacks {joined}, "
            "which the HSTS preload list requires.",
        )
    if hsts.include_subdomains:
        return tr(" includeSubDomains가 설정되어 있습니다.", " includeSubDomains is set.")
    return ""


# --- checks that read the TLS probes ---------------------------------------------------

LEGACY = ("TLS 1.0", "TLS 1.1")
MIN_RSA_BITS = 2048
MIN_EC_BITS = 256


def no_tls_summary(hello: TlsHelloObservation) -> str:
    return tr(
        f"443번 포트에 TLS로 접속하지 못해 확인하지 못했습니다. 이유: {hello.error}.",
        f"Could not check because the TLS connection to port 443 failed. Reason: {hello.error}.",
    )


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
    shown = ", ".join(sorted(accepted)) or tr("없음", "none")
    seen = {"versions": versions}

    old = [name for name in ("SSL 3.0", *LEGACY) if versions.get(name)]
    if old:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"구버전인 {', '.join(old)}을 허용합니다. 허용 버전: {shown}.",
                f"The old versions {', '.join(old)} are accepted. Accepted versions: {shown}.",
            ),
            seen,
        )
    unknown = [name for name in (*LEGACY, "TLS 1.3") if versions.get(name) is None]
    if unknown:
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"{', '.join(unknown)}을 허용하는지 확인하지 못했습니다. "
                f"확인한 범위의 허용 버전: {shown}.",
                f"Could not check whether {', '.join(unknown)} is accepted. "
                f"Accepted versions among those checked: {shown}.",
            ),
            seen,
        )
    if not versions["TLS 1.3"]:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"TLS 1.3을 지원하지 않습니다. 허용 버전: {shown}.",
                f"TLS 1.3 is not supported. Accepted versions: {shown}.",
            ),
            seen,
        )
    return make_finding(
        check_id, Status.PASS, tr(f"허용 버전: {shown}.", f"Accepted versions: {shown}."), seen
    )


def check_weak_suites(hello: TlsHelloObservation) -> Finding:
    """TLS-03: no RC4, DES, 3DES, NULL or export suites."""
    check_id = "TLS-03"
    if hello.error:
        return make_finding(check_id, Status.UNKNOWN, no_tls_summary(hello))
    suites = hello.weak_suites
    if suites is None:
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                "약한 스위트 허용 여부를 서버가 응답하지 않아 확인하지 못했습니다.",
                "Could not check whether weak suites are accepted, "
                "because the server did not answer.",
            ),
        )
    seen = {"accepted": suites}
    if suites:
        names = ", ".join(quote(name) for name in suites)
        return make_finding(
            check_id,
            Status.FAIL,
            tr(f"약한 스위트를 허용합니다: {names}.", f"Weak suites are accepted: {names}."),
            seen,
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            "RC4, DES, 3DES, NULL, EXPORT 스위트를 허용하지 않습니다.",
            "RC4, DES, 3DES, NULL and EXPORT suites are not accepted.",
        ),
        seen,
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
            tr(
                "RSA 키 교환 스위트 허용 여부를 서버가 응답하지 않아 확인하지 못했습니다.",
                "Could not check whether RSA key exchange suites are accepted, "
                "because the server did not answer.",
            ),
        )
    seen = {"accepted": suites}
    if suites:
        names = ", ".join(quote(name) for name in suites)
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"RSA 키 교환 스위트를 허용합니다: {names}.",
                f"RSA key exchange suites are accepted: {names}.",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            "RSA 키 교환 스위트를 허용하지 않습니다.",
            "RSA key exchange suites are not accepted.",
        ),
        seen,
    )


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
        reason = cert.error or tr(
            "TLS 연결을 맺지 못했습니다", "the TLS connection could not be established"
        )
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"인증서를 검증하지 못했습니다. 이유: {reason}.",
                f"The certificate could not be verified. Reason: {reason}.",
            ),
            seen,
        )
    if not cert.verified:
        reason = cert.verify_reason or tr("검증에 실패했습니다", "verification failed")
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"브라우저가 받아들이지 않을 인증서입니다. {reason}.",
                f"A browser would not accept this certificate: {reason}.",
            ),
            seen,
        )
    if cert.not_after is None:
        return make_finding(
            check_id,
            Status.PASS,
            tr(
                "체인과 호스트 이름이 맞고 만료 전입니다.",
                "The chain and host name match and the certificate has not expired.",
            ),
            seen,
        )
    days_left = (cert.not_after - now).days
    zone = KST if get_language() == "ko" else UTC
    expires = cert.not_after.astimezone(zone).strftime("%Y-%m-%d")
    issuer = ""
    if cert.issuer:
        issuer = tr(f", 발급자 {quote(cert.issuer)}", f", issued by {quote(cert.issuer)}")
    return make_finding(
        check_id,
        Status.PASS,
        tr(
            f"체인과 호스트 이름이 맞습니다. 만료일 {expires}({days_left}일 남음){issuer}.",
            f"The chain and host name match. Expires {expires} ({_days(days_left)} left){issuer}.",
        ),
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
        reason = cert.error or tr("인증서를 읽지 못했습니다", "the certificate could not be read")
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"인증서 키를 확인하지 못했습니다. 이유: {reason}.",
                f"The certificate key could not be checked. Reason: {reason}.",
            ),
            seen,
        )
    signature = ""
    if cert.signature_algorithm:
        signature = tr(
            f" 서명 알고리즘: {quote(cert.signature_algorithm)}.",
            f" Signature algorithm: {quote(cert.signature_algorithm)}.",
        )
    bits = cert.key_bits or 0
    if cert.key_type == "RSA":
        status = Status.PASS if bits >= MIN_RSA_BITS else Status.FAIL
        return make_finding(
            check_id,
            status,
            tr(f"RSA {bits}비트 키입니다.{signature}", f"The key is RSA {bits} bits.{signature}"),
            seen,
        )
    if cert.key_type == "ECDSA":
        status = Status.PASS if bits >= MIN_EC_BITS else Status.FAIL
        curve = f" ({quote(cert.curve)})" if cert.curve else ""
        return make_finding(
            check_id,
            status,
            tr(
                f"ECDSA {bits}비트 키{curve}입니다.{signature}",
                f"The key is ECDSA {bits} bits{curve}.{signature}",
            ),
            seen,
        )
    if cert.key_type in {"Ed25519", "Ed448"}:
        return make_finding(
            check_id,
            Status.PASS,
            tr(f"{cert.key_type} 키입니다.{signature}", f"The key is {cert.key_type}.{signature}"),
            seen,
        )
    if cert.key_type == "DSA":
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"DSA {bits}비트 키입니다. 브라우저가 허용하지 않습니다.{signature}",
                f"The key is DSA {bits} bits. Browsers do not accept it.{signature}",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.UNKNOWN,
        tr(
            f"알 수 없는 종류의 키라서 판단하지 못했습니다.{signature}",
            f"The key type is unknown, so no verdict was made.{signature}",
        ),
        seen,
    )
