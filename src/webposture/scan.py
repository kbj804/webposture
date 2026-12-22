"""Run the probes against a verified target and turn what they saw into a report.

Every entry point (CLI, skill, later the MCP server) calls :func:`run_scan`. It only takes
a :class:`~webposture.ownership.guard.VerifiedTarget`, so there is no way to scan a host
that has not passed the ownership gate.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from webposture import __version__
from webposture.checks import cookies, headers, load_checks, pqc, quote, standards_version, tls
from webposture.i18n import get_language, tr
from webposture.models import Finding, Report, Status
from webposture.ownership.guard import VerifiedTarget
from webposture.probes import Probe, run_probe
from webposture.probes.http import HttpObservation, HttpProbe
from webposture.probes.limits import RequestBudget
from webposture.probes.tls_cert import CertObservation, TlsCertProbe
from webposture.probes.tls_hello import TlsHelloObservation, TlsHelloProbe
from webposture.probes.tls_wire import HYBRID_GROUPS
from webposture.scoring.pqc_score import PqcInputs, PqcScore, score

HttpCheck = Callable[[HttpObservation], Finding]

HTTP_CHECKS: dict[str, HttpCheck] = {
    "TLS-01": tls.check_https_redirect,
    "TLS-07": tls.check_hsts,
    "HDR-01": headers.check_csp,
    "HDR-02": headers.check_nosniff,
    "HDR-03": headers.check_frame_options,
    "HDR-04": headers.check_referrer_policy,
    "HDR-05": headers.check_server_banner,
    "HDR-06": headers.check_cors,
    "CKY-01": cookies.check_secure,
    "CKY-02": cookies.check_http_only,
    "CKY-03": cookies.check_same_site,
}
TLS_CHECKS = ("TLS-02", "TLS-03", "TLS-04", "TLS-05", "TLS-06", "PQC-01", "PQC-02")


class ScanFailedError(Exception):
    """Nothing could be observed, so there is nothing honest to report."""


@dataclass
class ProbeSet:
    http: Probe
    tls_hello: Probe
    tls_cert: Probe


def default_probes() -> ProbeSet:
    """The real probes, sharing one request budget for the whole scan."""
    budget = RequestBudget()
    return ProbeSet(
        http=HttpProbe(budget=budget),
        tls_hello=TlsHelloProbe(budget=budget),
        tls_cert=TlsCertProbe(budget=budget),
    )


def evaluate_http(observed: HttpObservation) -> list[Finding]:
    """Run every HTTP-based check, in the order of ``checks.yaml``."""
    return [
        HTTP_CHECKS[check_id](observed) for check_id in load_checks() if check_id in HTTP_CHECKS
    ]


def evaluate_tls(hello: TlsHelloObservation, cert: CertObservation, now: datetime) -> list[Finding]:
    """Run every check that reads the TLS probes."""
    return [
        tls.check_protocol_versions(hello, cert),
        tls.check_weak_suites(hello),
        tls.check_forward_secrecy(hello),
        tls.check_certificate(cert, now),
        tls.check_certificate_key(cert),
        pqc.check_hybrid_support(hello, cert),
        pqc.check_hybrid_preference(hello, cert),
    ]


def pqc_inputs(
    hello: TlsHelloObservation, cert: CertObservation, key_finding: Finding
) -> PqcInputs | None:
    """Inputs for the readiness score, or ``None`` when any of them is unknown.

    A score computed from guesses would look more certain than it is, so an unknown input
    means no score at all.
    """
    tls13 = tls.supports_tls13(hello, cert)
    hybrid = pqc.hybrid_supported(hello, cert)
    old = [hello.versions.get(name) for name in tls.LEGACY]
    legacy_disabled = False if any(old) else (True if all(v is False for v in old) else None)
    if hybrid and hello.preferred_group is None:
        preferred: bool | None = None
    else:
        preferred = bool(hybrid) and hello.preferred_group in HYBRID_GROUPS
    key_ok = {Status.PASS: True, Status.FAIL: False}.get(key_finding.status)

    values = (
        tls13,
        hybrid,
        preferred,
        legacy_disabled,
        hello.rsa_key_exchange,
        hello.weak_suites,
        key_ok,
    )
    if hello.error or any(value is None for value in values):
        return None
    return PqcInputs(
        tls13=bool(tls13),
        hybrid_supported=bool(hybrid),
        hybrid_preferred=bool(preferred),
        legacy_tls_disabled=bool(legacy_disabled),
        rsa_kex_disabled=hello.rsa_key_exchange == [],
        weak_suites_disabled=hello.weak_suites == [],
        cert_key_ok=bool(key_ok),
        cert_lifetime_days=cert.lifetime_days,
    )


def notes_for(
    http: HttpObservation, hello: TlsHelloObservation, readiness: PqcScore | None
) -> list[str]:
    notes: list[str] = []
    if http.external_redirect:
        where = quote(http.external_redirect)
        notes.append(
            tr(
                f"첫 응답이 다른 호스트({where})로 넘어갑니다. "
                "webposture는 인증한 호스트 밖으로 따라가지 않습니다. 그 호스트의 결과가 필요하면 "
                "그 호스트 이름으로 따로 점검하십시오.",
                f"The first response goes to another host ({where}). "
                "webposture does not follow redirects outside the verified host. "
                "For that host's results, scan it separately under its own name.",
            )
        )
    if http.cdn:
        notes.append(
            tr(
                f"응답이 {http.cdn}를 거쳐 전달됩니다(CDN 경유). 헤더와 TLS 설정 일부는 "
                "원본 서버가 아니라 CDN 설정에서 정해졌을 수 있습니다.",
                f"Responses are delivered through {http.cdn} (a CDN). Some of the headers and "
                "TLS settings may come from the CDN configuration, not the origin server.",
            )
        )
    if hello.control_failed:
        notes.append(
            tr(
                "점검 도중 서버가 TLS 요청에 답하지 않기 시작했습니다. "
                "접속 제한에 걸렸을 수 있습니다. "
                "연결이 끊겨서 얻은 판정은 신뢰할 수 없어 점검 불가로 처리했습니다.",
                "During the scan the server stopped answering TLS requests. "
                "A rate limit may have been reached. Verdicts that rested on a closed "
                'connection cannot be trusted and were marked "Could not check".',
            )
        )
    if readiness is None:
        notes.append(
            tr(
                "TLS 항목 일부를 확인하지 못해서 양자내성 준비도 점수를 계산하지 않았습니다. "
                "추측으로 채운 점수는 내지 않습니다.",
                "Some TLS checks could not be checked, so the post-quantum readiness score "
                "was not calculated. No score is given from guesses.",
            )
        )
    return notes


def run_scan(
    target: VerifiedTarget,
    *,
    probes: ProbeSet | None = None,
    now: datetime | None = None,
) -> Report:
    """Scan ``target`` and return the report.

    Raises:
        ScanFailedError: nothing answered on port 80 or 443.
    """
    moment = now if now is not None else datetime.now(UTC)
    probe_set = probes or default_probes()

    http_result = run_probe(probe_set.http, target)
    http = HttpObservation.from_observation(http_result)
    hello_result = run_probe(probe_set.tls_hello, target)
    hello = TlsHelloObservation.from_observation(hello_result)
    cert_result = run_probe(probe_set.tls_cert, target)
    cert = CertObservation.from_observation(cert_result)

    if http.plain is None and not http.secure and hello.error and cert.address is None:
        silent = tr("응답 없음", "no response")
        reasons = ", ".join(
            [
                f"HTTP: {http.plain_error or silent}",
                f"HTTPS: {http.secure_error or silent}",
                f"TLS: {hello.error}",
            ]
        )
        raise ScanFailedError(
            tr(
                f"{target.host}에 접속하지 못했습니다. {reasons}. "
                "webposture는 프록시를 거치지 않고 서버에 직접 접속합니다. "
                "직접 나가는 연결이 막힌 네트워크에서는 점검할 수 없습니다.",
                f"Could not connect to {target.host}. {reasons}. "
                "webposture connects to the server directly, without a proxy. "
                "On a network that blocks direct outbound connections, scanning does not work.",
            )
        )

    by_id = {finding.id: finding for finding in evaluate_http(http)}
    by_id.update({finding.id: finding for finding in evaluate_tls(hello, cert, moment)})
    findings = [by_id[check_id] for check_id in load_checks() if check_id in by_id]

    inputs = pqc_inputs(hello, cert, by_id["TLS-06"])
    readiness = score(inputs) if inputs is not None else None

    notes = notes_for(http, hello, readiness)
    notes.extend(
        result.error for result in (http_result, hello_result, cert_result) if result.error
    )
    return Report(
        language=get_language(),
        tool_version=__version__,
        standards_version=standards_version(),
        host=target.host,
        domain=target.domain,
        scanned_at=moment,
        ownership_checked_at=target.checked_at,
        findings=findings,
        requests=[*http.requests, *hello.requests, *cert.requests],
        notes=notes,
        cdn=http.cdn,
        pqc_score=readiness.points if readiness else None,
        pqc_grade=readiness.grade.value if readiness else None,
        pqc_breakdown=readiness.breakdown if readiness else {},
        tls_groups=hello.groups,
        tls_preferred_group=hello.preferred_group,
        certificate_signature=cert.signature_algorithm,
        certificate_lifetime_days=cert.lifetime_days,
    )
