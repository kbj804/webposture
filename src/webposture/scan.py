"""Run the probes against a verified target and turn what they saw into a report.

Every entry point (CLI, skill, MCP server) calls :func:`run_scan`. It only takes
a :class:`~webposture.ownership.guard.VerifiedTarget`, so there is no way to scan a host
that has not passed the ownership gate.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

from webposture import __version__
from webposture.checks import (
    active,
    cookies,
    dns,
    exposure,
    headers,
    load_checks,
    pqc,
    quote,
    standards_version,
    tls,
)
from webposture.i18n import get_language, tr
from webposture.models import Finding, Observation, Report, SkippedCheck, Status
from webposture.ownership.guard import VerifiedTarget
from webposture.probes import Probe, run_probe
from webposture.probes.active import ActiveObservation, ActiveProbe
from webposture.probes.dns import DnsObservation, DnsProbe
from webposture.probes.exposure import ExposureObservation, ExposureProbe
from webposture.probes.http import HttpObservation, HttpProbe
from webposture.probes.limits import RequestBudget
from webposture.probes.tls_cert import CertObservation, TlsCertProbe
from webposture.probes.tls_hello import TlsHelloObservation, TlsHelloProbe
from webposture.probes.tls_wire import HYBRID_GROUPS
from webposture.probes.zone_transfer import ZoneTransferObservation, ZoneTransferProbe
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
    "HDR-07": headers.check_permissions_policy,
    "HDR-08": headers.check_opener_policy,
    "CKY-01": cookies.check_secure,
    "CKY-02": cookies.check_http_only,
    "CKY-03": cookies.check_same_site,
}
TLS_CHECKS = ("TLS-02", "TLS-03", "TLS-04", "TLS-05", "TLS-06", "TLS-08", "PQC-01", "PQC-02")

TLS_ENABLED_CHECK = "TLS-09"
"""Reads the HTTP probe and both TLS probes, so it belongs to neither list above."""

DnsCheck = Callable[[DnsObservation], Finding]

DNS_CHECKS: dict[str, DnsCheck] = {
    "DNS-01": dns.check_caa,
    "DNS-02": dns.check_dnssec,
    "DNS-03": dns.check_dnssec_algorithms,
}
"""Checks answered by public DNS resolvers. They send nothing to the scanned server."""

ZONE_TRANSFER_CHECK = "DNS-04"
"""Asks the name servers of the domain themselves, so it only runs with ``--exposure``."""

ExposureCheck = Callable[[ExposureObservation], Finding]

EXPOSURE_CHECKS: dict[str, ExposureCheck] = {
    "EXP-01": exposure.check_directory_listing,
    "EXP-02": exposure.check_repository_files,
    "EXP-03": exposure.check_default_pages,
    "EXP-04": exposure.check_admin_pages,
    "EXP-05": exposure.check_default_error_page,
    "EXP-06": exposure.check_error_page_details,
    "EXP-07": exposure.check_webdav,
    "EXP-08": exposure.check_http_methods,
}
"""Checks that only run when the scan is asked for them (``--exposure``)."""

ActiveCheck = Callable[[ActiveObservation], Finding]

ACTIVE_CHECKS: dict[str, ActiveCheck] = {
    "SI": active.check_sql_injection,
    "XS": active.check_cross_site_scripting,
    "FD": active.check_file_download,
    "SF": active.check_server_side_request,
    "CI": active.check_code_injection,
}
"""Checks that send a benign marker into an input. They only run with ``--active``, which
also requires the ownership gate upstream, and never send a destructive payload."""


_HEADER_DISPLAY = {
    "x-xss-protection": "X-XSS-Protection",
    "expect-ct": "Expect-CT",
    "public-key-pins": "Public-Key-Pins",
    "public-key-pins-report-only": "Public-Key-Pins-Report-Only",
    "feature-policy": "Feature-Policy",
}


def _deprecated_advice(name: str) -> str:
    """What to do about one deprecated header."""
    shown = _HEADER_DISPLAY[name]
    if name == "x-xss-protection":
        return tr(
            f"{shown}의 역할은 Content-Security-Policy가 대신합니다.",
            f"Content-Security-Policy takes the place of {shown}.",
        )
    if name == "feature-policy":
        return tr(
            f"{shown}는 Permissions-Policy로 대체되었습니다.",
            f"{shown} was replaced by Permissions-Policy.",
        )
    return tr(f"{shown}는 삭제해도 됩니다.", f"{shown} can be removed.")


class ScanFailedError(Exception):
    """Nothing could be observed, so there is nothing honest to report."""


@dataclass
class ProbeSet:
    http: Probe
    tls_hello: Probe
    tls_cert: Probe
    dns: Probe | None = None
    """Asks public resolvers, not the server. A probe set without it lists the DNS checks
    as not run."""

    zone_transfer: Probe | None = None
    """Asks the name servers of the domain. Only started together with the exposure checks."""

    exposure: Probe | None = None
    """Only started when the scan is asked for the exposure checks."""

    active: Probe | None = None
    """Only started when the scan is asked for the active checks (``--active``)."""


def default_probes() -> ProbeSet:
    """The real probes, sharing one request budget for the whole scan."""
    budget = RequestBudget()
    return ProbeSet(
        http=HttpProbe(budget=budget),
        tls_hello=TlsHelloProbe(budget=budget),
        tls_cert=TlsCertProbe(budget=budget),
        dns=DnsProbe(),
        zone_transfer=ZoneTransferProbe(budget=budget),
        exposure=ExposureProbe(budget=budget),
        active=ActiveProbe(budget=budget),
    )


def evaluate_http(observed: HttpObservation) -> list[Finding]:
    """Run every HTTP-based check, in the order of ``checks.yaml``."""
    return [
        HTTP_CHECKS[check_id](observed) for check_id in load_checks() if check_id in HTTP_CHECKS
    ]


def evaluate_dns(observed: DnsObservation) -> list[Finding]:
    """Run every DNS check, in the order of ``checks.yaml``."""
    return [DNS_CHECKS[check_id](observed) for check_id in load_checks() if check_id in DNS_CHECKS]


def dns_not_run() -> list[SkippedCheck]:
    """The DNS checks as "not run", for a probe set that has no DNS probe."""
    reason = tr(
        "이 실행에서는 DNS 조회를 수행하지 않았습니다.",
        "This run made no DNS lookups.",
    )
    checks = load_checks()
    return [
        SkippedCheck(id=check_id, title=checks[check_id].title, reason=reason)
        for check_id in checks
        if check_id in DNS_CHECKS
    ]


def zone_transfer_not_run(asked: bool) -> SkippedCheck:
    """DNS-04 as "not run", so that its absence is not read as a pass."""
    if asked:
        reason = tr(
            "이 실행에서는 네임서버에 영역 전송을 요청하지 않았습니다.",
            "This run sent no zone transfer request to the name servers.",
        )
    else:
        reason = tr(
            "요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--exposure`를 지정하면 "
            "도메인의 네임서버마다 영역 전송을 한 번 요청하여 확인합니다.",
            "This check runs only when it is asked for. With `--exposure`, `webposture scan` "
            "sends one zone transfer request to each name server of the domain.",
        )
    title = load_checks()[ZONE_TRANSFER_CHECK].title
    return SkippedCheck(id=ZONE_TRANSFER_CHECK, title=title, reason=reason)


def evaluate_exposure(observed: ExposureObservation) -> list[Finding]:
    """Run every exposure check, in the order of ``checks.yaml``."""
    return [
        EXPOSURE_CHECKS[check_id](observed)
        for check_id in load_checks()
        if check_id in EXPOSURE_CHECKS
    ]


def evaluate_active(observed: ActiveObservation) -> list[Finding]:
    """Run every active check, in the order of ``checks.yaml``."""
    return [
        ACTIVE_CHECKS[check_id](observed) for check_id in load_checks() if check_id in ACTIVE_CHECKS
    ]


def active_not_run(asked: bool) -> list[SkippedCheck]:
    """The active checks as "not run", so their absence is not read as a pass."""
    if asked:
        reason = tr(
            "이 실행에서는 능동 점검을 수행하지 않았습니다(시험할 입력을 찾지 못했거나 "
            "실행이 중단됨).",
            "This run performed no active check (no input to test was found, or it stopped).",
        )
    else:
        reason = tr(
            "요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--active`를 지정하면 "
            "사이트가 노출하는 입력에 무해한 표시값을 넣어 처리 방식을 확인합니다. 인증한 "
            "도메인에만 보내며, 파괴적인 요청은 보내지 않습니다.",
            "This check runs only when it is asked for. With `--active`, `webposture scan` "
            "puts a harmless marker into the inputs the site exposes to see how they are "
            "handled. It is sent only to the verified host, and never as a destructive "
            "request.",
        )
    checks = load_checks()
    return [
        SkippedCheck(id=check_id, title=checks[check_id].title, reason=reason)
        for check_id in checks
        if check_id in ACTIVE_CHECKS
    ]


def exposure_not_run() -> list[SkippedCheck]:
    """The exposure checks as "not run", so that their absence is not read as a pass."""
    reason = tr(
        "요청한 경우에만 실행하는 점검입니다. `webposture scan`에 `--exposure`를 지정하면 "
        "첫 페이지 밖의 정해진 경로와 OPTIONS, TRACE 메서드로 요청을 보내 확인합니다.",
        "This check runs only when it is asked for. With `--exposure`, `webposture scan` "
        "sends requests to a fixed list of paths beyond the first page and with the OPTIONS "
        "and TRACE methods.",
    )
    checks = load_checks()
    return [
        SkippedCheck(id=check_id, title=checks[check_id].title, reason=reason)
        for check_id in checks
        if check_id in EXPOSURE_CHECKS
    ]


def evaluate_tls(hello: TlsHelloObservation, cert: CertObservation, now: datetime) -> list[Finding]:
    """Run every check that reads the TLS probes."""
    return [
        tls.check_protocol_versions(hello, cert),
        tls.check_weak_suites(hello),
        tls.check_forward_secrecy(hello),
        tls.check_certificate(cert, now),
        tls.check_certificate_key(cert),
        tls.check_chain_ca_keys(cert, now),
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
    deprecated = headers.deprecated_headers(http)
    if deprecated:
        names = ", ".join(_HEADER_DISPLAY[name] for name in deprecated)
        advice = " ".join(_deprecated_advice(name) for name in deprecated)
        notes.append(
            tr(
                f"폐기되었거나 다른 헤더로 대체된 응답 헤더가 있습니다: {names}. "
                f"판정에는 반영하지 않습니다. {advice}",
                f"Some response headers are deprecated or have been replaced: {names}. "
                f"They do not affect the verdicts. {advice}",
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
    if hello.obsolete_supported:
        names = ", ".join(hello.obsolete_supported)
        notes.append(
            tr(
                f"서버가 폐기된 초안 키 교환 그룹({names})을 아직 허용합니다. "
                "표준화 이전의 Kyber를 사용하는 그룹으로, RFC 10024가 이 그룹을 폐기했고 "
                "IANA 등록부도 폐기(OBSOLETE)로 표시합니다. 판정과 점수에는 반영하지 않습니다. "
                "TLS 라이브러리나 CDN의 그룹 설정에서 제거할 수 있는지 확인하십시오.",
                f"The server still accepts obsolete draft key exchange groups ({names}). "
                "They use Kyber as it was before standardization. RFC 10024 obsoletes them, "
                "and the IANA registry marks them OBSOLETE. They do not affect the "
                "verdicts or the score. Check whether they can be removed from the group "
                "settings of the TLS library or the CDN.",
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
    on_probe: Callable[[str], None] | None = None,
    exposure_checks: bool = False,
    active_checks: bool = False,
) -> Report:
    """Scan ``target`` and return the report.

    ``on_probe`` is called with the name of each probe just before it starts, so that a
    caller can show how far the scan has come.

    The DNS checks (DNS-01 to DNS-03) ask public resolvers and send nothing to the server.

    ``exposure_checks`` adds EXP-01 to EXP-08, which ask for paths beyond the first page
    and use the OPTIONS and TRACE methods, and DNS-04, which asks each name server of the
    domain for a zone transfer. The exposure checks run last, so a server that starts
    refusing the scan because of them cannot spoil the other verdicts. Without
    ``exposure_checks`` the report lists the nine as not run.

    Raises:
        ScanFailedError: nothing answered on port 80 or 443.
    """
    moment = now if now is not None else datetime.now(UTC)
    probe_set = probes or default_probes()

    def observe(probe: Probe) -> Observation:
        if on_probe is not None:
            on_probe(probe.name)
        return run_probe(probe, target)

    http_result = observe(probe_set.http)
    http = HttpObservation.from_observation(http_result)
    hello_result = observe(probe_set.tls_hello)
    hello = TlsHelloObservation.from_observation(hello_result)
    cert_result = observe(probe_set.tls_cert)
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
    by_id[TLS_ENABLED_CHECK] = tls.check_tls_enabled(http, hello, cert)

    results = [http_result, hello_result, cert_result]
    requests = [*http.requests, *hello.requests, *cert.requests]
    skipped: list[SkippedCheck] = []
    if probe_set.dns is not None:
        dns_result = observe(probe_set.dns)
        by_id.update(
            {
                finding.id: finding
                for finding in evaluate_dns(DnsObservation.from_observation(dns_result))
            }
        )
        results.append(dns_result)
    else:
        skipped = dns_not_run()
    if exposure_checks and probe_set.zone_transfer is not None:
        transfer_result = observe(probe_set.zone_transfer)
        transfer = ZoneTransferObservation.from_observation(transfer_result)
        by_id[ZONE_TRANSFER_CHECK] = dns.check_zone_transfer(transfer)
        results.append(transfer_result)
        requests.extend(transfer.requests)
    else:
        skipped.append(zone_transfer_not_run(exposure_checks))
    if exposure_checks and probe_set.exposure is not None:
        exposure_result = observe(probe_set.exposure)
        exposed = ExposureObservation.from_observation(exposure_result)
        by_id.update({finding.id: finding for finding in evaluate_exposure(exposed)})
        results.append(exposure_result)
        requests.extend(exposed.requests)
    else:
        skipped.extend(exposure_not_run())
    if active_checks and probe_set.active is not None:
        active_result = observe(probe_set.active)
        tried = ActiveObservation.from_observation(active_result)
        by_id.update({finding.id: finding for finding in evaluate_active(tried)})
        results.append(active_result)
        requests.extend(tried.requests)
    else:
        skipped.extend(active_not_run(active_checks))
    findings = [by_id[check_id] for check_id in load_checks() if check_id in by_id]

    inputs = pqc_inputs(hello, cert, by_id["TLS-06"])
    readiness = score(inputs) if inputs is not None else None

    notes = notes_for(http, hello, readiness)
    notes.extend(result.error for result in results if result.error)
    return Report(
        language=get_language(),
        tool_version=__version__,
        standards_version=standards_version(),
        host=target.host,
        domain=target.domain,
        scanned_at=moment,
        ownership_checked_at=target.checked_at,
        findings=findings,
        skipped=skipped,
        requests=requests,
        notes=notes,
        cdn=http.cdn,
        pqc_score=readiness.points if readiness else None,
        pqc_grade=readiness.grade.value if readiness else None,
        pqc_breakdown=readiness.breakdown if readiness else {},
        tls_groups=pqc.reported_groups(hello, cert),
        tls_preferred_group=hello.preferred_group,
        certificate_signature=cert.signature_algorithm,
        certificate_lifetime_days=cert.lifetime_days,
    )
