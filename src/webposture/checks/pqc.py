"""Checks PQC-01 and PQC-02: hybrid post-quantum key exchange, support and preference."""

from __future__ import annotations

from webposture.checks import make_finding, quote
from webposture.checks.tls import no_tls_summary, supports_tls13
from webposture.i18n import tr
from webposture.models import Finding, Status
from webposture.probes.tls_cert import CertObservation
from webposture.probes.tls_hello import TlsHelloObservation
from webposture.probes.tls_wire import CLASSIC_GROUPS, HYBRID_GROUPS


def no_answer() -> str:
    return tr(
        "서버가 이 점검 방식(키 공유 없는 ClientHello)에 답하지 않아 확인하지 못했습니다.",
        "Could not check because the server did not answer this method "
        "(a ClientHello with no key share).",
    )


def _classic_supported(hello: TlsHelloObservation) -> str:
    names = [name for name in CLASSIC_GROUPS if hello.groups.get(name)]
    return ", ".join(names) if names else tr("없음", "none")


def hybrid_supported(
    hello: TlsHelloObservation, cert: CertObservation | None = None
) -> bool | None:
    """True if any hybrid group is supported, False if clearly none, None if unknown."""
    if hello.error:
        return None
    hybrids = hello.hybrid_groups
    if any(hybrids.values()):
        return True
    if hello.versions.get("TLS 1.3") is not True and supports_tls13(hello, cert):
        # Only the ordinary handshake saw TLS 1.3. The hello test did not, so it never
        # asked about groups, and "no hybrid group" would be a guess.
        return None
    if supports_tls13(hello, cert) is False:
        return False
    if all(value is False for value in hybrids.values()):
        return False
    return None


def check_hybrid_support(
    hello: TlsHelloObservation, cert: CertObservation | None = None
) -> Finding:
    """PQC-01: at least one hybrid ML-KEM group is supported."""
    check_id = "PQC-01"
    if hello.error:
        return make_finding(check_id, Status.UNKNOWN, no_tls_summary(hello))

    seen = {"groups": hello.groups, "tls13": supports_tls13(hello, cert)}
    supported = hybrid_supported(hello, cert)
    if supported:
        names = ", ".join(name for name, ok in hello.hybrid_groups.items() if ok)
        return make_finding(
            check_id,
            Status.PASS,
            tr(
                f"하이브리드 그룹을 지원합니다: {names}.",
                f"Hybrid groups are supported: {names}.",
            ),
            seen,
        )
    if supported is None:
        return make_finding(check_id, Status.UNKNOWN, no_answer(), seen)
    if supports_tls13(hello, cert) is False:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                "TLS 1.3을 지원하지 않아서 하이브리드 키 교환을 쓸 수 없습니다.",
                "TLS 1.3 is not supported, so hybrid key exchange cannot be used.",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.FAIL,
        tr(
            "하이브리드 그룹을 하나도 지원하지 않습니다. "
            f"지원하는 기존 그룹: {_classic_supported(hello)}.",
            "No hybrid group is supported. "
            f"Supported classical groups: {_classic_supported(hello)}.",
        ),
        seen,
    )


def check_hybrid_preference(
    hello: TlsHelloObservation, cert: CertObservation | None = None
) -> Finding:
    """PQC-02: offered hybrid and classic groups together, the server picks a hybrid one."""
    check_id = "PQC-02"
    if hello.error:
        return make_finding(check_id, Status.UNKNOWN, no_tls_summary(hello))

    supported = hybrid_supported(hello, cert)
    if supported is None:
        return make_finding(check_id, Status.UNKNOWN, no_answer())
    if not supported:
        return make_finding(
            check_id,
            Status.NOT_APPLICABLE,
            tr(
                "하이브리드 그룹을 지원하지 않아서 우선순위를 확인할 대상이 없습니다. "
                "PQC-01을 먼저 조치하십시오.",
                "No hybrid group is supported, so there is no preference to check. "
                "Fix PQC-01 first.",
            ),
        )
    seen = {"offered": hello.preference_offered, "selected": hello.preferred_group}
    if hello.preferred_group is None:
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                "하이브리드와 기존 그룹을 함께 제안했을 때 서버가 답하지 않아 확인하지 못했습니다.",
                "Could not check because the server did not answer when hybrid and "
                "classical groups were offered together.",
            ),
            seen,
        )
    picked = quote(hello.preferred_group)
    if hello.preferred_group in HYBRID_GROUPS:
        return make_finding(
            check_id,
            Status.PASS,
            tr(
                f"함께 제안하면 하이브리드 그룹 {picked}을 선택합니다.",
                f"When both are offered, the hybrid group {picked} is selected.",
            ),
            seen,
        )
    return make_finding(
        check_id,
        Status.FAIL,
        tr(
            f"하이브리드 그룹을 지원하지만 함께 제안하면 기존 그룹 {picked}을 선택합니다.",
            f"Hybrid groups are supported, but when both are offered "
            f"the classical group {picked} is selected.",
        ),
        seen,
    )
