"""Verdicts of the checks that read the TLS probes, and the inputs of the readiness score."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from conftest import NOW, exchange, good_cert, good_hello, page

from webposture.checks import pqc, tls
from webposture.models import Status
from webposture.probes.http import HttpObservation
from webposture.probes.tls_cert import CertObservation, ChainCertificate
from webposture.probes.tls_hello import TlsHelloObservation
from webposture.scan import evaluate_tls, pqc_inputs
from webposture.scoring.pqc_score import Grade, score

PASS, FAIL, NA, UNKNOWN = Status.PASS, Status.FAIL, Status.NOT_APPLICABLE, Status.UNKNOWN

NO_HYBRID = {
    "x25519": True,
    "secp256r1": True,
    "secp384r1": True,
    "X25519MLKEM768": False,
    "SecP256r1MLKEM768": False,
    "SecP384r1MLKEM1024": False,
}
UNREACHABLE: dict[str, Any] = {
    "error": "연결을 거부했습니다",
    "versions": {},
    "weak_suites": None,
    "rsa_key_exchange": None,
    "groups": {},
    "preferred_group": None,
    "retry_works": None,
}


def versions(
    v13: bool | None, v12: bool | None, v11: bool | None, v10: bool | None
) -> dict[str, Any]:
    return {"versions": {"TLS 1.3": v13, "TLS 1.2": v12, "TLS 1.1": v11, "TLS 1.0": v10}}


# --- TLS-09 ---------------------------------------------------------------------------


def no_handshake(**fields: Any) -> tuple[TlsHelloObservation, CertObservation]:
    """Both TLS probes came back without a connection."""
    hello = TlsHelloObservation(host="example.com", **{**UNREACHABLE, **fields})
    cert = CertObservation(host="example.com", error="연결을 거부했습니다")
    return hello, cert


def test_tls_is_enabled_when_the_site_answers_over_https() -> None:
    finding = tls.check_tls_enabled(page(), good_hello(), good_cert())
    assert finding.status is PASS
    assert finding.observed == {"https_answered": True, "handshake": True}
    assert finding.kisa_web == ["WEB-20"] and finding.kisa_web_related == ["SN"]
    assert finding.remediation == "tls_enable"


def test_tls_is_enabled_when_only_a_handshake_was_seen() -> None:
    """The page may not answer (a 5xx gateway, a timeout) while TLS itself works."""
    http = HttpObservation(host="example.com", secure_error="응답 시간이 초과되었습니다")
    assert tls.check_tls_enabled(http, good_hello(), good_cert()).status is PASS
    # A certificate that fails verification still means TLS is there. TLS-06 judges it.
    hello, _ = no_handshake(error="응답이 없습니다")
    untrusted = good_cert(verified=False)
    assert tls.check_tls_enabled(http, hello, untrusted).status is PASS


def test_tls_is_not_enabled_when_port_443_is_closed_and_port_80_answers() -> None:
    http = HttpObservation(
        host="example.com",
        plain=exchange(200, url="http://example.com/"),
        secure_error="연결을 거부했습니다",
    )
    hello, cert = no_handshake(refused=True)
    finding = tls.check_tls_enabled(http, hello, cert)
    assert finding.status is FAIL
    assert finding.observed == {"https_answered": False, "handshake": False, "port_443": "closed"}
    assert "80번 포트" in finding.summary and "443번 포트" in finding.summary


def test_tls_is_unknown_when_nothing_shows_why_it_does_not_answer() -> None:
    hello, cert = no_handshake(error="응답 시간이 초과되었습니다")
    # A timeout on port 443 can be a firewall in between, so it is not called a failure.
    answering = HttpObservation(host="example.com", plain=exchange(200, url="http://example.com/"))
    finding = tls.check_tls_enabled(answering, hello, cert)
    assert finding.status is UNKNOWN
    assert "응답 시간이 초과되었습니다" in finding.summary
    # Port 443 refuses, but nothing answers on port 80 either: the host may simply be down.
    hello, cert = no_handshake(refused=True)
    silent = HttpObservation(host="example.com", plain_error="연결을 거부했습니다")
    assert tls.check_tls_enabled(silent, hello, cert).status is UNKNOWN


# --- TLS-02 ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("observed", "expected"),
    [
        (versions(True, True, False, False), PASS),
        (versions(True, False, False, False), PASS),
        (versions(True, True, True, False), FAIL),
        (versions(True, True, False, True), FAIL),
        (versions(False, True, False, False), FAIL),
        (versions(True, True, None, False), UNKNOWN),
        (versions(None, True, False, False), UNKNOWN),
        # A known old version is a failure even when something else is unknown.
        (versions(None, True, True, None), FAIL),
    ],
)
def test_protocol_versions(observed: dict[str, Any], expected: Status) -> None:
    cert = good_cert(negotiated_version="TLSv1.2")
    assert tls.check_protocol_versions(good_hello(**observed), cert).status is expected


def test_tls13_seen_in_an_ordinary_handshake_counts() -> None:
    hello = good_hello(**versions(False, True, False, False))
    assert tls.check_protocol_versions(hello, good_cert()).status is PASS
    assert (
        tls.check_protocol_versions(hello, good_cert(negotiated_version="TLSv1.2")).status is FAIL
    )


def test_ssl3_is_reported() -> None:
    observed = versions(True, True, False, False)
    observed["versions"]["SSL 3.0"] = True
    finding = tls.check_protocol_versions(good_hello(**observed), good_cert())
    assert finding.status is FAIL and "SSL 3.0" in finding.summary


# --- TLS-03, TLS-04 ---------------------------------------------------------------------


def test_weak_suites() -> None:
    assert tls.check_weak_suites(good_hello()).status is PASS
    assert tls.check_weak_suites(good_hello(weak_suites=None)).status is UNKNOWN
    finding = tls.check_weak_suites(good_hello(weak_suites=["TLS_RSA_WITH_3DES_EDE_CBC_SHA"]))
    assert finding.status is FAIL
    assert "`TLS_RSA_WITH_3DES_EDE_CBC_SHA`" in finding.summary


def test_forward_secrecy() -> None:
    assert tls.check_forward_secrecy(good_hello()).status is PASS
    assert tls.check_forward_secrecy(good_hello(rsa_key_exchange=None)).status is UNKNOWN
    finding = tls.check_forward_secrecy(
        good_hello(rsa_key_exchange=["TLS_RSA_WITH_AES_128_GCM_SHA256"])
    )
    assert finding.status is FAIL


# --- TLS-05, TLS-06 ---------------------------------------------------------------------


def test_valid_certificate_shows_expiry_in_kst() -> None:
    # NOW is 2027-01-04 01:30 UTC. Eighty days later, 01:30 UTC is the 25th in Korea too.
    finding = tls.check_certificate(good_cert(), NOW)
    assert finding.status is PASS
    assert "만료일 2027-03-25(80일 남음)" in finding.summary
    assert "`Example CA`" in finding.summary
    late = good_cert(not_after=NOW.replace(hour=16) + timedelta(days=1))
    assert "만료일 2027-01-06" in tls.check_certificate(late, NOW).summary


def test_refused_certificate() -> None:
    cert = good_cert(verified=False, verify_code=10, verify_reason="인증서가 만료되었습니다")
    finding = tls.check_certificate(cert, NOW)
    assert finding.status is FAIL and "인증서가 만료되었습니다" in finding.summary


def test_certificate_unknown_when_no_handshake_completed() -> None:
    cert = good_cert(
        verified=None, key_type=None, error="TLS 연결을 맺지 못해 인증서를 읽지 못했습니다"
    )
    assert tls.check_certificate(cert, NOW).status is UNKNOWN
    assert tls.check_certificate_key(cert).status is UNKNOWN


@pytest.mark.parametrize(
    ("key_type", "bits", "expected"),
    [
        ("RSA", 2048, PASS),
        ("RSA", 4096, PASS),
        ("RSA", 1024, FAIL),
        ("ECDSA", 256, PASS),
        ("ECDSA", 384, PASS),
        ("ECDSA", 224, FAIL),
        ("Ed25519", 256, PASS),
        ("DSA", 2048, FAIL),
        ("other", None, UNKNOWN),
    ],
)
def test_certificate_key(key_type: str, bits: int | None, expected: Status) -> None:
    finding = tls.check_certificate_key(good_cert(key_type=key_type, key_bits=bits, curve=None))
    assert finding.status is expected


# --- TLS-08 ---------------------------------------------------------------------------

P256_INTERMEDIATE = ChainCertificate(
    subject="Example ECC CA 1", key_type="ECDSA", key_bits=256, curve="secp256r1"
)
P384_INTERMEDIATE = ChainCertificate(
    subject="Example ECC CA 2", key_type="ECDSA", key_bits=384, curve="secp384r1"
)
RSA_ROOT = ChainCertificate(subject="Example Root R1", key_type="RSA", key_bits=4096, root=True)
P256_ROOT = ChainCertificate(
    subject="Example Root E1", key_type="ECDSA", key_bits=256, curve="secp256r1", root=True
)


def test_chain_without_p256_ca_key_passes() -> None:
    finding = tls.check_chain_ca_keys(good_cert(chain=[P384_INTERMEDIATE, RSA_ROOT]), NOW)
    assert finding.status is PASS
    assert "`Example ECC CA 2` (중간, ECDSA P-384)" in finding.summary
    assert "`Example Root R1` (루트, RSA 4096)" in finding.summary
    assert finding.observed["ca_certificates"] == [
        {"subject": "Example ECC CA 2", "key": "ECDSA P-384", "root": False},
        {"subject": "Example Root R1", "key": "RSA 4096", "root": True},
    ]


def test_p256_leaf_key_is_not_a_ca_key() -> None:
    """The announced action is about CA keys. A P-256 server key does not fail this check."""
    cert = good_cert(key_type="ECDSA", key_bits=256, curve="secp256r1")
    assert tls.check_chain_ca_keys(cert, NOW).status is PASS


def test_p256_intermediate_fails_and_names_the_certificate() -> None:
    # good_cert expires on 2027-03-25, after the date the browsers announced.
    finding = tls.check_chain_ca_keys(good_cert(chain=[P256_INTERMEDIATE, RSA_ROOT]), NOW)
    assert finding.status is FAIL
    assert "`Example ECC CA 1` (중간, ECDSA P-256)" in finding.summary
    assert "Example Root R1" not in finding.summary
    assert "2027-03-15" in finding.summary
    assert "만료일(2027-03-25)이 그 날짜 이후" in finding.summary
    assert finding.observed["p256_ca"] == ["Example ECC CA 1"]


def test_p256_root_fails_too() -> None:
    finding = tls.check_chain_ca_keys(good_cert(chain=[P384_INTERMEDIATE, P256_ROOT]), NOW)
    assert finding.status is FAIL
    assert "`Example Root E1` (루트, ECDSA P-256)" in finding.summary


def test_p256_root_summary_gives_the_earlier_windows_date() -> None:
    """Microsoft's announcement names root certificates, so only a root brings its date."""
    with_root = tls.check_chain_ca_keys(good_cert(chain=[P384_INTERMEDIATE, P256_ROOT]), NOW)
    assert "Windows에서 2027-02-23에 제거할 계획" in with_root.summary
    # The remark on the expiry still refers to the date of the browsers.
    assert with_root.summary.index("그 날짜 이후") < with_root.summary.index("2027-02-23")

    intermediate_only = tls.check_chain_ca_keys(good_cert(chain=[P256_INTERMEDIATE, RSA_ROOT]), NOW)
    assert "2027-02-23" not in intermediate_only.summary
    assert "Windows" not in intermediate_only.summary


def test_p256_root_summary_in_english(english: None) -> None:
    finding = tls.check_chain_ca_keys(good_cert(chain=[P256_INTERMEDIATE, P256_ROOT]), NOW)
    assert "on Windows on 2027-02-23." in finding.summary


def test_p256_ca_remark_follows_the_expiry_of_the_certificate() -> None:
    chain = [P256_INTERMEDIATE, RSA_ROOT]
    soon = good_cert(chain=chain, not_after=NOW + timedelta(days=30))
    finding = tls.check_chain_ca_keys(soon, NOW)
    assert finding.status is FAIL
    assert "그 전에 만료됩니다(2027-02-03)" in finding.summary

    # After the date there is nothing left to plan around.
    later = NOW + timedelta(days=120)
    finding = tls.check_chain_ca_keys(good_cert(chain=chain, not_after=later), later)
    assert finding.status is FAIL
    assert "만료" not in finding.summary


def test_p256_ca_summary_in_english(english: None) -> None:
    finding = tls.check_chain_ca_keys(good_cert(chain=[P256_INTERMEDIATE, RSA_ROOT]), NOW)
    assert "`Example ECC CA 1` (intermediate, ECDSA P-256)" in finding.summary
    assert "expires after that date (2027-03-25)" in finding.summary


def test_chain_is_unknown_without_a_verified_path() -> None:
    refused = good_cert(verified=False, verify_code=10, chain=None)
    finding = tls.check_chain_ca_keys(refused, NOW)
    assert finding.status is UNKNOWN and "TLS-05" in finding.summary

    unreadable = tls.check_chain_ca_keys(good_cert(chain=None), NOW)
    assert unreadable.status is UNKNOWN and "읽지 못해" in unreadable.summary

    silent = good_cert(verified=None, key_type=None, error="연결을 거부했습니다", chain=None)
    finding = tls.check_chain_ca_keys(silent, NOW)
    assert finding.status is UNKNOWN and "연결을 거부했습니다" in finding.summary


def test_chain_with_no_ca_certificate_is_not_applicable() -> None:
    assert tls.check_chain_ca_keys(good_cert(chain=[]), NOW).status is NA


def test_chain_verdict_does_not_change_the_readiness_score() -> None:
    """P-384 and RSA are not post-quantum, so TLS-08 stays out of the score."""
    with_p256 = good_cert(chain=[P256_INTERMEDIATE, P256_ROOT])
    assert readiness(good_hello(), with_p256) == readiness(good_hello(), good_cert())


# --- PQC-01, PQC-02 ---------------------------------------------------------------------


def test_hybrid_supported_and_preferred() -> None:
    support = pqc.check_hybrid_support(good_hello(), good_cert())
    assert support.status is PASS and "X25519MLKEM768" in support.summary
    assert pqc.check_hybrid_preference(good_hello(), good_cert()).status is PASS


def test_hybrid_supported_but_not_preferred() -> None:
    hello = good_hello(preferred_group="x25519")
    assert pqc.check_hybrid_support(hello, good_cert()).status is PASS
    finding = pqc.check_hybrid_preference(hello, good_cert())
    assert finding.status is FAIL and "`x25519`" in finding.summary


def test_no_hybrid_group() -> None:
    hello = good_hello(groups=NO_HYBRID, preferred_group=None)
    support = pqc.check_hybrid_support(hello, good_cert())
    assert support.status is FAIL
    assert "x25519, secp256r1, secp384r1" in support.summary
    # Preference is not a second failure for the same gap.
    assert pqc.check_hybrid_preference(hello, good_cert()).status is NA


def test_no_tls13_means_no_hybrid() -> None:
    hello = good_hello(
        **versions(False, True, False, False),
        groups=dict.fromkeys(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"], False),
        preferred_group=None,
        retry_works=False,
    )
    finding = pqc.check_hybrid_support(hello, good_cert(negotiated_version="TLSv1.2"))
    assert finding.status is FAIL and "TLS 1.3을 지원하지 않아서" in finding.summary


def test_hybrid_is_unknown_when_only_the_ordinary_handshake_saw_tls13() -> None:
    """The hello test missed TLS 1.3, so it never asked about groups. That is not a "no"."""
    hello = good_hello(
        **versions(False, True, False, False),
        groups=dict.fromkeys(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"], False),
        preferred_group=None,
        retry_works=False,
    )
    cert = good_cert(negotiated_version="TLSv1.3")
    assert pqc.hybrid_supported(hello, cert) is None
    assert pqc.check_hybrid_support(hello, cert).status is UNKNOWN
    assert pqc.check_hybrid_preference(hello, cert).status is UNKNOWN
    assert readiness(hello, cert) is None


def test_server_that_does_not_answer_the_retry_method_is_unknown() -> None:
    # An ordinary handshake negotiated TLS 1.3, but the empty-key-share hello got no retry.
    hello = good_hello(
        **versions(False, True, False, False),
        groups=dict.fromkeys(NO_HYBRID, None),
        preferred_group=None,
        retry_works=False,
    )
    assert pqc.check_hybrid_support(hello, good_cert()).status is UNKNOWN
    assert pqc.check_hybrid_preference(hello, good_cert()).status is UNKNOWN


def test_preference_unknown_when_the_combined_hello_was_not_answered() -> None:
    finding = pqc.check_hybrid_preference(good_hello(preferred_group=None), good_cert())
    assert finding.status is UNKNOWN


def test_everything_is_unknown_when_port_443_is_unreachable() -> None:
    hello = good_hello(**UNREACHABLE)
    cert = good_cert(verified=None, key_type=None, error="연결을 거부했습니다", address=None)
    findings = evaluate_tls(hello, cert, NOW)
    assert [finding.id for finding in findings] == [
        "TLS-02",
        "TLS-03",
        "TLS-04",
        "TLS-05",
        "TLS-06",
        "TLS-08",
        "PQC-01",
        "PQC-02",
    ]
    assert {finding.status for finding in findings} == {UNKNOWN}
    assert "연결을 거부했습니다" in findings[0].summary


# --- readiness score --------------------------------------------------------------------


def readiness(hello: Any, cert: Any) -> tuple[int, Grade] | None:
    key = tls.check_certificate_key(cert)
    inputs = pqc_inputs(hello, cert, key)
    if inputs is None:
        return None
    result = score(inputs)
    return result.points, result.grade


def test_score_of_a_fully_ready_server() -> None:
    assert readiness(good_hello(), good_cert()) == (100, Grade.A)


def test_score_without_hybrid_key_exchange_tops_out_at_fifty() -> None:
    hello = good_hello(groups=NO_HYBRID, preferred_group=None)
    assert readiness(hello, good_cert()) == (50, Grade.C)


def test_score_of_a_legacy_server() -> None:
    hello = good_hello(
        **versions(False, True, True, True),
        groups=dict.fromkeys(["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024"], False),
        preferred_group=None,
        retry_works=False,
        weak_suites=["TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
        rsa_key_exchange=["TLS_RSA_WITH_AES_128_CBC_SHA"],
    )
    cert = good_cert(
        negotiated_version="TLSv1.2",
        key_type="RSA",
        key_bits=2048,
        not_after=NOW + timedelta(days=355),
    )
    # Only the certificate key earns points: 5.
    assert readiness(hello, cert) == (5, Grade.D)


def test_score_hybrid_not_preferred_and_long_lived_certificate() -> None:
    hello = good_hello(preferred_group="x25519")
    cert = good_cert(not_after=NOW + timedelta(days=388))
    assert readiness(hello, cert) == (80, Grade.B)


@pytest.mark.parametrize(
    "overrides",
    [
        versions(True, True, None, False),
        {"weak_suites": None},
        {"rsa_key_exchange": None},
        {"preferred_group": None},
        {"groups": dict.fromkeys(NO_HYBRID, None), "preferred_group": None},
        UNREACHABLE,
    ],
)
def test_no_score_when_an_input_is_unknown(overrides: dict[str, Any]) -> None:
    assert readiness(good_hello(**overrides), good_cert()) is None


def test_no_score_when_the_certificate_key_is_unknown() -> None:
    assert readiness(good_hello(), good_cert(key_type=None, key_bits=None)) is None


def test_certificate_with_a_key_type_the_library_cannot_load(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ML-DSA, SM2 or GOST keys make ``public_key()`` raise. The scan must go on."""
    import trustme
    from cryptography import x509
    from cryptography.exceptions import UnsupportedAlgorithm

    from webposture.probes import tls_cert

    pem = trustme.CA().issue_cert("example.com").cert_chain_pems[0].bytes()
    real = x509.load_pem_x509_certificate(pem)

    class UnknownKey:
        def __getattr__(self, name: str) -> Any:
            return getattr(real, name)

        def public_key(self) -> Any:
            raise UnsupportedAlgorithm("unknown key type")

    monkeypatch.setattr(tls_cert.x509, "load_der_x509_certificate", lambda der: UnknownKey())
    observed = tls_cert.CertObservation(host="example.com")
    tls_cert.describe_certificate(b"", observed)

    assert observed.key_type == "other"
    assert observed.names == ["example.com"]
    assert tls.check_certificate_key(observed).status is UNKNOWN
