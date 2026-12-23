"""Certificate probe: is the certificate valid for the host, and what key does it carry?

Two ordinary TLS handshakes at most, both to an address the ownership gate checked:

1. A verifying handshake, the way a browser would do it. Success means the chain leads to
   a trusted root, the certificate is inside its validity period and it names the host.
   The CA certificates of the path that was verified are read from the same handshake.
2. Only if that fails: a handshake that verifies nothing, to read the certificate that
   was refused. Nothing is sent over it.

The trust store is the Mozilla root list shipped with ``certifi``, so the verdict does not
depend on what happens to be installed on the machine that runs the scan.
"""

from __future__ import annotations

import contextlib
import socket
import ssl
import warnings
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

import certifi
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from pydantic import BaseModel, Field

from webposture.i18n import tr
from webposture.models import Observation, RequestRecord
from webposture.ownership.guard import VerifiedTarget
from webposture.probes.limits import RequestBudget, RequestBudgetExceededError
from webposture.probes.tls_hello import Connect, describe_os_error, direct_connect

MAX_ADDRESSES = 3


def verify_reasons() -> dict[int, str]:
    """OpenSSL verification error codes (X509_V_ERR_*) with an explanation."""
    return {
        9: tr(
            "인증서의 유효기간이 아직 시작되지 않았습니다",
            "the validity period of the certificate has not started yet",
        ),
        10: tr("인증서가 만료되었습니다", "the certificate has expired"),
        18: tr("자체 서명 인증서입니다", "the certificate is self-signed"),
        19: tr(
            "인증서 체인에 신뢰할 수 없는 자체 서명 인증서가 있습니다",
            "the certificate chain contains an untrusted self-signed certificate",
        ),
        20: tr(
            "발급자 인증서를 찾을 수 없습니다(신뢰할 수 없는 발급자이거나 중간 인증서 누락)",
            "the issuer certificate could not be found "
            "(untrusted issuer or missing intermediate certificate)",
        ),
        21: tr(
            "체인을 검증할 수 없습니다(중간 인증서 누락)",
            "the chain could not be verified (missing intermediate certificate)",
        ),
        62: tr(
            "인증서가 이 호스트 이름용이 아닙니다",
            "the certificate is not for this host name",
        ),
        66: tr("인증서 키가 너무 약합니다", "the certificate key is too weak"),
        67: tr("CA 인증서 키가 너무 약합니다", "the CA certificate key is too weak"),
        68: tr(
            "인증서 서명 알고리즘이 너무 약합니다",
            "the certificate signature algorithm is too weak",
        ),
    }


def trusted_context() -> ssl.SSLContext:
    """Verifying client context with the Mozilla root list."""
    return ssl.create_default_context(cafile=certifi.where())


def reading_context() -> ssl.SSLContext:
    """Context that accepts any certificate and any protocol, to read what was refused."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        context.minimum_version = ssl.TLSVersion.TLSv1
    with contextlib.suppress(ssl.SSLError):
        context.set_ciphers("ALL:@SECLEVEL=0")
    return context


class ChainCertificate(BaseModel):
    """One CA certificate on the path from the server certificate to the trusted root."""

    subject: str
    key_type: str | None = None
    """Same names as :attr:`CertObservation.key_type`."""

    key_bits: int | None = None
    curve: str | None = None
    root: bool = False
    """The trusted root that ends the path. It comes from the trust store, not the server."""


class CertObservation(BaseModel):
    host: str
    address: str | None = None
    error: str | None = None
    """Set when no handshake completed, so there is no certificate to look at."""

    verified: bool | None = None
    """True: a verifying handshake succeeded. False: the certificate was refused.
    None: the handshake failed for a reason that says nothing about the certificate."""

    verify_code: int | None = None
    verify_reason: str | None = None
    negotiated_version: str | None = None
    """Protocol of the verifying handshake, e.g. ``TLSv1.3``."""

    subject: str | None = None
    issuer: str | None = None
    names: list[str] = Field(default_factory=list)
    not_before: datetime | None = None
    not_after: datetime | None = None
    key_type: str | None = None
    """``RSA``, ``ECDSA``, ``Ed25519``, ``Ed448``, ``DSA`` or ``other``."""

    key_bits: int | None = None
    curve: str | None = None
    signature_algorithm: str | None = None
    chain: list[ChainCertificate] | None = None
    """CA certificates of the path the verifying handshake accepted: the intermediates in
    the order they sign, then the root. ``None``: no path was read, because verification
    failed or this Python version cannot report the path."""

    requests: list[RequestRecord] = Field(default_factory=list)

    @property
    def lifetime_days(self) -> int | None:
        if self.not_before is None or self.not_after is None:
            return None
        return (self.not_after - self.not_before).days

    @classmethod
    def from_observation(cls, observation: Observation) -> CertObservation:
        return cls.model_validate(observation.data)


def _common_name(name: x509.Name) -> str:
    attributes = name.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
    if attributes:
        return str(attributes[0].value)
    return name.rfc4514_string()


def _is_dsa(key: object) -> bool:
    """``cryptography`` warns when its DSA classes are touched; this code only names the type."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        return isinstance(key, dsa.DSAPublicKey)


def describe_key(certificate: x509.Certificate) -> tuple[str, int | None, str | None]:
    """Key type, size in bits and curve name of the public key in ``certificate``."""
    try:
        key = certificate.public_key()
    except Exception:
        # A key type this version of ``cryptography`` cannot load (ML-DSA, SM2, GOST ...).
        # Catch broadly: the library raises its own UnsupportedAlgorithm here, not ValueError.
        return "other", None, None
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size, None
    if isinstance(key, ec.EllipticCurvePublicKey):
        return "ECDSA", key.curve.key_size, key.curve.name
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256, None
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456, None
    if _is_dsa(key):
        return "DSA", key.key_size, None  # type: ignore[union-attr]
    return "other", None, None


def verified_path(tls: ssl.SSLSocket) -> list[x509.Certificate] | None:
    """The certificates of the path this handshake verified, server certificate first.

    ``SSLSocket.get_verified_chain`` is public from Python 3.13. Python 3.11 and 3.12 have
    the same method on the internal object only. ``None`` when neither gives an answer;
    the check that needs the path then says it could not check.
    """
    getter = getattr(tls, "get_verified_chain", None)
    if getter is None:
        getter = getattr(getattr(tls, "_sslobj", None), "get_verified_chain", None)
    if getter is None:
        return None
    try:
        path = []
        for item in getter() or []:
            if isinstance(item, bytes):
                path.append(x509.load_der_x509_certificate(item))
            else:
                path.append(x509.load_pem_x509_certificate(item.public_bytes().encode("ascii")))
    except Exception:
        # An internal method may change, and a server may send anything as a certificate.
        return None
    return path or None


def describe_chain(path: list[x509.Certificate]) -> list[ChainCertificate]:
    """The CA certificates of ``path``: everything after the server certificate."""
    described = []
    for position, certificate in enumerate(path[1:], start=1):
        key_type, key_bits, curve = describe_key(certificate)
        described.append(
            ChainCertificate(
                subject=_common_name(certificate.subject),
                key_type=key_type,
                key_bits=key_bits,
                curve=curve,
                root=position == len(path) - 1 and certificate.subject == certificate.issuer,
            )
        )
    return described


def describe_certificate(der: bytes, observed: CertObservation) -> None:
    """Fill the certificate fields of ``observed`` from a DER certificate."""
    certificate = x509.load_der_x509_certificate(der)
    observed.subject = _common_name(certificate.subject)
    observed.issuer = _common_name(certificate.issuer)
    observed.not_before = certificate.not_valid_before_utc
    observed.not_after = certificate.not_valid_after_utc
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        observed.names = [str(name) for name in san.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        observed.names = []

    observed.key_type, observed.key_bits, observed.curve = describe_key(certificate)

    algorithm = certificate.signature_algorithm_oid
    observed.signature_algorithm = getattr(algorithm, "_name", None) or algorithm.dotted_string


@dataclass
class TlsCertProbe:
    name = "tls_cert"

    budget: RequestBudget = field(default_factory=RequestBudget)
    timeout: float = 5.0
    connect: Connect = direct_connect
    context_factory: Callable[[], ssl.SSLContext] = trusted_context
    """Only tests replace ``connect`` and ``context_factory``."""

    def run(self, target: VerifiedTarget) -> Observation:
        observed = CertObservation(host=target.host)
        error: str | None = None
        try:
            self._probe(target, observed)
        except RequestBudgetExceededError as exc:
            error = str(exc)
        return Observation(probe=self.name, data=observed.model_dump(mode="json"), error=error)

    def _probe(self, target: VerifiedTarget, observed: CertObservation) -> None:
        sock = self._open(target, observed)
        if sock is None:
            return
        der = self._verified_handshake(sock, target, observed)
        if der is None:
            der = self._reading_handshake(target, observed)
        if der is None:
            if observed.verified is None and observed.error is None:
                observed.error = tr(
                    "TLS 연결을 맺지 못해 인증서를 읽지 못했습니다",
                    "the certificate could not be read because the TLS connection "
                    "could not be established",
                )
            return
        try:
            describe_certificate(der, observed)
        except Exception:
            # Whatever a server sends as a certificate must not crash the scan.
            observed.error = tr(
                "서버가 준 인증서를 해석하지 못했습니다",
                "the certificate sent by the server could not be parsed",
            )

    def _open(self, target: VerifiedTarget, observed: CertObservation) -> socket.socket | None:
        last: OSError | None = None
        for address in target.addresses[:MAX_ADDRESSES]:
            self.budget.spend()
            try:
                sock = self.connect(address, 443, self.timeout)
            except OSError as exc:
                last = exc
                continue
            observed.address = address
            return sock
        observed.error = describe_os_error(last)
        return None

    def _log(
        self, target: VerifiedTarget, observed: CertObservation, label: str, result: str
    ) -> None:
        observed.requests.append(
            RequestRecord(
                method="TLS",
                url=tr(
                    f"{target.host}:443 핸드셰이크 ({label})",
                    f"{target.host}:443 handshake ({label})",
                ),
                address=observed.address or "-",
                result=result,
            )
        )

    def _verified_handshake(
        self, sock: socket.socket, target: VerifiedTarget, observed: CertObservation
    ) -> bytes | None:
        label = tr("인증서 검증", "certificate verification")
        try:
            with sock, self.context_factory().wrap_socket(sock, server_hostname=target.host) as tls:
                observed.verified = True
                observed.negotiated_version = tls.version()
                self._log(
                    target,
                    observed,
                    label,
                    tr(f"성공 ({tls.version()})", f"success ({tls.version()})"),
                )
                path = verified_path(tls)
                observed.chain = describe_chain(path) if path is not None else None
                return tls.getpeercert(binary_form=True)
        except ssl.SSLCertVerificationError as exc:
            observed.verified = False
            observed.verify_code = exc.verify_code
            observed.verify_reason = verify_reasons().get(exc.verify_code, exc.verify_message)
            self._log(
                target,
                observed,
                label,
                tr(
                    f"검증 실패 ({exc.verify_message})",
                    f"verification failed ({exc.verify_message})",
                ),
            )
        except (ssl.SSLError, OSError):
            self._log(target, observed, label, tr("TLS 연결 실패", "TLS connection failed"))
        return None

    def _reading_handshake(self, target: VerifiedTarget, observed: CertObservation) -> bytes | None:
        label = tr("인증서 읽기, 검증 없음", "certificate read, no verification")
        if observed.address is None:
            return None
        self.budget.spend()
        try:
            sock = self.connect(observed.address, 443, self.timeout)
        except OSError:
            self._log(target, observed, label, tr("연결 실패", "connection failed"))
            return None
        try:
            with sock, reading_context().wrap_socket(sock, server_hostname=target.host) as tls:
                self._log(
                    target,
                    observed,
                    label,
                    tr(f"성공 ({tls.version()})", f"success ({tls.version()})"),
                )
                return tls.getpeercert(binary_form=True)
        except (ssl.SSLError, OSError):
            self._log(target, observed, label, tr("TLS 연결 실패", "TLS connection failed"))
            return None
