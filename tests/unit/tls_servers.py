"""Local TLS servers with known settings, for testing the TLS probes on loopback.

Two kinds:

- :class:`ThreadServer` runs in this process. Protocol versions, cipher suites and the
  certificate are set on an ``ssl.SSLContext``.
- :class:`GroupServer` runs ``tls_server_main.py`` in a child process whose OpenSSL
  configuration file fixes the key exchange groups. Python 3.11 to 3.14 have no API for
  the group list, and the list has to be set before OpenSSL starts, hence the process.

Both hand out a ``connect`` function for the probes. It ignores the address it is given
and connects to the local server, so a probe that was handed a public address by the
ownership gate ends up on loopback.
"""

from __future__ import annotations

import os
import socket
import ssl
import subprocess
import sys
import threading
import warnings
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from webposture.probes.tls_hello import Connect

HOST = "example.com"
_MAIN = Path(__file__).with_name("tls_server_main.py")

PrivateKey = ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey


def _name(common_name: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])


@dataclass
class Authority:
    """A throwaway certificate authority: a root, or an intermediate below ``parent``."""

    key: ec.EllipticCurvePrivateKey
    certificate: x509.Certificate
    parent: Authority | None = None

    @classmethod
    def create(
        cls,
        common_name: str = "webposture test CA",
        *,
        curve: ec.EllipticCurve | None = None,
        parent: Authority | None = None,
    ) -> Authority:
        """A root with a P-256 key, unless ``curve`` or ``parent`` say otherwise."""
        key = ec.generate_private_key(curve or ec.SECP256R1())
        now = datetime.now(UTC)
        issuer = parent.certificate.subject if parent is not None else _name(common_name)
        builder = x509.CertificateBuilder()
        if parent is not None:
            # Python 3.13 verifies strictly, and a strict path needs this on every non-root.
            builder = builder.add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(parent.key.public_key()),
                critical=False,
            )
        certificate = (
            builder.subject_name(_name(common_name))
            .issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    key_cert_sign=True,
                    crl_sign=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False
            )
            .sign(parent.key if parent is not None else key, hashes.SHA256())
        )
        return cls(key, certificate, parent)

    def _lineage(self) -> list[Authority]:
        """This authority and the ones above it, the root last."""
        lineage = [self]
        while lineage[-1].parent is not None:
            lineage.append(lineage[-1].parent)
        return lineage

    def issue(
        self,
        directory: Path,
        *,
        host: str = HOST,
        key: str = "ec",
        days_before: int = 1,
        days_after: int = 90,
    ) -> tuple[Path, Path]:
        """Write a leaf certificate and its key. Returns ``(certificate, key)`` paths.

        ``key`` is ``ec``, ``rsa2048`` or ``rsa1024``. A negative ``days_after`` makes an
        expired certificate.
        """
        private: PrivateKey
        if key == "ec":
            private = ec.generate_private_key(ec.SECP256R1())
        else:
            private = rsa.generate_private_key(public_exponent=65537, key_size=int(key[3:]))
        now = datetime.now(UTC)
        certificate = (
            x509.CertificateBuilder()
            .subject_name(_name(host))
            .issuer_name(self.certificate.subject)
            .public_key(private.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=days_before))
            .not_valid_after(now + timedelta(days=days_after))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(self.key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False
            )
            .sign(self.key, hashes.SHA256())
        )
        directory.mkdir(parents=True, exist_ok=True)
        stem = f"{host}-{key}-{days_after}"
        cert_path = directory / f"{stem}.pem"
        key_path = directory / f"{stem}.key"
        # A server sends its certificate and the intermediates, not the root.
        served = [certificate, *(above.certificate for above in self._lineage()[:-1])]
        cert_path.write_bytes(
            b"".join(item.public_bytes(serialization.Encoding.PEM) for item in served)
        )
        key_path.write_bytes(
            private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            )
        )
        return cert_path, key_path

    def client_context(self) -> ssl.SSLContext:
        """A verifying client context that trusts only the root of this authority."""
        root = self._lineage()[-1]
        context = ssl.create_default_context(cafile=None)
        context.load_verify_locations(
            cadata=root.certificate.public_bytes(serialization.Encoding.PEM).decode()
        )
        return context


def local_connect(port: int) -> Connect:
    def connect(_address: str, _port: int, timeout: float) -> socket.socket:
        return socket.create_connection(("127.0.0.1", port), timeout=timeout)

    return connect


def server_context(
    certificate: tuple[Path, Path],
    *,
    minimum: ssl.TLSVersion | None = None,
    maximum: ssl.TLSVersion | None = None,
    ciphers: str | None = None,
) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if ciphers is not None:
        context.set_ciphers(ciphers)  # before the key: a weak key needs SECLEVEL=0
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        if minimum is not None:
            context.minimum_version = minimum
        if maximum is not None:
            context.maximum_version = maximum
    context.load_cert_chain(*certificate)
    return context


Behaviour = Callable[[socket.socket], None]


class ThreadServer:
    """Accepts connections one at a time and hands each to ``behaviour``."""

    def __init__(self, behaviour: Behaviour) -> None:
        self._behaviour = behaviour
        self._listener = socket.create_server(("127.0.0.1", 0))
        self.port: int = self._listener.getsockname()[1]
        self.connections = 0
        threading.Thread(target=self._serve, daemon=True).start()

    @classmethod
    def tls(cls, context: ssl.SSLContext, *, answer_first: int | None = None) -> ThreadServer:
        """A TLS server. With ``answer_first=N`` it hangs up on every later connection."""
        server: ThreadServer

        def behaviour(connection: socket.socket) -> None:
            if answer_first is not None and server.connections > answer_first:
                return
            try:
                with context.wrap_socket(connection, server_side=True) as tls:
                    tls.recv(1)
            except (ssl.SSLError, OSError):
                pass

        server = cls(behaviour)
        return server

    def _serve(self) -> None:
        while True:
            try:
                connection, _ = self._listener.accept()
            except OSError:
                return
            self.connections += 1
            with connection:
                self._behaviour(connection)

    @property
    def connect(self) -> Connect:
        return local_connect(self.port)

    def close(self) -> None:
        self._listener.close()


_CONFIG = """openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
Groups = {groups}
"""


class GroupServer:
    """A TLS server in a child process with a fixed list of key exchange groups."""

    def __init__(self, directory: Path, certificate: tuple[Path, Path], groups: str) -> None:
        config = directory / f"openssl-{abs(hash(groups))}.cnf"
        config.write_text(_CONFIG.format(groups=groups), encoding="ascii")
        self._process = subprocess.Popen(
            [sys.executable, str(_MAIN), str(certificate[0]), str(certificate[1])],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={**os.environ, "OPENSSL_CONF": str(config)},
        )
        assert self._process.stdout is not None
        line = self._process.stdout.readline().decode().strip()
        self.port: int | None = int(line) if line.isdigit() else None

    @property
    def started(self) -> bool:
        return self.port is not None

    @property
    def connect(self) -> Connect:
        assert self.port is not None
        return local_connect(self.port)

    def close(self) -> None:
        self._process.kill()
        self._process.wait()
        if self._process.stdout is not None:
            self._process.stdout.close()
