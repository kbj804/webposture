"""The TLS probes against local OpenSSL servers whose settings are known.

Each server is configured one way, and the probe has to report exactly that. This is the
known-answer test the plan calls for, run on loopback with the OpenSSL that Python links
(the Docker lab in ``tests/lab`` does the same against nginx).
"""

from __future__ import annotations

import socket
import ssl
from collections.abc import Callable, Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest
from conftest import verified_target
from cryptography.hazmat.primitives.asymmetric import ec
from test_tls_wire import extension, parse_client_hello, server_hello
from tls_servers import HOST, Authority, GroupServer, ThreadServer, server_context

from webposture.checks.tls import check_chain_ca_keys
from webposture.models import Status
from webposture.ownership.store import DomainStore
from webposture.probes import run_probe
from webposture.probes.limits import RequestBudget
from webposture.probes.tls_cert import CertObservation, TlsCertProbe, reading_context
from webposture.probes.tls_hello import Connect, TlsHelloObservation, TlsHelloProbe
from webposture.probes.tls_wire import (
    CLASSIC_GROUPS,
    HELLO_RETRY_RANDOM,
    HYBRID_GROUPS,
    OBSOLETE_GROUPS,
    OTHER_HYBRID_GROUPS,
    PROBED_GROUPS,
)

OPENSSL_HAS_ML_KEM = ssl.OPENSSL_VERSION_INFO >= (3, 5)
TLS1 = ssl.TLSVersion.TLSv1
TLS12 = ssl.TLSVersion.TLSv1_2
TLS13 = ssl.TLSVersion.TLSv1_3


@pytest.fixture(scope="module")
def authority() -> Authority:
    return Authority.create()


@pytest.fixture(scope="module")
def certs(tmp_path_factory: pytest.TempPathFactory) -> Path:
    return tmp_path_factory.mktemp("certs")


@pytest.fixture
def serve() -> Iterator[Callable[[ssl.SSLContext], ThreadServer]]:
    servers: list[ThreadServer] = []

    def start(context: ssl.SSLContext, **options: int) -> ThreadServer:
        server = ThreadServer.tls(context, **options)
        servers.append(server)
        return server

    yield start
    for server in servers:
        server.close()


def hello(store: DomainStore, connect: Connect, **options: float) -> TlsHelloObservation:
    probe = TlsHelloProbe(budget=RequestBudget(min_interval=0), connect=connect, **options)
    return TlsHelloObservation.from_observation(run_probe(probe, verified_target(store)))


def versions(observed: TlsHelloObservation) -> set[str]:
    return {name for name, accepted in observed.versions.items() if accepted}


# --- protocol versions, cipher suites ----------------------------------------------


def test_modern_server(store: DomainStore, serve, authority: Authority, certs: Path) -> None:
    server = serve(server_context(authority.issue(certs)))
    observed = hello(store, server.connect)

    assert observed.error is None
    assert observed.address == "93.184.216.34"  # the address the gate handed out
    assert observed.versions == {
        "TLS 1.3": True,
        "TLS 1.2": True,
        "TLS 1.1": False,
        "TLS 1.0": False,
    }
    assert observed.weak_suites == []
    assert observed.rsa_key_exchange == []
    assert observed.retry_works is True
    assert observed.control_failed is False
    assert all(record.method == "TLS" and record.result for record in observed.requests)


def test_legacy_server_with_weak_and_rsa_suites(
    store: DomainStore, serve, authority: Authority, certs: Path
) -> None:
    context = server_context(
        authority.issue(certs, key="rsa2048"), minimum=TLS1, ciphers="ALL:eNULL:@SECLEVEL=0"
    )
    observed = hello(store, serve(context).connect)

    assert versions(observed) == {"TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}
    assert observed.weak_suites is not None
    # With an RSA certificate OpenSSL can serve these four suites without encryption.
    assert set(observed.weak_suites) == {
        "TLS_ECDHE_RSA_WITH_NULL_SHA",
        "TLS_RSA_WITH_NULL_SHA256",
        "TLS_RSA_WITH_NULL_SHA",
        "TLS_RSA_WITH_NULL_MD5",
    }
    assert observed.rsa_key_exchange is not None and len(observed.rsa_key_exchange) == 1
    assert observed.rsa_key_exchange[0].startswith("TLS_RSA_WITH_")


def test_rsa_key_exchange_alone(
    store: DomainStore, serve, authority: Authority, certs: Path
) -> None:
    context = server_context(
        authority.issue(certs, key="rsa2048"),
        ciphers="AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384",
    )
    observed = hello(store, serve(context).connect)
    assert observed.rsa_key_exchange == ["TLS_RSA_WITH_AES_256_GCM_SHA384"]
    assert observed.weak_suites == []


def test_tls12_only_server_has_no_hybrid_groups(
    store: DomainStore, serve, authority: Authority, certs: Path
) -> None:
    server = serve(server_context(authority.issue(certs), maximum=TLS12))
    observed = hello(store, server.connect)
    assert versions(observed) == {"TLS 1.2"}
    assert observed.versions["TLS 1.3"] is False
    assert observed.hybrid_groups == {
        "X25519MLKEM768": False,
        "SecP256r1MLKEM768": False,
        "SecP384r1MLKEM1024": False,
    }
    assert observed.preferred_group is None
    # No group questions are asked of a server without TLS 1.3.
    assert not any("그룹" in record.url for record in observed.requests)


def test_tls13_only_server(store: DomainStore, serve, authority: Authority, certs: Path) -> None:
    server = serve(server_context(authority.issue(certs), minimum=TLS13))
    observed = hello(store, server.connect)
    assert versions(observed) == {"TLS 1.3"}
    assert observed.weak_suites == []
    assert observed.rsa_key_exchange == []


# --- key exchange groups -----------------------------------------------------------


@pytest.fixture
def group_server(authority: Authority, certs: Path) -> Iterator[Callable[[str], GroupServer]]:
    servers: list[GroupServer] = []

    def start(groups: str) -> GroupServer:
        server = GroupServer(certs, authority.issue(certs), groups)
        servers.append(server)
        if not server.started:
            pytest.skip(f"this OpenSSL cannot serve the groups {groups!r}")
        return server

    yield start
    for server in servers:
        server.close()


def _client_handshake_works(port: int, authority: Authority, curve: str) -> bool:
    """An ordinary OpenSSL handshake that offers one classic curve. The ground truth."""
    context = authority.client_context()
    context.set_ecdh_curve(curve)
    try:
        with (
            socket.create_connection(("127.0.0.1", port), timeout=5) as raw,
            context.wrap_socket(raw, server_hostname=HOST),
        ):
            return True
    except ssl.SSLError:
        return False


def test_classic_groups_match_an_ordinary_handshake(
    store: DomainStore, group_server, authority: Authority
) -> None:
    server = group_server("secp384r1")
    if _client_handshake_works(server.port, authority, "prime256v1"):
        pytest.skip("this Python's OpenSSL ignores OPENSSL_CONF, so groups cannot be fixed")
    assert _client_handshake_works(server.port, authority, "secp384r1")

    observed = hello(store, server.connect)
    assert observed.groups["secp384r1"] is True
    assert observed.groups["secp256r1"] is False
    assert observed.groups["x25519"] is False
    assert not any(observed.hybrid_groups.values())


needs_ml_kem = pytest.mark.skipif(
    not OPENSSL_HAS_ML_KEM, reason="hybrid ML-KEM groups need OpenSSL 3.5 or later"
)


@needs_ml_kem
@pytest.mark.parametrize(
    ("server_groups", "supported", "preferred"),
    [
        # Hybrid first: supported and preferred.
        (
            "X25519MLKEM768:X25519:secp256r1",
            {"X25519MLKEM768", "x25519", "secp256r1"},
            "X25519MLKEM768",
        ),
        # Hybrid last: supported, but the server picks a classic group.
        ("X25519:secp256r1:X25519MLKEM768", {"X25519MLKEM768", "x25519", "secp256r1"}, "x25519"),
        # No hybrid group at all.
        ("X25519:secp384r1", {"x25519", "secp384r1"}, None),
        # The two NIST-curve hybrids, without X25519MLKEM768.
        (
            "SecP256r1MLKEM768:SecP384r1MLKEM1024:secp256r1",
            {"SecP256r1MLKEM768", "SecP384r1MLKEM1024", "secp256r1"},
            "SecP256r1MLKEM768",
        ),
        # A hybrid-only server.
        ("X25519MLKEM768", {"X25519MLKEM768"}, "X25519MLKEM768"),
        # ML-KEM on its own next to a hybrid: listed, and the preference question still
        # offers only what browsers offer.
        (
            "X25519MLKEM768:MLKEM768:MLKEM1024:X25519",
            {"X25519MLKEM768", "MLKEM768", "MLKEM1024", "x25519"},
            "X25519MLKEM768",
        ),
        # ML-KEM on its own and nothing else post-quantum: not a hybrid.
        ("MLKEM768:X25519", {"MLKEM768", "x25519"}, None),
        # A server with nothing but ML-KEM is still recognised as a TLS 1.3 server.
        ("MLKEM1024", {"MLKEM1024"}, None),
    ],
)
def test_groups_match_the_server_configuration(
    store: DomainStore,
    group_server,
    authority: Authority,
    server_groups: str,
    supported: set[str],
    preferred: str | None,
) -> None:
    canary = group_server("secp384r1")
    if _client_handshake_works(canary.port, authority, "prime256v1"):
        pytest.skip("this Python's OpenSSL ignores OPENSSL_CONF, so groups cannot be fixed")

    observed = hello(store, group_server(server_groups).connect)
    assert {name for name, ok in observed.groups.items() if ok} == supported
    assert all(value is not None for value in observed.groups.values())
    assert observed.preferred_group == preferred
    # Even a server with nothing but a hybrid group is recognised as a TLS 1.3 server.
    assert observed.versions["TLS 1.3"] is True
    assert observed.retry_works is True


def scripted_group_server(accepted: list[int]) -> ThreadServer:
    """A TLS 1.3 responder that knows only ``accepted`` groups, in that order of preference.

    OpenSSL cannot serve the obsolete Kyber drafts or the hybrids from individual drafts,
    so their code points are checked against a server that answers by the book: a
    HelloRetryRequest naming the first of its groups that the client offered, or a
    handshake_failure alert when there is none (RFC 8446 section 4.1.1).
    """

    def behaviour(connection: socket.socket) -> None:
        connection.settimeout(2)
        try:
            record = connection.recv(65536)
            hello_message = parse_client_hello(record)
            extensions = hello_message["extensions"]
            assert isinstance(extensions, dict)
            if b"\x03\x04" not in extensions.get(43, b""):
                connection.sendall(bytes([21, 3, 3, 0, 2, 2, 70]))  # protocol_version
                return
            listed = extensions.get(10, b"")[2:]
            offered = [int.from_bytes(listed[i : i + 2], "big") for i in range(0, len(listed), 2)]
            chosen = next((code for code in accepted if code in offered), None)
            if chosen is None:
                connection.sendall(bytes([21, 3, 3, 0, 2, 2, 40]))  # handshake_failure
                return
            connection.sendall(
                server_hello(
                    suite=0x1301,
                    random=HELLO_RETRY_RANDOM,
                    extensions=extension(43, b"\x03\x04")
                    + extension(51, chosen.to_bytes(2, "big")),
                )
            )
            connection.recv(64)  # the probe's close_notify
        except OSError:
            pass

    return ThreadServer(behaviour)


def test_obsolete_and_draft_groups_are_listed_by_code_point(store: DomainStore) -> None:
    server = scripted_group_server(
        [
            HYBRID_GROUPS["X25519MLKEM768"],
            OBSOLETE_GROUPS["X25519Kyber768Draft00"],
            OTHER_HYBRID_GROUPS["curveSM2MLKEM768"],
            CLASSIC_GROUPS["x25519"],
        ]
    )
    try:
        observed = hello(store, server.connect)
    finally:
        server.close()
    assert {name for name, ok in observed.groups.items() if ok} == {
        "X25519MLKEM768",
        "X25519Kyber768Draft00",
        "curveSM2MLKEM768",
        "x25519",
    }
    assert set(observed.groups) == set(PROBED_GROUPS)
    assert all(value is not None for value in observed.groups.values())
    assert observed.obsolete_supported == ["X25519Kyber768Draft00"]
    assert observed.pure_mlkem_supported == []
    assert observed.preferred_group == "X25519MLKEM768"
    # The obsolete group is never part of the preference question.
    assert "X25519Kyber768Draft00" not in observed.preference_offered


def test_only_an_obsolete_group_is_not_hybrid_support(store: DomainStore) -> None:
    server = scripted_group_server(
        [OBSOLETE_GROUPS["X25519Kyber768Draft00"], CLASSIC_GROUPS["x25519"]]
    )
    try:
        observed = hello(store, server.connect)
    finally:
        server.close()
    assert not any(observed.hybrid_groups.values())
    assert observed.obsolete_supported == ["X25519Kyber768Draft00"]
    assert observed.preferred_group is None


# --- failure modes -----------------------------------------------------------------


def test_closed_port(store: DomainStore) -> None:
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()

    def connect(_address: str, _port: int, timeout: float) -> socket.socket:
        return socket.create_connection(("127.0.0.1", port), timeout=timeout)

    observed = hello(store, connect)
    assert observed.error == "연결을 거부했습니다"
    assert observed.versions == {} and observed.requests == []
    # "Refused" is told apart from other failures: TLS-09 calls only this one "no TLS".
    assert observed.refused is True


def test_server_that_says_nothing_is_unknown_not_refused(store: DomainStore) -> None:
    def silent(connection: socket.socket) -> None:
        connection.settimeout(1)
        try:
            connection.recv(65536)
            connection.recv(1)  # wait for the probe to give up
        except OSError:
            pass

    server = ThreadServer(silent)
    try:
        observed = hello(store, server.connect, read_timeout=0.2)
    finally:
        server.close()
    assert observed.versions == {
        "TLS 1.3": None,
        "TLS 1.2": None,
        "TLS 1.1": None,
        "TLS 1.0": None,
    }
    assert observed.weak_suites is None and observed.rsa_key_exchange is None
    assert all(value is None for value in observed.groups.values())
    assert observed.refused is False


def test_non_tls_service_is_unknown(store: DomainStore) -> None:
    def plain_http(connection: socket.socket) -> None:
        connection.recv(65536)
        connection.sendall(b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n")

    server = ThreadServer(plain_http)
    try:
        observed = hello(store, server.connect)
    finally:
        server.close()
    assert set(observed.versions.values()) == {None}
    assert observed.requests[0].result == "TLS가 아닌 응답"


def test_verdicts_from_dropped_connections_are_withdrawn_when_the_control_fails(
    store: DomainStore, serve, authority: Authority, certs: Path
) -> None:
    # Answers the first two hellos (TLS 1.3, TLS 1.2), then drops every connection, the
    # way a firewall does after it decides a client is making too many handshakes.
    server = serve(server_context(authority.issue(certs)), answer_first=2)
    observed = hello(store, server.connect)

    assert observed.control_failed is True
    assert observed.versions["TLS 1.3"] is True
    assert observed.versions["TLS 1.2"] is True
    # "The server hung up" would have read as "TLS 1.0 and 1.1 are off". Not provable.
    assert observed.versions["TLS 1.1"] is None
    assert observed.versions["TLS 1.0"] is None
    assert observed.weak_suites is None
    assert observed.rsa_key_exchange is None
    assert all(value is None for value in observed.groups.values())


def test_groups_are_withdrawn_with_the_tls13_verdict_they_followed_from(
    store: DomainStore, authority: Authority, certs: Path
) -> None:
    """Drops the TLS 1.3 hello, answers the TLS 1.2 one, then drops everything.

    "No TLS 1.3" came from a dropped connection, and "no post-quantum group" was only
    deduced from it. When the control fails, both have to become unknown together.
    """
    context = server_context(authority.issue(certs))
    server: ThreadServer

    def behaviour(connection: socket.socket) -> None:
        if server.connections != 2:
            return
        try:
            with context.wrap_socket(connection, server_side=True) as tls:
                tls.recv(1)
        except (ssl.SSLError, OSError):
            pass

    server = ThreadServer(behaviour)
    try:
        observed = hello(store, server.connect)
    finally:
        server.close()

    assert observed.control_failed is True
    assert observed.versions["TLS 1.3"] is None
    assert observed.versions["TLS 1.2"] is True
    assert set(observed.groups) == set(PROBED_GROUPS)
    assert all(value is None for value in observed.groups.values())


def test_every_connection_is_counted_against_the_budget(
    store: DomainStore, serve, authority: Authority, certs: Path
) -> None:
    server = serve(server_context(authority.issue(certs)))
    budget = RequestBudget(min_interval=0)
    probe = TlsHelloProbe(budget=budget, connect=server.connect)
    observed = TlsHelloObservation.from_observation(run_probe(probe, verified_target(store)))
    assert budget.used == len(observed.requests) == server.connections
    assert budget.used <= 30

    small = TlsHelloProbe(
        budget=RequestBudget(max_requests=3, min_interval=0), connect=server.connect
    )
    result = run_probe(small, verified_target(store))
    assert result.error is not None and "3회" in result.error


# --- certificate probe -------------------------------------------------------------


def cert(
    store: DomainStore, server: ThreadServer, authority: Authority, host: str = HOST
) -> CertObservation:
    probe = TlsCertProbe(
        budget=RequestBudget(min_interval=0),
        connect=server.connect,
        context_factory=authority.client_context,
    )
    return CertObservation.from_observation(run_probe(probe, verified_target(store, host)))


def test_valid_certificate(store: DomainStore, serve, authority: Authority, certs: Path) -> None:
    server = serve(server_context(authority.issue(certs, days_after=90)))
    observed = cert(store, server, authority)
    assert observed.verified is True
    assert observed.negotiated_version == "TLSv1.3"
    assert (observed.key_type, observed.key_bits, observed.curve) == ("ECDSA", 256, "secp256r1")
    assert observed.signature_algorithm == "ecdsa-with-SHA256"
    assert observed.subject == HOST and observed.names == [HOST]
    assert observed.issuer == "webposture test CA"
    assert observed.lifetime_days == 91
    assert len(observed.requests) == 1  # no second handshake when the first one verified
    # The path that verified: no intermediate here, only the root the client trusts.
    assert observed.chain is not None
    assert [(ca.subject, ca.curve, ca.root) for ca in observed.chain] == [
        ("webposture test CA", "secp256r1", True)
    ]


def test_chain_lists_the_intermediate_and_the_root(store: DomainStore, serve, certs: Path) -> None:
    """The CA keys come from the verified path, in the order the certificates sign."""
    root = Authority.create("lab root P-384", curve=ec.SECP384R1())
    issuing = Authority.create("lab issuing P-256", parent=root)
    server = serve(server_context(issuing.issue(certs / "chain")))
    observed = cert(store, server, issuing)

    assert observed.verified is True and observed.issuer == "lab issuing P-256"
    assert observed.chain is not None
    assert [(ca.subject, ca.key_type, ca.key_bits, ca.curve, ca.root) for ca in observed.chain] == [
        ("lab issuing P-256", "ECDSA", 256, "secp256r1", False),
        ("lab root P-384", "ECDSA", 384, "secp384r1", True),
    ]
    assert len(observed.requests) == 1  # read from the verifying handshake itself

    finding = check_chain_ca_keys(observed, datetime(2027, 1, 4, tzinfo=UTC))
    assert finding.status is Status.FAIL
    assert finding.observed["p256_ca"] == ["lab issuing P-256"]


def test_chain_without_a_p256_ca_passes(store: DomainStore, serve, certs: Path) -> None:
    root = Authority.create("lab root P-384", curve=ec.SECP384R1())
    issuing = Authority.create("lab issuing P-384", curve=ec.SECP384R1(), parent=root)
    server = serve(server_context(issuing.issue(certs / "p384")))
    observed = cert(store, server, issuing)
    # The server key is P-256. Only the CA keys decide this check.
    assert observed.curve == "secp256r1"
    assert check_chain_ca_keys(observed, datetime(2027, 1, 4, tzinfo=UTC)).status is Status.PASS


def test_rsa_certificate(store: DomainStore, serve, authority: Authority, certs: Path) -> None:
    server = serve(server_context(authority.issue(certs, key="rsa2048")))
    observed = cert(store, server, authority)
    assert observed.verified is True
    assert (observed.key_type, observed.key_bits) == ("RSA", 2048)


def test_expired_certificate(store: DomainStore, serve, authority: Authority, certs: Path) -> None:
    server = serve(server_context(authority.issue(certs, days_before=30, days_after=-1)))
    observed = cert(store, server, authority)
    assert observed.verified is False
    assert observed.verify_code == 10
    assert observed.verify_reason == "인증서가 만료되었습니다"
    # The refused certificate is still read, so the report can describe it.
    assert observed.key_type == "ECDSA" and observed.not_after is not None
    assert observed.chain is None  # no path was verified, so there is none to describe
    assert len(observed.requests) == 2


def test_certificate_for_another_host(
    store: DomainStore, serve, authority: Authority, certs: Path
) -> None:
    server = serve(server_context(authority.issue(certs, host="other.example")))
    observed = cert(store, server, authority)
    assert observed.verified is False
    assert observed.verify_code == 62
    assert observed.names == ["other.example"]


def test_untrusted_issuer(store: DomainStore, serve, authority: Authority, certs: Path) -> None:
    stranger = Authority.create("someone else")
    server = serve(server_context(stranger.issue(certs / "stranger")))
    observed = cert(store, server, authority)
    assert observed.verified is False
    assert observed.verify_code in {19, 20, 21}
    assert observed.issuer == "someone else"


def test_weak_rsa_key(store: DomainStore, serve, authority: Authority, certs: Path) -> None:
    context = server_context(authority.issue(certs, key="rsa1024"), ciphers="DEFAULT:@SECLEVEL=0")
    observed = cert(store, serve(context), authority)
    assert observed.verified is False
    assert observed.verify_code == 66
    assert (observed.key_type, observed.key_bits) == ("RSA", 1024)


def test_certificate_probe_when_the_port_is_closed(
    store: DomainStore, authority: Authority
) -> None:
    listener = socket.create_server(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    probe = TlsCertProbe(
        budget=RequestBudget(min_interval=0),
        connect=lambda _a, _p, timeout: socket.create_connection(("127.0.0.1", port), timeout),
        context_factory=authority.client_context,
    )
    observed = CertObservation.from_observation(run_probe(probe, verified_target(store)))
    assert observed.verified is None and observed.address is None
    assert observed.error == "연결을 거부했습니다"


def test_reading_context_verifies_nothing() -> None:
    context = reading_context()
    assert context.verify_mode is ssl.CERT_NONE and context.check_hostname is False
