from __future__ import annotations

import ipaddress
import os
import socket
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from webposture.i18n import ENV_VAR, set_language
from webposture.models import Observation, RequestRecord
from webposture.ownership.dns_verify import DnsLookupError, DnsRecord, DnsReply
from webposture.ownership.domain import parse_target
from webposture.ownership.guard import VerifiedTarget, require_verified
from webposture.ownership.store import HOME_ENV, DomainStore
from webposture.ownership.token import record_value
from webposture.probes.dns import (
    CaaRecord,
    DnskeyRecord,
    DnsObservation,
    DsRecord,
    ResolverView,
)
from webposture.probes.http import HttpExchange, HttpObservation
from webposture.probes.tls_cert import CertObservation, ChainCertificate
from webposture.probes.tls_hello import TlsHelloObservation
from webposture.probes.tls_wire import INVENTORY_GROUPS
from webposture.probes.zone_transfer import NameServerResult, ZoneTransferObservation

NOW = datetime(2027, 1, 4, 1, 30, tzinfo=UTC)

# Help text is built when webposture.cli is imported, so the language has to be fixed
# before any test module imports it. Tests that want English ask for it explicitly.
os.environ[ENV_VAR] = "ko"


class FakeResolver:
    """In-memory TXT resolver so no test touches the network."""

    def __init__(
        self, name: str, records: dict[str, list[str]] | None = None, *, fail: bool = False
    ):
        self.name = name
        self.records = records or {}
        self.fail = fail
        self.queries: list[str] = []

    def txt(self, name: str) -> list[str]:
        self.queries.append(name)
        if self.fail:
            raise DnsLookupError(f"{self.name}: timeout")
        return self.records.get(name, [])


def dns_reply(
    *records: tuple[str, str, str], authenticated: bool = False, rcode: str = "NOERROR"
) -> DnsReply:
    """A resolver's reply. Each record is ``(owner, type, data in presentation format)``."""
    return DnsReply(
        rcode=rcode,
        authenticated=authenticated,
        records=tuple(DnsRecord(*record) for record in records),
    )


class FakeRecordResolver:
    """In-memory resolver for the DNS probe. A question without an entry has no records.

    ``zone`` maps ``(name, type)`` to a reply or to an exception to raise. An entry under
    ``(name, type, "cd")`` answers the same question asked with checking disabled.
    """

    def __init__(
        self,
        name: str,
        zone: dict[tuple[str, ...], DnsReply | Exception] | None = None,
        *,
        fail: bool = False,
    ):
        self.name = name
        self.zone = zone or {}
        self.fail = fail
        self.queries: list[tuple[str, str, bool]] = []

    def query(self, name: str, rdtype: str, *, checking_disabled: bool = False) -> DnsReply:
        self.queries.append((name, rdtype, checking_disabled))
        if self.fail:
            raise DnsLookupError(f"{self.name}: timeout")
        answer = self.zone.get((name, rdtype, "cd")) if checking_disabled else None
        if answer is None:
            answer = self.zone.get((name, rdtype), dns_reply())
        if isinstance(answer, Exception):
            raise answer
        return answer


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv(HOME_ENV, str(tmp_path))
    yield tmp_path


@pytest.fixture
def store(home: Path) -> DomainStore:
    return DomainStore()


@pytest.fixture(autouse=True)
def _korean_by_default() -> Iterator[None]:
    """Each test starts in Korean, whatever the previous test chose."""
    set_language("ko")
    yield
    set_language(None)


@pytest.fixture
def english() -> Iterator[None]:
    set_language("en")
    yield
    set_language("ko")


@pytest.fixture(autouse=True)
def _no_external_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any test that tries to open a connection to something other than loopback."""
    real_connect = socket.socket.connect

    def guarded(self: socket.socket, address: object) -> None:
        if isinstance(address, tuple) and not ipaddress.ip_address(address[0]).is_loopback:
            raise AssertionError(f"a test tried to connect to {address!r}")
        real_connect(self, address)  # type: ignore[arg-type]

    monkeypatch.setattr(socket.socket, "connect", guarded)


PUBLIC_ADDRESS = "93.184.216.34"


def verified_target(
    store: DomainStore,
    host: str = "example.com",
    addresses: Sequence[str] = (PUBLIC_ADDRESS,),
) -> VerifiedTarget:
    """A real ``VerifiedTarget`` issued by the gate, with in-memory DNS."""
    domain = parse_target(host).domain
    record = store.start(domain, NOW)
    store.mark_verified(domain, NOW)
    records = {f"_webposture.{domain}": [record_value(record.token)]}
    return require_verified(
        host,
        store=store,
        resolvers=[FakeResolver("a", records), FakeResolver("b", records)],
        lookup=lambda _host: list(addresses),
        now=NOW,
    )


def exchange(
    status: int = 200,
    headers: Sequence[tuple[str, str]] = (),
    url: str = "https://example.com/",
) -> HttpExchange:
    return HttpExchange(
        url=url,
        address=PUBLIC_ADDRESS,
        status=status,
        headers=[(name.lower(), value) for name, value in headers],
    )


def page(
    headers: Sequence[tuple[str, str]] = (), status: int = 200, **extra: Any
) -> HttpObservation:
    """Observation whose final HTTPS response carries ``headers``."""
    return HttpObservation(host="example.com", secure=[exchange(status, headers)], **extra)


class StaticProbe:
    """A probe that returns a prepared observation. Still only runs through the gate."""

    def __init__(
        self,
        name: str,
        data: HttpObservation
        | TlsHelloObservation
        | CertObservation
        | DnsObservation
        | ZoneTransferObservation,
    ):
        self.name = name
        self._data = data

    def run(self, target: VerifiedTarget) -> Observation:
        return Observation(probe=self.name, data=self._data.model_dump(mode="json"))


def good_hello(**overrides: Any) -> TlsHelloObservation:
    """A server with TLS 1.2 and 1.3 only and a preferred hybrid group."""
    values: dict[str, Any] = {
        "host": "example.com",
        "address": PUBLIC_ADDRESS,
        "versions": {"TLS 1.3": True, "TLS 1.2": True, "TLS 1.1": False, "TLS 1.0": False},
        "weak_suites": [],
        "rsa_key_exchange": [],
        "retry_works": True,
        "groups": {
            "x25519": True,
            "secp256r1": True,
            "secp384r1": False,
            "X25519MLKEM768": True,
            "SecP256r1MLKEM768": False,
            "SecP384r1MLKEM1024": False,
            **dict.fromkeys(INVENTORY_GROUPS, False),
        },
        "preferred_group": "X25519MLKEM768",
        "preference_offered": ["X25519MLKEM768", "x25519", "secp256r1", "secp384r1"],
        "requests": [
            RequestRecord(
                method="TLS",
                url="example.com:443 ClientHello (TLS 1.3)",
                address=PUBLIC_ADDRESS,
                result="HelloRetryRequest (TLS 1.3, TLS_AES_256_GCM_SHA384, X25519MLKEM768)",
            )
        ],
    }
    values.update(overrides)
    return TlsHelloObservation(**values)


def good_cert(**overrides: Any) -> CertObservation:
    """A trusted 90-day ECDSA certificate."""
    values: dict[str, Any] = {
        "host": "example.com",
        "address": PUBLIC_ADDRESS,
        "verified": True,
        "negotiated_version": "TLSv1.3",
        "subject": "example.com",
        "issuer": "Example CA",
        "names": ["example.com"],
        "not_before": NOW - timedelta(days=10),
        "not_after": NOW + timedelta(days=80),
        "key_type": "ECDSA",
        "key_bits": 256,
        "curve": "secp256r1",
        "signature_algorithm": "ecdsa-with-SHA256",
        "chain": [
            ChainCertificate(
                subject="Example CA", key_type="ECDSA", key_bits=384, curve="secp384r1"
            ),
            ChainCertificate(subject="Example Root", key_type="RSA", key_bits=4096, root=True),
        ],
    }
    values.update(overrides)
    return CertObservation(**values)


def dns_view(resolver: str = "Cloudflare", **overrides: Any) -> ResolverView:
    """One resolver's view of a signed domain with CAA records."""
    values: dict[str, Any] = {
        "resolver": resolver,
        "caa_asked": ["example.com"],
        "caa_found_at": "example.com",
        "caa": [CaaRecord(flags=0, tag="issue", value="ca.example.net")],
        "ds": [DsRecord(key_tag=2371, algorithm=13, digest_type=2)],
        "dnskey": [
            DnskeyRecord(flags=257, algorithm=13),
            DnskeyRecord(flags=256, algorithm=13),
        ],
        "address_type": "A",
        "address_rcode": "NOERROR",
        "address_authenticated": True,
    }
    values.update(overrides)
    return ResolverView(**values)


def good_dns(
    host: str = "example.com", domain: str = "example.com", **overrides: Any
) -> DnsObservation:
    """A signed domain with CAA records, as two resolvers that agree see it."""
    return DnsObservation(
        host=host,
        domain=domain,
        views=[dns_view(name, **overrides) for name in ("Cloudflare", "Google")],
        lookups=8,
    )


def refused_zone_transfer(domain: str = "example.com") -> ZoneTransferObservation:
    """Two name servers that both refuse a zone transfer: the common case."""
    servers = [("ns1.example.net", "93.184.216.1"), ("ns2.example.net", "93.184.216.2")]
    return ZoneTransferObservation(
        domain=domain,
        resolver="Cloudflare",
        name_servers=len(servers),
        results=[
            NameServerResult(name=name, address=address, outcome="refused", rcode="REFUSED")
            for name, address in servers
        ],
        lookups=3,
        requests=[
            RequestRecord(
                method="AXFR", url=f"dns://{name}/{domain}", address=address, result="REFUSED"
            )
            for name, address in servers
        ],
    )


def unsigned_dns(host: str = "example.com", domain: str = "example.com") -> DnsObservation:
    """A domain without CAA records and without DNSSEC: the common case."""
    return good_dns(
        host,
        domain,
        caa_found_at=None,
        caa=[],
        ds=[],
        dnskey=[],
        address_authenticated=False,
    )
