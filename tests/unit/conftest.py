from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from naecheck.ownership.dns_verify import DnsLookupError
from naecheck.ownership.domain import parse_target
from naecheck.ownership.guard import VerifiedTarget, require_verified
from naecheck.ownership.store import HOME_ENV, DomainStore
from naecheck.probes.http import HttpExchange, HttpObservation

NOW = datetime(2027, 1, 4, 1, 30, tzinfo=UTC)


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


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv(HOME_ENV, str(tmp_path))
    yield tmp_path


@pytest.fixture
def store(home: Path) -> DomainStore:
    return DomainStore()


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
    records = {f"_naecheck.{domain}": [f"naecheck-verify={record.token}"]}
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
