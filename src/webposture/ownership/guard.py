"""The single gate between user input and any network probe.

Every probe takes a :class:`VerifiedTarget`, and :func:`require_verified` is the only
function that issues one. It re-checks the TXT record on every call, so removing the
record revokes access. The CLI, the Claude skill and the MCP server all come through here.
"""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from webposture.i18n import tr
from webposture.ownership.dns_verify import DEFAULT_RESOLVERS, TxtResolver, check_txt
from webposture.ownership.domain import parse_target
from webposture.ownership.store import DomainStore

_SEAL = object()

AddressLookup = Callable[[str], Sequence[str]]


class NotVerifiedError(Exception):
    """Ownership of the domain is not verified. Nothing may be scanned."""

    def __init__(self, domain: str, reason: str) -> None:
        super().__init__(f"{domain}: {reason}")
        self.domain = domain
        self.reason = reason


class VerificationUnavailableError(Exception):
    """Ownership could not be checked right now (for example a DNS lookup failed)."""


class TargetAddressError(Exception):
    """The host resolves to an address that is not on the public internet."""


@dataclass(frozen=True)
class VerifiedTarget:
    """A host that passed ownership verification just now.

    ``addresses`` are the public addresses the host resolved to during the check. Probes
    connect to these, not to a fresh lookup, so a DNS change between check and probe cannot
    redirect a scan to an internal address.
    """

    host: str
    domain: str
    addresses: tuple[str, ...]
    checked_at: datetime
    _seal: object = field(repr=False, compare=False)

    def __post_init__(self) -> None:
        if self._seal is not _SEAL:
            raise TypeError(
                "VerifiedTarget is only issued by webposture.ownership.guard.require_verified()"
            )


def system_lookup(host: str) -> list[str]:
    """Resolve ``host`` with the operating system resolver."""
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise VerificationUnavailableError(
            tr(
                f"{host} 주소를 찾지 못했습니다: {exc}",
                f"Could not find an address for {host}: {exc}",
            )
        ) from exc
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


# IPv6 ranges that carry an IPv4 address inside them. ``is_global`` looks only at the outer
# address, so the inner one is checked as well: 64:ff9b::a00:1 is 10.0.0.1 behind NAT64.
_NAT64_NETWORKS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)
_IPV4_COMPATIBLE = ipaddress.ip_network("::/96")


def is_public_address(address: str) -> bool:
    """True for globally routable unicast addresses.

    Private, loopback, link-local, multicast and unspecified addresses are refused, and so
    are IPv6 forms that wrap one of them (IPv4-mapped, IPv4-compatible, NAT64).
    """
    ip = ipaddress.ip_address(address)
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            ip = ip.ipv4_mapped
        elif ip in _IPV4_COMPATIBLE:
            return False
        elif any(ip in network for network in _NAT64_NETWORKS):
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip.is_global and not ip.is_multicast


def require_verified(
    raw_host: str,
    *,
    store: DomainStore,
    resolvers: Sequence[TxtResolver] = DEFAULT_RESOLVERS,
    lookup: AddressLookup = system_lookup,
    now: datetime | None = None,
) -> VerifiedTarget:
    """Return a :class:`VerifiedTarget` for ``raw_host`` or raise.

    Raises:
        InvalidDomainError: the input is not a verifiable host name.
        NotVerifiedError: the domain was never verified, or its TXT record is gone.
        VerificationUnavailableError: DNS could not be asked, so nothing is known.
        TargetAddressError: the host points at a non-public address.
    """
    target = parse_target(raw_host)

    record = store.get(target.domain)
    if record is None or not record.verified:
        raise NotVerifiedError(
            target.domain,
            tr(
                "소유 인증을 하지 않은 도메인입니다.",
                "Ownership verification has not been completed for this domain.",
            ),
        )

    check = check_txt(target.domain, record.token, resolvers=resolvers)
    if check.mismatch:
        raise NotVerifiedError(
            target.domain,
            tr(
                f"TXT 레코드({check.record})가 더 이상 확인되지 않습니다.",
                f"The TXT record ({check.record}) can no longer be confirmed.",
            ),
        )
    if not check.ok:
        raise VerificationUnavailableError(
            tr(
                f"{target.domain}의 TXT 레코드를 지금 확인할 수 없습니다. "
                "잠시 뒤에 다시 시도하십시오.",
                f"The TXT record of {target.domain} cannot be checked right now. "
                "Try again shortly.",
            )
        )

    addresses = tuple(lookup(target.host))
    if not addresses:
        raise VerificationUnavailableError(
            tr(
                f"{target.host} 주소를 찾지 못했습니다.",
                f"Could not find an address for {target.host}.",
            )
        )
    for address in addresses:
        if not is_public_address(address):
            raise TargetAddressError(
                tr(
                    f"{target.host}이(가) 공개 주소가 아닌 {address}을(를) 가리킵니다. "
                    "사설, 루프백, 링크 로컬 주소는 점검하지 않습니다.",
                    f"{target.host} points to {address}, which is not a public address. "
                    "Private, loopback and link-local addresses are not scanned.",
                )
            )

    return VerifiedTarget(
        host=target.host,
        domain=target.domain,
        addresses=addresses,
        checked_at=now if now is not None else datetime.now(UTC),
        _seal=_SEAL,
    )
