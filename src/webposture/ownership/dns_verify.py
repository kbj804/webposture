"""Check the verification TXT record through two public resolvers over DNS over HTTPS.

The resolvers are fixed on purpose. If they could be changed by an option or an
environment variable, a fake resolver would be an easy way around ownership verification.
For the same reason the lookup ignores proxy and CA settings from the environment: it
connects straight to the resolver and trusts only the certifi bundle.

The DNS checks (:mod:`webposture.probes.dns`) ask the same two resolvers, through
:meth:`DohResolver.query`, so a scan talks to no resolver that ownership does not use.
"""

from __future__ import annotations

import hmac
import ssl
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

import certifi
import dns.exception
import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import httpx

from webposture import USER_AGENT
from webposture.ownership.token import record_name, record_value

MIN_RESOLVERS = 2
_DNS_MESSAGE = "application/dns-message"


class DnsLookupError(Exception):
    """The resolver could not be asked, or it answered with an error."""


class TxtResolver(Protocol):
    """Anything that can look up TXT records. Tests use in-memory fakes."""

    @property
    def name(self) -> str: ...

    def txt(self, name: str) -> list[str]: ...


@dataclass(frozen=True)
class DnsRecord:
    """One record from the answer section of a reply, in presentation format."""

    name: str
    """Owner name, lower-case and without the closing dot."""

    rdtype: str
    """Record type as text, such as ``CAA`` or ``CNAME``."""

    text: str
    """The record data as a zone file would show it, such as ``0 issue "ca.example"``."""


@dataclass(frozen=True)
class DnsReply:
    """What a resolver answered to one question."""

    rcode: str
    """Response code as text: ``NOERROR``, ``NXDOMAIN``, ``SERVFAIL`` and so on."""

    authenticated: bool
    """The AD flag: the resolver validated the whole answer with DNSSEC."""

    records: tuple[DnsRecord, ...] = ()
    """Every record of the answer section except signatures, aliases (CNAME) included."""


@dataclass(frozen=True)
class DohResolver:
    """RFC 8484 DNS over HTTPS client."""

    name: str
    endpoint: str
    timeout: float = 5.0
    transport: httpx.BaseTransport | None = None
    """Only for tests. Production code never sets it."""

    def txt(self, name: str) -> list[str]:
        query = dns.message.make_query(name, dns.rdatatype.TXT)
        answer = self._exchange(query)

        rcode = answer.rcode()
        if rcode == dns.rcode.NXDOMAIN:
            return []
        if rcode != dns.rcode.NOERROR:
            raise DnsLookupError(f"{self.name}: {dns.rcode.to_text(rcode)}")

        values: list[str] = []
        for rrset in answer.answer:
            if rrset.rdtype != dns.rdatatype.TXT:
                continue
            for rdata in rrset:
                values.append(b"".join(rdata.strings).decode("utf-8", errors="replace"))
        return values

    def query(self, name: str, rdtype: str, *, checking_disabled: bool = False) -> DnsReply:
        """Ask for ``rdtype`` records of ``name`` and say whether the answer was validated.

        The question asks for DNSSEC data (the DO bit) and for the validation result (the
        AD bit). ``checking_disabled`` sets the CD bit, which tells the resolver to answer
        even when validation fails. A response code other than NOERROR is returned, not
        raised: for the DNS checks a SERVFAIL is a fact to look at.

        Raises:
            DnsLookupError: the resolver could not be reached or its reply was not DNS.
        """
        try:
            query = dns.message.make_query(name, rdtype, want_dnssec=True)
        except (dns.exception.DNSException, ValueError) as exc:
            raise DnsLookupError(f"{self.name}: {exc}") from exc
        query.flags |= dns.flags.AD
        if checking_disabled:
            query.flags |= dns.flags.CD
        answer = self._exchange(query)

        records: list[DnsRecord] = []
        for rrset in answer.answer:
            if rrset.rdtype == dns.rdatatype.RRSIG:
                continue
            owner = rrset.name.to_text(omit_final_dot=True).lower()
            kind = dns.rdatatype.to_text(rrset.rdtype)
            records.extend(DnsRecord(owner, kind, rdata.to_text()) for rdata in rrset)
        return DnsReply(
            rcode=dns.rcode.to_text(answer.rcode()),
            authenticated=bool(answer.flags & dns.flags.AD),
            records=tuple(records),
        )

    def _exchange(self, query: dns.message.Message) -> dns.message.Message:
        """Send one question to the resolver and parse its reply."""
        query.id = 0  # RFC 8484 section 4.1: use ID 0 so HTTP caches can work.
        headers = {
            "content-type": _DNS_MESSAGE,
            "accept": _DNS_MESSAGE,
            "user-agent": USER_AGENT,
        }
        try:
            # trust_env=False: HTTPS_PROXY, SSL_CERT_FILE and friends must not be able to put
            # a stand-in resolver between webposture and the real one.
            with httpx.Client(
                transport=self.transport,
                timeout=self.timeout,
                trust_env=False,
                verify=_tls_context(),
            ) as client:
                response = client.post(self.endpoint, content=query.to_wire(), headers=headers)
                response.raise_for_status()
            return dns.message.from_wire(response.content)
        except (httpx.HTTPError, dns.exception.DNSException) as exc:
            raise DnsLookupError(f"{self.name}: {exc}") from exc


def _tls_context() -> ssl.SSLContext:
    """Verify resolvers against the certifi bundle only, never a CA named by the environment."""
    return ssl.create_default_context(cafile=certifi.where())


DOH_RESOLVERS: tuple[DohResolver, ...] = (
    DohResolver("Cloudflare", "https://cloudflare-dns.com/dns-query"),
    DohResolver("Google", "https://dns.google/dns-query"),
)
"""The two public resolvers webposture asks. Both validate DNSSEC."""

DEFAULT_RESOLVERS: tuple[TxtResolver, ...] = DOH_RESOLVERS


@dataclass(frozen=True)
class ResolverOutcome:
    resolver: str
    matched: bool
    error: str | None = None


@dataclass(frozen=True)
class TxtCheck:
    """What each resolver said about the verification record."""

    record: str
    outcomes: tuple[ResolverOutcome, ...]

    @property
    def ok(self) -> bool:
        """True only when every resolver returned the expected value."""
        return len(self.outcomes) >= MIN_RESOLVERS and all(o.matched for o in self.outcomes)

    @property
    def mismatch(self) -> bool:
        """True when at least one resolver answered and the value was not there."""
        return any(not o.matched and o.error is None for o in self.outcomes)

    @property
    def errored(self) -> bool:
        return any(o.error is not None for o in self.outcomes)


def check_txt(
    domain: str,
    token: str,
    *,
    resolvers: Sequence[TxtResolver] = DEFAULT_RESOLVERS,
) -> TxtCheck:
    """Ask every resolver for ``_webposture.<domain>`` and compare with the expected value."""
    if len(resolvers) < MIN_RESOLVERS:
        raise ValueError(f"ownership needs at least {MIN_RESOLVERS} independent resolvers")

    name = record_name(domain)
    expected = record_value(token).encode()
    outcomes: list[ResolverOutcome] = []
    for resolver in resolvers:
        try:
            values = resolver.txt(name)
        except DnsLookupError as exc:
            outcomes.append(ResolverOutcome(resolver.name, matched=False, error=str(exc)))
            continue
        matched = any(hmac.compare_digest(value.strip().encode(), expected) for value in values)
        outcomes.append(ResolverOutcome(resolver.name, matched=matched))
    return TxtCheck(record=name, outcomes=tuple(outcomes))
