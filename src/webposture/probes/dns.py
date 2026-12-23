"""DNS probe: what the public DNS says about certificate issuance and DNSSEC for the host.

The probe sends nothing to the scanned server and nothing to its name servers. Every
question goes, over DNS over HTTPS, to the two public resolvers that ownership
verification already asks on each scan (:data:`webposture.ownership.dns_verify.DOH_RESOLVERS`).
The resolvers are fixed, for the reason given there. Both validate DNSSEC, so their AD
flag says whether an answer was authenticated.

What it asks each resolver, once:

1. ``CAA`` for the host and then for each parent name, up to the top-level domain, until a
   name has CAA records. That is how a certification authority finds the records that
   apply to a name (RFC 8659, section 3).
2. ``DS`` for the registrable domain. A DS record in the parent zone is what makes a zone
   signed as far as a validator is concerned.
3. ``DNSKEY`` for the registrable domain, only when it has a DS record.
4. The address of the host (``A``, or ``AAAA`` for a host with IPv6 addresses only), to
   see whether the answer a visitor gets is authenticated. When the resolver answers
   SERVFAIL, the question is asked once more with checking disabled: an answer then means
   that the records exist and validation is what fails.

At most :data:`MAX_LOOKUPS` questions per resolver. The probe keeps record data that is
public by nature (CAA properties, key tags, algorithm numbers); key material is reduced to
its length.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any, Protocol

import dns.exception
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from pydantic import BaseModel, Field

from webposture.models import Observation
from webposture.ownership.dns_verify import DOH_RESOLVERS, DnsLookupError, DnsReply
from webposture.ownership.guard import VerifiedTarget

MAX_CAA_NAMES = 8
"""Names asked for CAA records at most: the host and its parents."""

MAX_LOOKUPS = MAX_CAA_NAMES + 4
"""Upper bound on the questions one resolver is asked in a scan."""

MAX_RECORDS = 20
"""Records of one type kept from an answer. A real record set is far smaller."""

MAX_VALUE = 200
"""Longest CAA value or alias target kept."""

_RSA_ALGORITHMS = frozenset({1, 5, 7, 8, 10})


class RecordResolver(Protocol):
    """Anything that can answer a DNS question. Tests use in-memory fakes."""

    @property
    def name(self) -> str: ...

    def query(self, name: str, rdtype: str, *, checking_disabled: bool = False) -> DnsReply: ...


class CaaRecord(BaseModel):
    flags: int
    tag: str
    value: str


class DsRecord(BaseModel):
    key_tag: int
    algorithm: int
    digest_type: int


class DnskeyRecord(BaseModel):
    flags: int
    algorithm: int
    key_bits: int | None = None
    """Length of an RSA key. ``None`` for the other algorithms, whose length is fixed."""


class ResolverView(BaseModel):
    """What one resolver answered. Facts only; the verdicts are made in the checks."""

    resolver: str

    caa_asked: list[str] = Field(default_factory=list)
    """The names asked for CAA records, in order."""

    caa_found_at: str | None = None
    """The name whose question was answered with CAA records."""

    caa_alias: str | None = None
    """Set when the records came from another name that ``caa_found_at`` is an alias of."""

    caa: list[CaaRecord] = Field(default_factory=list)
    caa_error: str | None = None

    ds: list[DsRecord] = Field(default_factory=list)
    ds_error: str | None = None

    dnskey: list[DnskeyRecord] = Field(default_factory=list)
    dnskey_error: str | None = None

    address_type: str | None = None
    """``A`` or ``AAAA``: the question asked for the host."""

    address_rcode: str | None = None
    address_authenticated: bool | None = None
    """The AD flag of the address answer. ``None`` when there was no usable answer."""

    address_aliases: list[str] = Field(default_factory=list)
    """Targets of the CNAME records the answer went through."""

    address_bogus: bool = False
    """True when the resolver answered SERVFAIL and, with checking disabled, NOERROR."""

    address_error: str | None = None


class DnsObservation(BaseModel):
    """Everything the DNS probe saw."""

    host: str
    domain: str
    views: list[ResolverView] = Field(default_factory=list)
    lookups: int = 0
    """Questions sent, over all resolvers."""

    @classmethod
    def from_observation(cls, observation: Observation) -> DnsObservation:
        return cls.model_validate(observation.data)


def caa_names(host: str) -> list[str]:
    """The host and its parents down to the top-level domain: the names a CA would ask."""
    labels = host.split(".")
    return [".".join(labels[start:]) for start in range(len(labels))][:MAX_CAA_NAMES]


def rsa_key_bits(key: bytes) -> int | None:
    """Length of the modulus in an RSA DNSKEY (RFC 3110), or ``None`` when it cannot be read."""
    if not key:
        return None
    if key[0] != 0:
        offset = 1 + key[0]
    elif len(key) >= 3:
        offset = 3 + int.from_bytes(key[1:3], "big")
    else:
        return None
    modulus = key[offset:]
    return int.from_bytes(modulus, "big").bit_length() if modulus else None


def _clip(text: str) -> str:
    return text if len(text) <= MAX_VALUE else text[: MAX_VALUE - 1] + "…"


def _rdata(rdtype: str, text: str) -> Any:
    """The record parsed from presentation format, or ``None`` when it does not parse.

    Typed ``Any`` because the fields differ by record type (``flags``, ``key_tag`` ...).
    """
    try:
        return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rdtype), text)
    except (dns.exception.DNSException, ValueError):
        return None


def _of(reply: DnsReply, rdtype: str) -> list[str]:
    return [record.text for record in reply.records if record.rdtype == rdtype][:MAX_RECORDS]


def _aliases(reply: DnsReply) -> list[str]:
    return [_clip(text.rstrip(".").lower()) for text in _of(reply, "CNAME")]


def _refused(resolver: str, reply: DnsReply) -> str | None:
    """An error text for a response code that carries no answer, or ``None``."""
    if reply.rcode in ("NOERROR", "NXDOMAIN"):
        return None
    return f"{resolver}: {reply.rcode}"


@dataclass
class _Asker:
    """One resolver and the count of what it has been asked."""

    resolver: RecordResolver
    asked: int = 0

    def ask(self, name: str, rdtype: str, *, checking_disabled: bool = False) -> DnsReply:
        if self.asked >= MAX_LOOKUPS:
            raise DnsLookupError(f"{self.resolver.name}: lookup limit reached")
        self.asked += 1
        return self.resolver.query(name, rdtype, checking_disabled=checking_disabled)


def _look_up_caa(asker: _Asker, host: str, view: ResolverView) -> None:
    for name in caa_names(host):
        view.caa_asked.append(name)
        try:
            reply = asker.ask(name, "CAA")
        except DnsLookupError as exc:
            view.caa_error = str(exc)
            return
        refused = _refused(view.resolver, reply)
        if refused is not None:
            view.caa_error = refused
            return
        records = []
        for text in _of(reply, "CAA"):
            rdata = _rdata("CAA", text)
            if rdata is None:
                continue
            records.append(
                CaaRecord(
                    flags=int(rdata.flags),
                    tag=rdata.tag.decode("ascii", "replace").lower(),
                    value=_clip(rdata.value.decode("ascii", "replace")),
                )
            )
        if records:
            view.caa_found_at = name
            view.caa = records
            aliases = _aliases(reply)
            view.caa_alias = aliases[-1] if aliases else None
            return


def _look_up_delegation(asker: _Asker, domain: str, view: ResolverView) -> None:
    try:
        reply = asker.ask(domain, "DS")
    except DnsLookupError as exc:
        view.ds_error = str(exc)
        return
    refused = _refused(view.resolver, reply)
    if refused is not None:
        view.ds_error = refused
        return
    for text in _of(reply, "DS"):
        rdata = _rdata("DS", text)
        if rdata is not None:
            view.ds.append(
                DsRecord(
                    key_tag=int(rdata.key_tag),
                    algorithm=int(rdata.algorithm),
                    digest_type=int(rdata.digest_type),
                )
            )
    if not view.ds:
        return

    try:
        reply = asker.ask(domain, "DNSKEY")
    except DnsLookupError as exc:
        view.dnskey_error = str(exc)
        return
    refused = _refused(view.resolver, reply)
    if refused is not None:
        view.dnskey_error = refused
        return
    for text in _of(reply, "DNSKEY"):
        rdata = _rdata("DNSKEY", text)
        if rdata is None:
            continue
        algorithm = int(rdata.algorithm)
        view.dnskey.append(
            DnskeyRecord(
                flags=int(rdata.flags),
                algorithm=algorithm,
                key_bits=rsa_key_bits(rdata.key) if algorithm in _RSA_ALGORITHMS else None,
            )
        )


def _look_up_address(asker: _Asker, host: str, rdtype: str, view: ResolverView) -> None:
    view.address_type = rdtype
    try:
        reply = asker.ask(host, rdtype)
        view.address_rcode = reply.rcode
        if reply.rcode == "SERVFAIL":
            # A validating resolver answers SERVFAIL both when the name servers fail and
            # when validation fails. With checking disabled only the first stays a failure.
            unchecked = asker.ask(host, rdtype, checking_disabled=True)
            if unchecked.rcode == "NOERROR" and _of(unchecked, rdtype):
                view.address_bogus = True
                view.address_authenticated = False
                view.address_aliases = _aliases(unchecked)
                return
    except DnsLookupError as exc:
        view.address_error = str(exc)
        return
    refused = _refused(view.resolver, reply)
    if refused is not None:
        view.address_error = refused
        return
    if not _of(reply, rdtype):
        view.address_error = f"{view.resolver}: no {rdtype} record"
        return
    view.address_authenticated = reply.authenticated
    view.address_aliases = _aliases(reply)


def address_type(addresses: Sequence[str]) -> str:
    """``A`` when the host has an IPv4 address, ``AAAA`` when it has IPv6 addresses only."""
    for address in addresses:
        if ipaddress.ip_address(address).version == 4:
            return "A"
    return "AAAA"


@dataclass
class DnsProbe:
    name = "dns"

    resolvers: Sequence[RecordResolver] = field(default_factory=lambda: DOH_RESOLVERS)
    """Fixed in production code. Only tests pass others."""

    def run(self, target: VerifiedTarget) -> Observation:
        observed = DnsObservation(host=target.host, domain=target.domain)
        rdtype = address_type(target.addresses)
        for resolver in self.resolvers:
            asker = _Asker(resolver)
            view = ResolverView(resolver=resolver.name)
            _look_up_caa(asker, target.host, view)
            _look_up_delegation(asker, target.domain, view)
            _look_up_address(asker, target.host, rdtype, view)
            observed.views.append(view)
            observed.lookups += asker.asked
        return Observation(probe=self.name, data=observed.model_dump(mode="json"))
