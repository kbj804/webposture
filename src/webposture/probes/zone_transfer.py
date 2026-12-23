"""Zone transfer probe: do the name servers of the domain hand the whole zone to anyone?

The probe only runs when the scan is asked for it (``webposture scan --exposure``). Unlike
the other DNS checks it sends a request to the name servers of the domain themselves, and
those are often run by a DNS provider. That is why it is a choice and not the default.

What it sends:

1. To one of the public resolvers of ownership verification: the ``NS`` records of the
   verified domain, and the address of each name server.
2. To each name server, at most :data:`MAX_NAME_SERVERS` of them: one TCP connection to
   port 53 and one ``AXFR`` question for the verified domain. A zone transfer is an
   ordinary DNS question (RFC 5936). A server that is set up properly answers ``REFUSED``.

Rules the probe keeps:

- The only zone it asks for is the domain that passed ownership verification. It never
  asks for a parent zone, another domain or a reverse zone.
- It connects to public addresses only. A name server record that points to a private,
  loopback or link-local address is reported and not contacted.
- One connection and one question per name server, no retry. The connections count
  against the limit the whole scan shares.
- It reads the 12-byte header of the first answer message: the response code and the
  number of records. When that message carries a single record it reads the header of
  the next one as well. The records of the zone are never parsed, stored, printed or put
  in a report, and the connection is closed as soon as the answer is clear, so an open
  zone does not travel through this tool.
"""

from __future__ import annotations

import re
import secrets
import socket
import struct
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Protocol

from pydantic import BaseModel, Field

from webposture.models import Observation, RequestRecord
from webposture.ownership.dns_verify import DOH_RESOLVERS, DnsLookupError
from webposture.ownership.guard import VerifiedTarget, is_public_address
from webposture.probes.dns import RecordResolver
from webposture.probes.limits import RequestBudget, RequestBudgetExceededError

PORT = 53

MAX_NAME_SERVERS = 8
"""Name servers asked at most. A domain with more is reported as not fully checked."""

TIMEOUT = 5.0
"""Seconds one name server gets to accept the connection and to answer."""

MAX_MESSAGES = 2
"""Answer messages whose header is read at most."""

REFUSED = "refused"
"""The server answered with an error code, with no records, or closed the connection."""

TRANSFERRED = "transferred"
"""The server started to send the records of the zone."""

UNCLEAR = "unclear"
"""The server answered, but not in a way that shows either of the two."""

NO_ANSWER = "no_answer"
"""The connection could not be made, or nothing came back in time."""

NOT_ASKED = "not_asked"
"""No request was sent: no public address, or the scan had no connections left."""

_AXFR = 252
_IN = 1
_HEADER = struct.Struct("!HHHHHH")
_LABEL = r"[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?"
_HOST_NAME = re.compile(rf"(?=.{{1,253}}$){_LABEL}(\.{_LABEL})+")
_RCODES = (
    "NOERROR",
    "FORMERR",
    "SERVFAIL",
    "NXDOMAIN",
    "NOTIMP",
    "REFUSED",
    "YXDOMAIN",
    "YXRRSET",
    "NXRRSET",
    "NOTAUTH",
    "NOTZONE",
)


def rcode_text(flags: int) -> str:
    """The response code in the flags of a DNS header, as text."""
    code = flags & 0x000F
    return _RCODES[code] if code < len(_RCODES) else f"RCODE{code}"


class Stream(Protocol):
    """The part of a TCP socket the probe uses. Tests pass in-memory fakes."""

    def sendall(self, data: bytes, /) -> None: ...

    def recv(self, size: int, /) -> bytes: ...

    def close(self) -> None: ...


Connector = Callable[[str, int, float], Stream]


def open_tcp(address: str, port: int, timeout: float) -> Stream:
    """A direct TCP connection. Reads on it time out after ``timeout`` seconds."""
    return socket.create_connection((address, port), timeout=timeout)


class NameServerResult(BaseModel):
    """What one name server did with the request. Facts only."""

    name: str
    address: str | None = None
    outcome: str
    rcode: str | None = None
    """Response code of the first answer message, as text."""

    records: int | None = None
    """Records announced by the headers that were read. Not the size of the zone."""

    error: str | None = None


class ZoneTransferObservation(BaseModel):
    """Everything the zone transfer probe saw."""

    domain: str
    resolver: str | None = None
    """The public resolver that gave the list of name servers."""

    name_servers: int = 0
    """Name servers the domain lists. More than were asked when above the limit."""

    results: list[NameServerResult] = Field(default_factory=list)
    lookup_error: str | None = None
    lookups: int = 0
    requests: list[RequestRecord] = Field(default_factory=list)

    @classmethod
    def from_observation(cls, observation: Observation) -> ZoneTransferObservation:
        return cls.model_validate(observation.data)


def axfr_question(domain: str, message_id: int) -> bytes:
    """A DNS message that asks for a transfer of ``domain``, as sent over TCP."""
    labels = b"".join(
        len(label).to_bytes(1, "big") + label for label in domain.encode("ascii").split(b".")
    )
    header = _HEADER.pack(message_id, 0, 1, 0, 0, 0)
    message = header + labels + b"\x00" + struct.pack("!HH", _AXFR, _IN)
    return len(message).to_bytes(2, "big") + message


class _Closed(Exception):
    """The server closed the connection before a whole header arrived."""


@dataclass
class _Reader:
    stream: Stream
    deadline: float
    clock: Callable[[], float]

    def exactly(self, size: int) -> bytes:
        data = b""
        while len(data) < size:
            if self.clock() > self.deadline:
                raise TimeoutError("timed out")
            chunk = self.stream.recv(size - len(data))
            if not chunk:
                raise _Closed
            data += chunk
        return data

    def skip(self, size: int) -> None:
        """Take ``size`` bytes off the connection without keeping them."""
        left = size
        while left > 0:
            if self.clock() > self.deadline:
                raise TimeoutError("timed out")
            chunk = self.stream.recv(min(left, 4096))
            if not chunk:
                raise _Closed
            left -= len(chunk)

    def header(self) -> tuple[int, int, int, int]:
        """``(id, flags, records, bytes left in the message)`` of the next message."""
        length = int.from_bytes(self.exactly(2), "big")
        if length < _HEADER.size:
            raise ValueError("short message")
        message_id, flags, _, records, _, _ = _HEADER.unpack(self.exactly(_HEADER.size))
        return message_id, flags, records, length - _HEADER.size


def read_answer(reader: _Reader, message_id: int) -> tuple[str, str | None, int | None]:
    """``(outcome, response code, records)`` from the headers of the answer."""
    try:
        answer_id, flags, records, rest = reader.header()
    except _Closed:
        return REFUSED, None, None
    except ValueError:
        return UNCLEAR, None, None
    if answer_id != message_id or not flags & 0x8000:
        return UNCLEAR, None, None
    rcode = rcode_text(flags)
    if rcode != "NOERROR" or records == 0:
        return REFUSED, rcode, records
    if records >= 2:
        return TRANSFERRED, rcode, records
    # One record is the SOA record a transfer opens with. Whether the zone follows shows
    # in the next message.
    try:
        reader.skip(rest)
        next_id, next_flags, more, _ = reader.header()
    except (_Closed, ValueError, OSError):
        return UNCLEAR, rcode, records
    if next_id == message_id and next_flags & 0x8000 and not next_flags & 0x000F and more:
        return TRANSFERRED, rcode, records + more
    return UNCLEAR, rcode, records


def _failure(exc: OSError) -> str:
    if isinstance(exc, TimeoutError):
        return "timed out"
    if isinstance(exc, ConnectionRefusedError):
        return "connection refused"
    if isinstance(exc, ConnectionResetError):
        return "connection reset"
    return type(exc).__name__


@dataclass
class ZoneTransferProbe:
    name = "zone_transfer"

    budget: RequestBudget = field(default_factory=RequestBudget)
    resolvers: Sequence[RecordResolver] = field(default_factory=lambda: DOH_RESOLVERS)
    """Fixed in production code. Only tests pass others."""

    connect: Connector = open_tcp
    timeout: float = TIMEOUT
    clock: Callable[[], float] = time.monotonic

    def run(self, target: VerifiedTarget) -> Observation:
        observed = ZoneTransferObservation(domain=target.domain)
        names = self._name_servers(target.domain, observed)
        asked: dict[str, NameServerResult] = {}
        for name in names[:MAX_NAME_SERVERS]:
            address, error = self._address(name, observed)
            if address is None:
                result = NameServerResult(name=name, outcome=NOT_ASKED, error=error)
            elif address in asked:
                # Two names for one server: the answer is the same, so it is asked once.
                result = asked[address].model_copy(update={"name": name})
            else:
                result = self._ask(name, address, target.domain, observed)
                asked[address] = result
            observed.results.append(result)
        return Observation(probe=self.name, data=observed.model_dump(mode="json"))

    def _name_servers(self, domain: str, observed: ZoneTransferObservation) -> list[str]:
        """The name servers of ``domain``, from the first resolver that lists them."""
        errors: list[str] = []
        for resolver in self.resolvers:
            observed.lookups += 1
            try:
                reply = resolver.query(domain, "NS")
            except DnsLookupError as exc:
                errors.append(str(exc))
                continue
            found = sorted(
                {
                    record.text.rstrip(".").lower()
                    for record in reply.records
                    if record.rdtype == "NS"
                }
            )
            names = [name for name in found if _HOST_NAME.fullmatch(name)]
            if reply.rcode != "NOERROR" or not names:
                errors.append(f"{resolver.name}: {reply.rcode}, no NS record")
                continue
            observed.resolver = resolver.name
            observed.name_servers = len(names)
            return names
        observed.lookup_error = "; ".join(errors) or "no resolver"
        return []

    def _address(
        self, name: str, observed: ZoneTransferObservation
    ) -> tuple[str | None, str | None]:
        """One public address of a name server, or the reason there is none."""
        resolver = next(r for r in self.resolvers if r.name == observed.resolver)
        reason = "no address record"
        for rdtype in ("A", "AAAA"):
            observed.lookups += 1
            try:
                reply = resolver.query(name, rdtype)
            except DnsLookupError as exc:
                reason = str(exc)
                continue
            for record in reply.records:
                if record.rdtype != rdtype:
                    continue
                try:
                    public = is_public_address(record.text)
                except ValueError:
                    continue
                if public:
                    return record.text, None
                reason = "not a public address"
        return None, reason

    def _ask(
        self, name: str, address: str, domain: str, observed: ZoneTransferObservation
    ) -> NameServerResult:
        record = RequestRecord(method="AXFR", url=f"dns://{name}/{domain}", address=address)
        try:
            self.budget.spend()
        except RequestBudgetExceededError as exc:
            return NameServerResult(name=name, address=address, outcome=NOT_ASKED, error=str(exc))
        observed.requests.append(record)
        message_id = secrets.randbelow(0x10000)
        try:
            stream = self.connect(address, PORT, self.timeout)
        except OSError as exc:
            record.error = _failure(exc)
            return NameServerResult(
                name=name, address=address, outcome=NO_ANSWER, error=record.error
            )
        try:
            stream.sendall(axfr_question(domain, message_id))
            reader = _Reader(stream, self.clock() + self.timeout, self.clock)
            outcome, rcode, records = read_answer(reader, message_id)
        except ConnectionResetError:
            # A reset after the question is a refusal: no zone data came back.
            outcome, rcode, records = REFUSED, None, None
        except OSError as exc:
            record.error = _failure(exc)
            return NameServerResult(
                name=name, address=address, outcome=NO_ANSWER, error=record.error
            )
        finally:
            stream.close()
        record.result = rcode or outcome
        return NameServerResult(
            name=name, address=address, outcome=outcome, rcode=rcode, records=records
        )
