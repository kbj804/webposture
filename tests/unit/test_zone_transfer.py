"""The zone transfer probe and the check DNS-04, driven by in-memory name servers."""

from __future__ import annotations

import socket
import socketserver
import threading
from collections.abc import Callable, Iterator

import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import httpx
import pytest
from conftest import (
    FakeRecordResolver,
    StaticProbe,
    dns_reply,
    good_cert,
    good_dns,
    good_hello,
    verified_target,
)

from webposture.checks import dns as checks
from webposture.checks import load_checks
from webposture.models import Status
from webposture.ownership.dns_verify import DOH_RESOLVERS
from webposture.ownership.guard import VerifiedTarget
from webposture.ownership.store import DomainStore
from webposture.probes import run_probe
from webposture.probes.http import HttpProbe
from webposture.probes.limits import RequestBudget
from webposture.probes.zone_transfer import (
    MAX_NAME_SERVERS,
    NO_ANSWER,
    NOT_ASKED,
    PORT,
    REFUSED,
    TRANSFERRED,
    UNCLEAR,
    NameServerResult,
    Stream,
    ZoneTransferObservation,
    ZoneTransferProbe,
    axfr_question,
    open_tcp,
)
from webposture.report.html import kisa_rows, render_html
from webposture.report.render import render_markdown
from webposture.scan import ZONE_TRANSFER_CHECK, ProbeSet, run_scan

HOST = "www.example.co.kr"
DOMAIN = "example.co.kr"
NS1 = ("ns1.example.net", "93.184.216.1")
NS2 = ("ns2.example.net", "93.184.216.2")

Answer = Callable[[bytes], bytes]


def message(message_id: bytes, rcode: int = 0, records: int = 0, body: bytes = b"") -> bytes:
    """One DNS answer as a name server sends it over TCP: length, header, body."""
    flags = (0x8400 | rcode).to_bytes(2, "big")
    header = message_id + flags + b"\x00\x01" + records.to_bytes(2, "big") + b"\x00\x00\x00\x00"
    return (len(header) + len(body)).to_bytes(2, "big") + header + body


def refuses(message_id: bytes) -> bytes:
    return message(message_id, rcode=5)


def transfers(message_id: bytes) -> bytes:
    return message(message_id, records=3, body=b"zone data that must not be read" * 4)


def says_nothing(_message_id: bytes) -> bytes:
    return b""


class FakeStream:
    """A connection to a name server that answers with ``answer`` once it has the question."""

    def __init__(self, answer: Answer | Exception):
        self.answer = answer
        self.sent = b""
        self.waiting = b""
        self.closed = False

    def sendall(self, data: bytes, /) -> None:
        self.sent += data
        if not isinstance(self.answer, Exception):
            self.waiting = self.answer(data[2:4])

    def recv(self, size: int, /) -> bytes:
        if isinstance(self.answer, Exception):
            raise self.answer
        chunk, self.waiting = self.waiting[:size], self.waiting[size:]
        return chunk

    def close(self) -> None:
        self.closed = True


class FakeNetwork:
    """Name servers by address. An address without an entry cannot be connected to."""

    def __init__(self, servers: dict[str, Answer | Exception]):
        self.servers = servers
        self.calls: list[tuple[str, int, float]] = []
        self.streams: dict[str, FakeStream] = {}

    def connect(self, address: str, port: int, timeout: float) -> Stream:
        self.calls.append((address, port, timeout))
        if address not in self.servers:
            raise TimeoutError("timed out")
        self.streams[address] = FakeStream(self.servers[address])
        return self.streams[address]


def resolver(*servers: tuple[str, str], name: str = "Cloudflare") -> FakeRecordResolver:
    """A public resolver that knows the name servers of the domain and their addresses."""
    zone = {(DOMAIN, "NS"): dns_reply(*((DOMAIN, "NS", f"{ns}.") for ns, _ in servers))}
    for ns, address in servers:
        rdtype = "AAAA" if ":" in address else "A"
        zone[(ns, rdtype)] = dns_reply((ns, rdtype, address))
    return FakeRecordResolver(name, zone)


def probe(
    network: FakeNetwork, *resolvers: FakeRecordResolver, budget: RequestBudget | None = None
) -> ZoneTransferProbe:
    return ZoneTransferProbe(
        budget=budget or RequestBudget(sleep=lambda _s: None),
        resolvers=resolvers,
        connect=network.connect,
    )


def observe(store: DomainStore, tested: ZoneTransferProbe) -> ZoneTransferObservation:
    result = run_probe(tested, verified_target(store, HOST))
    return ZoneTransferObservation.from_observation(result)


def outcomes(observed: ZoneTransferObservation) -> list[str]:
    return [result.outcome for result in observed.results]


def observation(
    *results: tuple[str, str | None], name_servers: int | None = None
) -> ZoneTransferObservation:
    """An observation with one name server per ``(outcome, response code)``."""
    servers = [
        NameServerResult(
            name=f"ns{number}.example.net",
            address=f"93.184.216.{number}",
            outcome=outcome,
            rcode=rcode,
        )
        for number, (outcome, rcode) in enumerate(results, start=1)
    ]
    return ZoneTransferObservation(
        domain=DOMAIN,
        resolver="Cloudflare",
        name_servers=len(servers) if name_servers is None else name_servers,
        results=servers,
    )


# --- the question ------------------------------------------------------------------------


def test_the_question_is_a_plain_axfr_question_for_the_domain() -> None:
    wire = axfr_question(DOMAIN, 0x1234)
    assert int.from_bytes(wire[:2], "big") == len(wire) - 2
    question = dns.message.from_wire(wire[2:])
    assert question.id == 0x1234
    assert question.flags == 0
    assert [(str(q.name), q.rdtype) for q in question.question] == [
        (f"{DOMAIN}.", dns.rdatatype.AXFR)
    ]
    assert not question.answer and not question.authority and not question.additional


# --- the probe ---------------------------------------------------------------------------


def test_the_probe_asks_each_name_server_once_for_the_verified_domain(store: DomainStore) -> None:
    network = FakeNetwork({NS1[1]: refuses, NS2[1]: refuses})
    public = resolver(NS1, NS2)
    budget = RequestBudget(sleep=lambda _s: None)
    observed = observe(store, probe(network, public, budget=budget))

    # The zone asked for is the registrable domain that was verified, not the host name.
    assert ("example.co.kr", "NS", False) in public.queries
    assert network.calls == [(NS1[1], PORT, 5.0), (NS2[1], PORT, 5.0)]
    for stream in network.streams.values():
        question = dns.message.from_wire(stream.sent[2:])
        assert str(question.question[0].name) == f"{DOMAIN}."
        assert stream.closed
    assert outcomes(observed) == [REFUSED, REFUSED]
    assert [result.rcode for result in observed.results] == ["REFUSED", "REFUSED"]
    assert budget.used == 2
    assert [(r.method, r.url, r.address, r.result) for r in observed.requests] == [
        ("AXFR", f"dns://{NS1[0]}/{DOMAIN}", NS1[1], "REFUSED"),
        ("AXFR", f"dns://{NS2[0]}/{DOMAIN}", NS2[1], "REFUSED"),
    ]
    assert checks.check_zone_transfer(observed).status is Status.PASS


def test_an_open_name_server_is_found_without_reading_the_zone(store: DomainStore) -> None:
    network = FakeNetwork({NS1[1]: refuses, NS2[1]: transfers})
    observed = observe(store, probe(network, resolver(NS1, NS2)))
    assert outcomes(observed) == [REFUSED, TRANSFERRED]
    stream = network.streams[NS2[1]]
    # Only the length and the 12-byte header were taken off the connection.
    assert stream.waiting == b"zone data that must not be read" * 4
    assert stream.closed
    assert "zone data" not in observed.model_dump_json()

    finding = checks.check_zone_transfer(observed)
    assert finding.status is Status.FAIL
    assert "`ns2.example.net`" in finding.summary
    assert "확인한 네임서버 2개 가운데 1개가 전송을 허용했습니다." in finding.summary
    assert "zone data" not in finding.model_dump_json()


def _encoded_by_dnspython(question: bytes, *, refuse: bool) -> bytes:
    """An answer to ``question`` as a DNS library encodes it, not as this test file does."""
    response = dns.message.make_response(dns.message.from_wire(question))
    if refuse:
        response.set_rcode(dns.rcode.REFUSED)
    else:
        zone = f"{DOMAIN}."
        soa = "ns1.example.net. hostmaster.example.net. 2026122301 7200 3600 1209600 3600"
        response.answer = [
            dns.rrset.from_text(zone, 3600, "IN", "SOA", soa),
            dns.rrset.from_text(zone, 3600, "IN", "NS", "ns1.example.net.", "ns2.example.net."),
            dns.rrset.from_text(f"admin.{zone}", 300, "IN", "A", "192.0.2.10"),
            dns.rrset.from_text(zone, 3600, "IN", "SOA", soa),
        ]
    wire = response.to_wire()
    return len(wire).to_bytes(2, "big") + wire


class _LibraryStream(FakeStream):
    """A name server whose answers are built by dnspython from the question it received."""

    def __init__(self, *, refuse: bool):
        super().__init__(says_nothing)
        self.refuse = refuse

    def sendall(self, data: bytes, /) -> None:
        self.sent += data
        self.waiting = _encoded_by_dnspython(data[2:], refuse=self.refuse)


def test_answers_encoded_by_a_dns_library_are_read_the_same_way(store: DomainStore) -> None:
    streams = {NS1[1]: _LibraryStream(refuse=True), NS2[1]: _LibraryStream(refuse=False)}
    tested = ZoneTransferProbe(
        budget=RequestBudget(sleep=lambda _s: None),
        resolvers=[resolver(NS1, NS2)],
        connect=lambda address, _port, _timeout: streams[address],
    )
    observed = observe(store, tested)
    assert outcomes(observed) == [REFUSED, TRANSFERRED]
    assert [result.rcode for result in observed.results] == ["REFUSED", "NOERROR"]
    # Five records in the answer section: the opening SOA, two NS, one A, the closing SOA.
    assert observed.results[1].records == 5
    assert "admin" not in observed.model_dump_json()


def test_a_transfer_that_sends_one_record_per_message_is_recognised(store: DomainStore) -> None:
    def one_by_one(message_id: bytes) -> bytes:
        return message(message_id, records=1, body=b"soa") + message(message_id, records=1)

    def soa_only(message_id: bytes) -> bytes:
        return message(message_id, records=1, body=b"soa")

    network = FakeNetwork({NS1[1]: one_by_one, NS2[1]: soa_only})
    observed = observe(store, probe(network, resolver(NS1, NS2)))
    assert outcomes(observed) == [TRANSFERRED, UNCLEAR]


@pytest.mark.parametrize(
    ("answer", "outcome"),
    [
        (says_nothing, REFUSED),  # the server closed the connection
        (lambda message_id: message(message_id), REFUSED),  # NOERROR without records
        (lambda message_id: message(message_id, rcode=9), REFUSED),  # NOTAUTH
        (ConnectionResetError(), REFUSED),
        (TimeoutError("timed out"), NO_ANSWER),
        (lambda _message_id: message(b"\xff\xff", records=5), UNCLEAR),  # another id
        (lambda _message_id: b"\x00\x04abcd", UNCLEAR),  # too short to be an answer
    ],
)
def test_what_counts_as_a_refusal(
    store: DomainStore, answer: Answer | Exception, outcome: str
) -> None:
    network = FakeNetwork({NS1[1]: answer})
    observed = observe(store, probe(network, resolver(NS1)))
    assert outcomes(observed) == [outcome]
    assert network.streams[NS1[1]].closed


def test_a_name_server_that_cannot_be_reached_is_not_called_safe(store: DomainStore) -> None:
    network = FakeNetwork({NS1[1]: refuses})  # ns2 does not accept the connection
    observed = observe(store, probe(network, resolver(NS1, NS2)))
    assert outcomes(observed) == [REFUSED, NO_ANSWER]
    assert observed.requests[1].error == "timed out"
    finding = checks.check_zone_transfer(observed)
    assert finding.status is Status.UNKNOWN
    assert "`ns2.example.net`" in finding.summary
    assert "전송을 허용한 네임서버는 발견되지 않았습니다." in finding.summary
    assert "차단되어 있을 수" not in finding.summary

    nothing = observe(store, probe(FakeNetwork({}), resolver(NS1, NS2)))
    blocked = checks.check_zone_transfer(nothing)
    assert blocked.status is Status.UNKNOWN
    assert "TCP 53번 포트로 나가는 연결이 차단되어 있을 수 있습니다." in blocked.summary


@pytest.mark.parametrize(
    "address", ["10.0.0.53", "127.0.0.1", "169.254.1.1", "192.168.0.1", "::1", "fd00::53"]
)
def test_a_name_server_at_a_private_address_is_never_contacted(
    store: DomainStore, address: str
) -> None:
    network = FakeNetwork({address: transfers})
    observed = observe(store, probe(network, resolver(("ns.internal.example", address))))
    assert network.calls == []
    assert outcomes(observed) == [NOT_ASKED]
    assert observed.results[0].error == "not a public address"
    assert observed.requests == []
    assert checks.check_zone_transfer(observed).status is Status.UNKNOWN


def test_two_names_for_one_address_are_asked_once(store: DomainStore) -> None:
    network = FakeNetwork({NS1[1]: refuses})
    observed = observe(store, probe(network, resolver(NS1, ("ns9.example.org", NS1[1]))))
    assert len(network.calls) == 1
    assert outcomes(observed) == [REFUSED, REFUSED]
    assert len(observed.requests) == 1


def test_at_most_eight_name_servers_are_asked(store: DomainStore) -> None:
    servers = [(f"ns{number:02d}.example.net", f"93.184.216.{number}") for number in range(1, 11)]
    network = FakeNetwork({address: refuses for _, address in servers})
    observed = observe(store, probe(network, resolver(*servers)))
    assert len(network.calls) == MAX_NAME_SERVERS == 8
    assert observed.name_servers == 10
    finding = checks.check_zone_transfer(observed)
    assert finding.status is Status.UNKNOWN
    assert "네임서버 10개 가운데 8개에만 요청했습니다" in finding.summary


def test_the_requests_count_against_the_budget_of_the_scan(store: DomainStore) -> None:
    network = FakeNetwork({NS1[1]: refuses, NS2[1]: refuses})
    budget = RequestBudget(max_requests=1, sleep=lambda _s: None)
    observed = observe(store, probe(network, resolver(NS1, NS2), budget=budget))
    assert len(network.calls) == 1
    assert outcomes(observed) == [REFUSED, NOT_ASKED]
    assert checks.check_zone_transfer(observed).status is Status.UNKNOWN


def test_the_second_resolver_is_asked_when_the_first_gives_no_name_servers(
    store: DomainStore,
) -> None:
    network = FakeNetwork({NS1[1]: refuses})
    down = FakeRecordResolver("Cloudflare", fail=True)
    observed = observe(store, probe(network, down, resolver(NS1, name="Google")))
    assert observed.resolver == "Google"
    assert outcomes(observed) == [REFUSED]

    neither = observe(store, probe(network, down, FakeRecordResolver("Google")))
    assert neither.results == []
    assert neither.lookup_error == "Cloudflare: timeout; Google: NOERROR, no NS record"
    finding = checks.check_zone_transfer(neither)
    assert finding.status is Status.UNKNOWN
    assert "네임서버 목록을 조회하지 못해" in finding.summary


def test_a_name_that_is_not_a_host_name_is_dropped(store: DomainStore) -> None:
    public = FakeRecordResolver(
        "Cloudflare",
        {
            (DOMAIN, "NS"): dns_reply(
                (DOMAIN, "NS", "ns1.example.net."), (DOMAIN, "NS", "bad name!.")
            ),
            ("ns1.example.net", "A"): dns_reply(("ns1.example.net", "A", NS1[1])),
        },
    )
    observed = observe(store, probe(FakeNetwork({NS1[1]: refuses}), public))
    assert [result.name for result in observed.results] == ["ns1.example.net"]


def test_an_ipv6_only_name_server_is_asked_at_its_ipv6_address(store: DomainStore) -> None:
    address = "2001:db8::53"  # documentation range: not a public address
    public = "2606:4700:4700::1111"
    blocked = observe(store, probe(FakeNetwork({}), resolver(("ns.example.net", address))))
    assert outcomes(blocked) == [NOT_ASKED]
    network = FakeNetwork({public: refuses})
    observed = observe(store, probe(network, resolver(("ns.example.net", public))))
    assert network.calls == [(public, PORT, 5.0)]
    assert outcomes(observed) == [REFUSED]


def test_the_probe_does_not_run_without_a_verified_target() -> None:
    tested = probe(FakeNetwork({}), resolver(NS1))
    with pytest.raises(TypeError):
        run_probe(tested, "example.co.kr")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        VerifiedTarget(  # type: ignore[call-arg]
            host=HOST, domain=DOMAIN, addresses=("93.184.216.34",), checked_at=None, _seal=None
        )


def test_the_default_probe_uses_the_fixed_resolvers_and_a_direct_connection() -> None:
    default = ZoneTransferProbe()
    assert default.resolvers is DOH_RESOLVERS
    assert default.connect is open_tcp
    assert default.timeout == 5.0


# --- a name server on a real socket ------------------------------------------------------


class _NameServer(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        connection: socket.socket = self.request
        length = int.from_bytes(connection.recv(2), "big")
        question = connection.recv(length)
        connection.sendall(self.server.answer(question[:2]))  # type: ignore[attr-defined]


@pytest.fixture
def name_server() -> Iterator[Callable[[Answer], int]]:
    """Start a TCP server on loopback that answers one way. Returns its port."""
    servers: list[socketserver.TCPServer] = []

    def start(answer: Answer) -> int:
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _NameServer)
        server.daemon_threads = True
        server.answer = answer  # type: ignore[attr-defined]
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return int(server.server_address[1])

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def test_the_probe_reads_a_real_tcp_connection(
    store: DomainStore, name_server: Callable[[Answer], int]
) -> None:
    ports = {NS1[1]: name_server(refuses), NS2[1]: name_server(transfers)}

    def connect(address: str, port: int, timeout: float) -> Stream:
        assert port == PORT
        return open_tcp("127.0.0.1", ports[address], timeout)

    tested = ZoneTransferProbe(
        budget=RequestBudget(sleep=lambda _s: None), resolvers=[resolver(NS1, NS2)], connect=connect
    )
    observed = observe(store, tested)
    assert outcomes(observed) == [REFUSED, TRANSFERRED]
    assert [result.records for result in observed.results] == [0, 3]


# --- the check ---------------------------------------------------------------------------


def test_the_check_names_how_each_name_server_refused() -> None:
    finding = checks.check_zone_transfer(observation((REFUSED, "REFUSED"), (REFUSED, None)))
    assert finding.status is Status.PASS
    assert finding.summary == (
        "`example.co.kr`의 네임서버 2개가 모두 영역 전송 요청을 거부했습니다: "
        "`ns1.example.net` (REFUSED), `ns2.example.net` (연결 종료)."
    )
    assert finding.observed["name_servers"] == 2
    assert finding.observed["asked"][0] == {
        "name": "ns1.example.net",
        "address": "93.184.216.1",
        "outcome": "refused",
        "rcode": "REFUSED",
    }


def test_one_open_name_server_fails_the_check_whatever_the_others_did() -> None:
    finding = checks.check_zone_transfer(
        observation((NO_ANSWER, None), (TRANSFERRED, "NOERROR"), (UNCLEAR, "NOERROR"))
    )
    assert finding.status is Status.FAIL
    assert finding.severity.value == "medium"
    assert finding.kisa_web == ["U-50", "W-25"]
    assert finding.isms_p == ["2.10.3"]


def test_an_unclear_answer_is_not_a_verdict() -> None:
    finding = checks.check_zone_transfer(observation((REFUSED, "REFUSED"), (UNCLEAR, "NOERROR")))
    assert finding.status is Status.UNKNOWN
    assert "응답으로 전송 여부를 가릴 수 없었습니다" in finding.summary


def test_the_check_has_english_summaries(english: None) -> None:
    passed = checks.check_zone_transfer(observation((REFUSED, "REFUSED"), (REFUSED, None)))
    assert passed.summary == (
        "All 2 name servers of `example.co.kr` refused the zone transfer request: "
        "`ns1.example.net` (REFUSED), `ns2.example.net` (closed the connection)."
    )
    failed = checks.check_zone_transfer(observation((TRANSFERRED, "NOERROR")))
    assert "started to send the records of the `example.co.kr` zone" in failed.summary
    unknown = checks.check_zone_transfer(observation((NO_ANSWER, None)))
    assert "may block outbound connections to TCP port 53" in unknown.summary
    limited = checks.check_zone_transfer(observation(*[(REFUSED, "REFUSED")] * 8, name_servers=9))
    assert "only 8 of the 9 name servers were asked" in limited.summary


def test_the_check_is_part_of_the_dns_family_and_maps_to_the_guide() -> None:
    spec = load_checks()[ZONE_TRANSFER_CHECK]
    assert ZONE_TRANSFER_CHECK == "DNS-04"
    assert spec.kisa_web == ["U-50", "W-25"]
    assert spec.remediation == "dns_zone_transfer"
    order = list(load_checks())
    assert order[order.index("DNS-04") - 1] == "DNS-03"
    assert order[order.index("DNS-04") + 1] == "EXP-01"


# --- the scan ----------------------------------------------------------------------------


def _site(_request: httpx.Request) -> httpx.Response:
    return httpx.Response(200, headers={"content-type": "text/html"})


def _probes(
    zone_transfer: ZoneTransferProbe | StaticProbe | None, budget: RequestBudget
) -> ProbeSet:
    return ProbeSet(
        http=HttpProbe(budget=budget, transport=httpx.MockTransport(_site)),
        tls_hello=StaticProbe("tls_hello", good_hello()),
        tls_cert=StaticProbe("tls_cert", good_cert()),
        dns=StaticProbe("dns", good_dns(HOST, DOMAIN)),
        zone_transfer=zone_transfer,
    )


def test_a_scan_does_not_ask_the_name_servers_unless_asked_to(store: DomainStore) -> None:
    network = FakeNetwork({NS1[1]: transfers})
    budget = RequestBudget(sleep=lambda _s: None)
    seen: list[str] = []
    report = run_scan(
        verified_target(store, HOST),
        probes=_probes(probe(network, resolver(NS1), budget=budget), budget),
        on_probe=seen.append,
    )
    assert "zone_transfer" not in seen
    assert network.calls == []
    assert "DNS-04" not in [finding.id for finding in report.findings]
    skipped = {item.id: item.reason for item in report.skipped}
    assert "`--exposure`" in skipped["DNS-04"]
    assert "네임서버마다 영역 전송을 한 번 요청" in skipped["DNS-04"]
    assert all(request.method != "AXFR" for request in report.requests)


def test_a_scan_with_the_option_asks_the_name_servers(store: DomainStore) -> None:
    network = FakeNetwork({NS1[1]: refuses, NS2[1]: transfers})
    budget = RequestBudget(sleep=lambda _s: None)
    seen: list[str] = []
    report = run_scan(
        verified_target(store, HOST),
        probes=_probes(probe(network, resolver(NS1, NS2), budget=budget), budget),
        on_probe=seen.append,
        exposure_checks=True,
    )
    assert seen == ["http", "tls_hello", "tls_cert", "dns", "zone_transfer"]
    by_id = {finding.id: finding for finding in report.findings}
    assert by_id["DNS-04"].status is Status.FAIL
    # Findings keep the order of checks.yaml.
    assert [finding.id for finding in report.findings][-4:] == [
        "DNS-01",
        "DNS-02",
        "DNS-03",
        "DNS-04",
    ]
    assert [request.method for request in report.requests][-2:] == ["AXFR", "AXFR"]
    # The connections to the name servers come out of the budget of the scan.
    sent = [request for request in report.requests if request.method in ("GET", "AXFR")]
    assert budget.used == len(sent)
    assert "DNS-04" not in [item.id for item in report.skipped]


def test_a_probe_set_without_the_probe_lists_the_check_as_not_run(store: DomainStore) -> None:
    budget = RequestBudget(sleep=lambda _s: None)
    report = run_scan(
        verified_target(store, HOST), probes=_probes(None, budget), exposure_checks=True
    )
    skipped = {item.id: item.reason for item in report.skipped}
    assert skipped["DNS-04"] == "이 실행에서는 네임서버에 영역 전송을 요청하지 않았습니다."


def test_reports_say_what_was_sent_to_the_name_servers(store: DomainStore) -> None:
    budget = RequestBudget(sleep=lambda _s: None)
    network = FakeNetwork({NS1[1]: refuses, NS2[1]: transfers})
    report = run_scan(
        verified_target(store, HOST),
        probes=_probes(probe(network, resolver(NS1, NS2), budget=budget), budget),
        exposure_checks=True,
    )
    markdown = render_markdown(report)
    assert "| DNS-04 | DNS 영역 전송 제한 | 취약 | 중 |" in markdown
    assert "| U-50, W-25 | 2.10.3 |" in markdown
    assert "AXFR `dns://ns2.example.net/example.co.kr` | `93.184.216.2` | NOERROR |" in markdown
    assert "영역 전송 요청(AXFR)은 도메인의 네임서버에 보냈으며" in markdown
    assert "영역의 레코드는 읽거나 저장하지 않았습니다." in markdown
    assert "U-50(Unix 서버)과 W-25(Windows 서버)에 대응시켰습니다." in markdown
    assert "allow-transfer" in markdown

    html = render_html(report)
    assert "영역 전송 요청 2회를 보냈으며" in html
    assert "HTTP GET 요청 3회" in html
    rows = {row.code: row for row in kisa_rows(report)}
    assert rows["U-50"].area == "Unix 서버"
    assert rows["W-25"].area == "Windows 서버"
    assert (rows["U-50"].page, rows["W-25"].page) == (121, 214)
    assert rows["U-50"].verdict.code == "fail"
    assert [finding.id for finding in rows["U-50"].direct] == ["DNS-04"]

    without = run_scan(verified_target(store, HOST), probes=_probes(None, budget))
    plain = render_markdown(without)
    assert "영역 전송 허용 여부(DNS-04)는 요청한 경우에만 확인하며(scan --exposure)" in plain
    assert "AXFR" not in plain
    assert "U-50" not in {row.code for row in kisa_rows(without)}
    assert "영역 전송 요청" not in render_html(without).split('id="appendix"')[0].split("DNS-04")[0]
