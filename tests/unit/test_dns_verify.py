from pathlib import Path
from typing import Any

import dns.flags
import dns.message
import dns.rcode
import dns.rdatatype
import dns.rrset
import httpx
import pytest
from conftest import FakeResolver

from webposture.ownership.dns_verify import (
    DEFAULT_RESOLVERS,
    DnsLookupError,
    DohResolver,
    check_txt,
)
from webposture.ownership.token import record_value

NAME = "_webposture.example.com"
GOOD = {NAME: [record_value("tok")]}


def test_ok_only_when_every_resolver_matches() -> None:
    result = check_txt(
        "example.com", "tok", resolvers=[FakeResolver("a", GOOD), FakeResolver("b", GOOD)]
    )
    assert result.ok
    assert not result.mismatch
    assert not result.errored


def test_one_resolver_without_record_is_a_mismatch() -> None:
    result = check_txt("example.com", "tok", resolvers=[FakeResolver("a", GOOD), FakeResolver("b")])
    assert not result.ok
    assert result.mismatch


def test_wrong_value_is_a_mismatch() -> None:
    # The raw token in DNS is not accepted either: only its digest is.
    wrong = {NAME: ["webposture-verify=other", "webposture-verify=tok", "v=spf1 -all"]}
    result = check_txt(
        "example.com", "tok", resolvers=[FakeResolver("a", wrong), FakeResolver("b", wrong)]
    )
    assert not result.ok
    assert result.mismatch


def test_lookup_failure_is_not_a_pass() -> None:
    result = check_txt(
        "example.com", "tok", resolvers=[FakeResolver("a", GOOD), FakeResolver("b", fail=True)]
    )
    assert not result.ok
    assert result.errored
    assert not result.mismatch


@pytest.mark.parametrize("count", [0, 1])
def test_fewer_than_two_resolvers_is_refused(count: int) -> None:
    resolvers = [FakeResolver("a", GOOD)][:count]
    with pytest.raises(ValueError, match="at least 2"):
        check_txt("example.com", "tok", resolvers=resolvers)


def test_default_resolvers_are_two_fixed_doh_endpoints() -> None:
    endpoints = [
        resolver.endpoint for resolver in DEFAULT_RESOLVERS if isinstance(resolver, DohResolver)
    ]
    assert endpoints == ["https://cloudflare-dns.com/dns-query", "https://dns.google/dns-query"]


def _doh(handler: httpx.MockTransport) -> DohResolver:
    return DohResolver("test", "https://doh.test/dns-query", transport=handler)


def _answer(
    request: httpx.Request, *txt: str, rcode: dns.rcode.Rcode = dns.rcode.NOERROR
) -> httpx.Response:
    query = dns.message.from_wire(request.content)
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    if txt:
        quoted = [f'"{value}"' for value in txt]
        response.answer.append(
            dns.rrset.from_text_list(query.question[0].name, 60, "IN", "TXT", quoted)
        )
    return httpx.Response(
        200, content=response.to_wire(), headers={"content-type": "application/dns-message"}
    )


def test_doh_resolver_reads_txt_records() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return _answer(request, "webposture-verify=tok", "other")

    values = _doh(httpx.MockTransport(handler)).txt(NAME)

    # DNS does not guarantee record order inside an RRset.
    assert sorted(values) == ["other", "webposture-verify=tok"]
    assert seen[0].method == "POST"
    assert seen[0].headers["content-type"] == "application/dns-message"
    assert seen[0].headers["user-agent"].startswith("webposture/")
    question = dns.message.from_wire(seen[0].content).question[0]
    assert question.name.to_text() == NAME + "."


def test_doh_resolver_nxdomain_means_no_records() -> None:
    transport = httpx.MockTransport(lambda request: _answer(request, rcode=dns.rcode.NXDOMAIN))
    assert _doh(transport).txt(NAME) == []


def test_doh_resolver_servfail_is_an_error() -> None:
    transport = httpx.MockTransport(lambda request: _answer(request, rcode=dns.rcode.SERVFAIL))
    with pytest.raises(DnsLookupError):
        _doh(transport).txt(NAME)


def test_doh_resolver_http_error_is_an_error() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(503))
    with pytest.raises(DnsLookupError):
        _doh(transport).txt(NAME)


def test_doh_resolver_garbage_body_is_an_error() -> None:
    transport = httpx.MockTransport(lambda request: httpx.Response(200, content=b"not dns"))
    with pytest.raises(DnsLookupError):
        _doh(transport).txt(NAME)


def test_doh_ignores_proxy_and_ca_settings_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """A proxy and a CA file named by the environment must not reach the ownership lookup.

    With them honoured, a local proxy with its own CA could answer the TXT query for any
    domain. The lookup is made against a closed local port so nothing leaves the machine.
    """
    bogus_ca = tmp_path / "ca.pem"
    bogus_ca.write_text("not a certificate")
    for name in ("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")
    monkeypatch.setenv("SSL_CERT_FILE", str(bogus_ca))

    created: list[httpx.Client] = []
    real_client = httpx.Client

    def recording_client(*args: Any, **kwargs: Any) -> httpx.Client:
        client = real_client(*args, **kwargs)
        created.append(client)
        return client

    monkeypatch.setattr(httpx, "Client", recording_client)
    values = _doh(httpx.MockTransport(lambda request: _answer(request, "v"))).txt(NAME)

    assert values == ["v"]
    assert created and all(client.trust_env is False for client in created)


# --- DohResolver.query, used by the DNS checks -------------------------------------------


def _reply(
    request: httpx.Request,
    *rrsets: tuple[str, str, list[str]],
    rcode: dns.rcode.Rcode = dns.rcode.NOERROR,
    authenticated: bool = False,
) -> httpx.Response:
    query = dns.message.from_wire(request.content)
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    if authenticated:
        response.flags |= dns.flags.AD
    for owner, rdtype, values in rrsets:
        response.answer.append(dns.rrset.from_text_list(owner, 60, "IN", rdtype, values))
    return httpx.Response(
        200, content=response.to_wire(), headers={"content-type": "application/dns-message"}
    )


def test_query_asks_for_dnssec_data_and_reports_the_ad_flag() -> None:
    seen: list[dns.message.Message] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(dns.message.from_wire(request.content))
        return _reply(
            request,
            ("example.com.", "CAA", ['0 issue "ca.example.net"']),
            authenticated=True,
        )

    reply = _doh(httpx.MockTransport(handler)).query("example.com", "CAA")

    assert reply.rcode == "NOERROR"
    assert reply.authenticated is True
    assert [(record.name, record.rdtype, record.text) for record in reply.records] == [
        ("example.com", "CAA", '0 issue "ca.example.net"')
    ]
    question = seen[0]
    assert question.id == 0
    assert question.ednsflags & dns.flags.DO
    assert question.flags & dns.flags.AD
    assert not question.flags & dns.flags.CD
    assert question.question[0].rdtype == dns.rdatatype.CAA


def test_query_sets_the_cd_bit_only_when_asked() -> None:
    seen: list[dns.message.Message] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(dns.message.from_wire(request.content))
        return _reply(request, ("example.com.", "A", ["93.184.216.34"]))

    reply = _doh(httpx.MockTransport(handler)).query("example.com", "A", checking_disabled=True)

    assert seen[0].flags & dns.flags.CD
    assert reply.authenticated is False
    assert reply.records[0].text == "93.184.216.34"


def test_query_keeps_aliases_and_drops_signatures() -> None:
    signature = (
        "A 13 3 300 20270201000000 20270101000000 2371 example.com. "
        "oJB1W6WNGv+ldvQ3WDG0MQkg5IEhjRip8WTrPYGv07h108dUKGMeDPKijVCHX3DDKdfb+v6oB9wfuh3DTJXUAfI="
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return _reply(
            request,
            ("WWW.example.com.", "CNAME", ["site.cdn.example.net."]),
            ("site.cdn.example.net.", "A", ["93.184.216.34"]),
            ("site.cdn.example.net.", "RRSIG", [signature]),
        )

    reply = _doh(httpx.MockTransport(handler)).query("www.example.com", "A")

    assert [(record.name, record.rdtype) for record in reply.records] == [
        ("www.example.com", "CNAME"),
        ("site.cdn.example.net", "A"),
    ]


@pytest.mark.parametrize("rcode", [dns.rcode.SERVFAIL, dns.rcode.NXDOMAIN, dns.rcode.REFUSED])
def test_query_returns_a_response_code_instead_of_raising(rcode: dns.rcode.Rcode) -> None:
    transport = httpx.MockTransport(lambda request: _reply(request, rcode=rcode))
    reply = _doh(transport).query("example.com", "DS")
    assert reply.rcode == dns.rcode.to_text(rcode)
    assert reply.records == ()


def test_query_raises_when_the_resolver_cannot_be_asked() -> None:
    with pytest.raises(DnsLookupError):
        _doh(httpx.MockTransport(lambda request: httpx.Response(503))).query("example.com", "DS")
    with pytest.raises(DnsLookupError):
        _doh(httpx.MockTransport(lambda request: httpx.Response(200, content=b"x"))).query(
            "example.com", "DS"
        )
    with pytest.raises(DnsLookupError):
        _doh(httpx.MockTransport(lambda request: _reply(request))).query("bad..name", "DS")
