"""The DNS probe and the checks DNS-01 to DNS-03."""

from __future__ import annotations

import base64
from typing import Any

import dns.flags
import dns.message
import dns.rdatatype
import dns.rrset
import httpx
import pytest
from conftest import (
    FakeRecordResolver,
    StaticProbe,
    dns_reply,
    dns_view,
    good_cert,
    good_dns,
    good_hello,
    unsigned_dns,
    verified_target,
)

from webposture.checks import dns as checks
from webposture.checks import load_checks
from webposture.models import Status
from webposture.ownership.dns_verify import (
    DEFAULT_RESOLVERS,
    DOH_RESOLVERS,
    DnsLookupError,
    DohResolver,
)
from webposture.ownership.store import DomainStore
from webposture.probes import run_probe
from webposture.probes.dns import (
    MAX_CAA_NAMES,
    MAX_LOOKUPS,
    CaaRecord,
    DnskeyRecord,
    DnsObservation,
    DnsProbe,
    DsRecord,
    address_type,
    caa_names,
    rsa_key_bits,
)
from webposture.probes.http import HttpProbe
from webposture.probes.limits import RequestBudget
from webposture.report.html import render_html
from webposture.report.render import render_markdown
from webposture.scan import DNS_CHECKS, ProbeSet, run_scan

HOST = "www.example.co.kr"
DOMAIN = "example.co.kr"
ADDRESS = (HOST, "A", "93.184.216.34")


def rsa_dnskey(bits: int, algorithm: int = 8, flags: int = 257) -> str:
    """A DNSKEY in presentation format with an RSA key of ``bits`` bits (RFC 3110)."""
    modulus = (1 << (bits - 1) | 1).to_bytes(bits // 8, "big")
    key = b"\x03\x01\x00\x01" + modulus
    return f"{flags} 3 {algorithm} {base64.b64encode(key).decode()}"


ECDSA_KEY = base64.b64encode(bytes(range(64))).decode()
DS_SHA256 = "2371 13 2 " + "ab" * 32
SIGNED_ZONE: dict[tuple[str, ...], Any] = {
    (DOMAIN, "CAA"): dns_reply(
        (DOMAIN, "CAA", '0 issue "ca.example.net"'),
        (DOMAIN, "CAA", '0 issuewild ";"'),
        (DOMAIN, "CAA", '0 iodef "mailto:security@example.co.kr"'),
        authenticated=True,
    ),
    (DOMAIN, "DS"): dns_reply((DOMAIN, "DS", DS_SHA256), authenticated=True),
    (DOMAIN, "DNSKEY"): dns_reply(
        (DOMAIN, "DNSKEY", f"257 3 13 {ECDSA_KEY}"),
        (DOMAIN, "DNSKEY", f"256 3 13 {ECDSA_KEY}"),
        authenticated=True,
    ),
    (HOST, "A"): dns_reply(ADDRESS, authenticated=True),
}


def observe(
    store: DomainStore,
    *zones: dict[tuple[str, ...], Any] | FakeRecordResolver,
    host: str = HOST,
    addresses: tuple[str, ...] = ("93.184.216.34",),
) -> tuple[DnsObservation, list[FakeRecordResolver]]:
    resolvers = [
        zone
        if isinstance(zone, FakeRecordResolver)
        else FakeRecordResolver(f"resolver-{index}", zone)
        for index, zone in enumerate(zones or (SIGNED_ZONE, SIGNED_ZONE))
    ]
    target = verified_target(store, host, addresses)
    result = run_probe(DnsProbe(resolvers=resolvers), target)
    return DnsObservation.from_observation(result), resolvers


# --- the probe -------------------------------------------------------------------------


def test_the_probe_asks_the_resolvers_ownership_uses() -> None:
    assert DnsProbe().resolvers is DOH_RESOLVERS
    assert DEFAULT_RESOLVERS is DOH_RESOLVERS


def test_caa_names_climb_from_the_host_to_the_top_level_domain() -> None:
    assert caa_names(HOST) == [HOST, DOMAIN, "co.kr", "kr"]
    assert caa_names("example.com") == ["example.com", "com"]
    assert len(caa_names(".".join(["a"] * 20))) == MAX_CAA_NAMES


def test_caa_lookup_stops_at_the_first_name_with_records(store: DomainStore) -> None:
    observed, resolvers = observe(store)
    view = observed.views[0]
    assert view.caa_asked == [HOST, DOMAIN]
    assert view.caa_found_at == DOMAIN
    assert [(record.tag, record.value) for record in view.caa] == [
        ("issue", "ca.example.net"),
        ("issuewild", ";"),
        ("iodef", "mailto:security@example.co.kr"),
    ]
    assert view.caa_alias is None
    asked = [name for name, rdtype, _ in resolvers[0].queries if rdtype == "CAA"]
    assert asked == [HOST, DOMAIN]


def test_caa_lookup_reaches_the_top_level_domain_when_nothing_is_found(
    store: DomainStore,
) -> None:
    observed, _ = observe(store, {(HOST, "A"): dns_reply(ADDRESS)})
    view = observed.views[0]
    assert view.caa_asked == [HOST, DOMAIN, "co.kr", "kr"]
    assert view.caa_found_at is None
    assert view.caa == []
    assert view.caa_error is None


def test_caa_records_of_an_alias_target_are_kept_with_the_alias(store: DomainStore) -> None:
    zone = {
        (HOST, "CAA"): dns_reply(
            (HOST, "CNAME", "Site.CDN.example.net."),
            ("site.cdn.example.net", "CAA", '0 issue "other-ca.example"'),
        ),
        (HOST, "A"): dns_reply(ADDRESS),
    }
    observed, _ = observe(store, zone)
    view = observed.views[0]
    assert view.caa_found_at == HOST
    assert view.caa_alias == "site.cdn.example.net"
    assert view.caa[0].value == "other-ca.example"


def test_caa_lookup_error_is_recorded_and_the_other_lookups_go_on(store: DomainStore) -> None:
    zone = dict(SIGNED_ZONE)
    zone[(HOST, "CAA")] = DnsLookupError("resolver-0: timeout")
    observed, _ = observe(store, zone, SIGNED_ZONE)
    first, second = observed.views
    assert first.caa_error == "resolver-0: timeout"
    assert first.caa == []
    assert first.ds and first.address_authenticated is True
    assert second.caa_error is None and second.caa


def test_caa_servfail_is_an_error_not_an_empty_answer(store: DomainStore) -> None:
    zone = dict(SIGNED_ZONE)
    zone[(HOST, "CAA")] = dns_reply(rcode="SERVFAIL")
    observed, _ = observe(store, zone)
    assert observed.views[0].caa_error == "resolver-0: SERVFAIL"
    assert observed.views[0].caa_asked == [HOST]


def test_dnskey_is_only_asked_for_when_the_domain_has_a_ds_record(store: DomainStore) -> None:
    observed, resolvers = observe(store, {(HOST, "A"): dns_reply(ADDRESS)})
    assert observed.views[0].ds == []
    assert observed.views[0].dnskey == []
    assert not [query for query in resolvers[0].queries if query[1] == "DNSKEY"]
    assert (DOMAIN, "DS", False) in resolvers[0].queries


def test_ds_and_dnskey_are_reduced_to_numbers(store: DomainStore) -> None:
    zone = dict(SIGNED_ZONE)
    zone[(DOMAIN, "DS")] = dns_reply(
        (DOMAIN, "DS", "2371 8 2 " + "ab" * 32), (DOMAIN, "DS", "2371 8 1 " + "cd" * 20)
    )
    zone[(DOMAIN, "DNSKEY")] = dns_reply(
        (DOMAIN, "DNSKEY", rsa_dnskey(2048)), (DOMAIN, "DNSKEY", rsa_dnskey(1024, flags=256))
    )
    observed, _ = observe(store, zone)
    view = observed.views[0]
    assert view.ds == [
        DsRecord(key_tag=2371, algorithm=8, digest_type=2),
        DsRecord(key_tag=2371, algorithm=8, digest_type=1),
    ]
    assert view.dnskey == [
        DnskeyRecord(flags=257, algorithm=8, key_bits=2048),
        DnskeyRecord(flags=256, algorithm=8, key_bits=1024),
    ]
    # The key itself is not kept anywhere in the observation.
    assert "AwEAA" not in observed.model_dump_json()


def test_rsa_key_bits_reads_both_exponent_length_forms() -> None:
    modulus = (1 << 2047 | 1).to_bytes(256, "big")
    assert rsa_key_bits(b"\x03\x01\x00\x01" + modulus) == 2048
    assert rsa_key_bits(b"\x00\x00\x03\x01\x00\x01" + modulus) == 2048
    assert rsa_key_bits(b"") is None
    assert rsa_key_bits(b"\x00\x01") is None
    assert rsa_key_bits(b"\x03\x01\x00\x01") is None


def test_address_answer_keeps_the_ad_flag_and_the_aliases(store: DomainStore) -> None:
    zone = dict(SIGNED_ZONE)
    zone[(HOST, "A")] = dns_reply(
        (HOST, "CNAME", "site.cdn.example.net."), ("site.cdn.example.net", "A", "93.184.216.34")
    )
    observed, _ = observe(store, zone)
    view = observed.views[0]
    assert view.address_type == "A"
    assert view.address_authenticated is False
    assert view.address_aliases == ["site.cdn.example.net"]
    assert view.address_bogus is False


def test_servfail_that_answers_with_checking_disabled_is_a_validation_failure(
    store: DomainStore,
) -> None:
    zone = dict(SIGNED_ZONE)
    zone[(HOST, "A")] = dns_reply(rcode="SERVFAIL")
    zone[(HOST, "A", "cd")] = dns_reply(ADDRESS)
    observed, resolvers = observe(store, zone)
    view = observed.views[0]
    assert view.address_bogus is True
    assert view.address_authenticated is False
    assert view.address_error is None
    assert resolvers[0].queries[-2:] == [(HOST, "A", False), (HOST, "A", True)]


def test_servfail_that_stays_a_failure_is_an_error(store: DomainStore) -> None:
    zone = dict(SIGNED_ZONE)
    zone[(HOST, "A")] = dns_reply(rcode="SERVFAIL")
    observed, _ = observe(store, zone)
    view = observed.views[0]
    assert view.address_bogus is False
    assert view.address_authenticated is None
    assert view.address_error == "resolver-0: SERVFAIL"


def test_a_host_with_ipv6_addresses_only_is_asked_for_aaaa(store: DomainStore) -> None:
    assert address_type(["2001:db8::1", "93.184.216.34"]) == "A"
    assert address_type(["2606:2800:220:1:248:1893:25c8:1946"]) == "AAAA"
    zone = dict(SIGNED_ZONE)
    zone[(HOST, "AAAA")] = dns_reply(
        (HOST, "AAAA", "2606:2800:220:1:248:1893:25c8:1946"), authenticated=True
    )
    observed, resolvers = observe(store, zone, addresses=("2606:2800:220:1:248:1893:25c8:1946",))
    assert observed.views[0].address_type == "AAAA"
    assert observed.views[0].address_authenticated is True
    assert (HOST, "A", False) not in resolvers[0].queries


def test_a_resolver_that_fails_leaves_errors_and_the_other_is_still_asked(
    store: DomainStore,
) -> None:
    broken = FakeRecordResolver("broken", fail=True)
    observed, _ = observe(store, broken, SIGNED_ZONE)
    first, second = observed.views
    assert first.caa_error and first.ds_error and first.address_error
    assert second.caa and second.ds and second.address_authenticated is True


def test_the_probe_stays_within_its_lookup_limit(store: DomainStore) -> None:
    deep = "a.b.c.d.e.f.g.h.i.j.k." + DOMAIN
    zone = {
        (DOMAIN, "DS"): dns_reply((DOMAIN, "DS", DS_SHA256)),
        (DOMAIN, "DNSKEY"): dns_reply((DOMAIN, "DNSKEY", f"257 3 13 {ECDSA_KEY}")),
        (deep, "A"): dns_reply(rcode="SERVFAIL"),
    }
    observed, resolvers = observe(store, zone, zone, host=deep)
    for resolver in resolvers:
        assert len(resolver.queries) == MAX_LOOKUPS
    assert observed.lookups == 2 * MAX_LOOKUPS
    assert len(observed.views[0].caa_asked) == MAX_CAA_NAMES


def test_records_that_do_not_parse_are_left_out(store: DomainStore) -> None:
    zone = dict(SIGNED_ZONE)
    zone[(DOMAIN, "CAA")] = dns_reply(
        (DOMAIN, "CAA", "not a caa record"), (DOMAIN, "CAA", '0 issue "ca.example.net"')
    )
    observed, _ = observe(store, zone)
    assert [record.value for record in observed.views[0].caa] == ["ca.example.net"]


# --- DNS-01 CAA ------------------------------------------------------------------------


def test_caa_with_an_issue_property_passes() -> None:
    finding = checks.check_caa(good_dns())
    assert finding.status is Status.PASS
    assert "`ca.example.net`" in finding.summary
    assert finding.observed["found_at"] == "example.com"
    assert finding.observed["resolvers"] == ["Cloudflare", "Google"]
    assert (finding.kisa_web, finding.kisa_web_related, finding.isms_p) == ([], [], ["2.7.2"])


def test_caa_summary_names_wildcard_rules_and_an_alias() -> None:
    records = [
        CaaRecord(flags=0, tag="issue", value="ca.example.net; account=1"),
        CaaRecord(flags=0, tag="issue", value="Other-CA.example"),
        CaaRecord(flags=0, tag="issuewild", value=";"),
    ]
    finding = checks.check_caa(good_dns(caa=records, caa_alias="site.cdn.example.net"))
    assert finding.status is Status.PASS
    assert "`ca.example.net`, `other-ca.example`" in finding.summary
    assert "account" not in finding.summary
    assert "와일드카드 인증서의 발급은 금지합니다." in finding.summary
    assert "`site.cdn.example.net`" in finding.summary


def test_caa_that_forbids_every_authority_passes() -> None:
    finding = checks.check_caa(good_dns(caa=[CaaRecord(flags=0, tag="issue", value=";")]))
    assert finding.status is Status.PASS
    assert "모든 인증기관의 인증서 발급을 금지합니다" in finding.summary


def test_no_caa_record_fails() -> None:
    observed = unsigned_dns("www.example.com", "example.com")
    for view in observed.views:
        view.caa_asked = ["www.example.com", "example.com", "com"]
    finding = checks.check_caa(observed)
    assert finding.status is Status.FAIL
    assert "`www.example.com`부터 `com`까지 CAA 레코드가 없습니다" in finding.summary


@pytest.mark.parametrize("tag", ["iodef", "issuewild"])
def test_caa_without_an_issue_property_fails(tag: str) -> None:
    finding = checks.check_caa(good_dns(caa=[CaaRecord(flags=0, tag=tag, value="x.example")]))
    assert finding.status is Status.FAIL
    assert "issue 속성이 없어" in finding.summary
    assert f"`{tag}`" in finding.summary


def test_caa_values_from_dns_cannot_break_the_report() -> None:
    hostile = CaaRecord(flags=0, tag="issue", value="a`|b\n# c")
    finding = checks.check_caa(good_dns(caa=[hostile]))
    assert "\n" not in finding.summary
    assert "`a'|b # c`" in finding.summary


def test_caa_is_unknown_when_resolvers_disagree() -> None:
    observed = good_dns()
    observed.views[1].caa = [CaaRecord(flags=0, tag="issue", value="other.example")]
    finding = checks.check_caa(observed)
    assert finding.status is Status.UNKNOWN
    assert "응답이 서로 다릅니다" in finding.summary


def test_caa_is_judged_by_the_resolver_that_answered() -> None:
    observed = good_dns()
    observed.views[0] = dns_view("Cloudflare", caa_error="Cloudflare: timeout", caa=[])
    finding = checks.check_caa(observed)
    assert finding.status is Status.PASS
    assert finding.observed["resolvers"] == ["Google"]
    assert finding.observed["resolver_errors"] == ["Cloudflare: timeout"]


def test_caa_is_unknown_when_no_resolver_answered() -> None:
    finding = checks.check_caa(good_dns(caa_error="timeout", caa=[]))
    assert finding.status is Status.UNKNOWN
    assert "timeout" in finding.summary


# --- DNS-02 DNSSEC ---------------------------------------------------------------------


def test_signed_domain_with_a_validated_address_passes() -> None:
    finding = checks.check_dnssec(good_dns())
    assert finding.status is Status.PASS
    assert "리졸버: Cloudflare, Google" in finding.summary
    assert finding.isms_p == ["2.10.3"]


def test_unsigned_domain_fails() -> None:
    finding = checks.check_dnssec(unsigned_dns())
    assert finding.status is Status.FAIL
    assert "DS 레코드가 없습니다" in finding.summary
    assert finding.observed["ds_records"] == 0


def test_signed_domain_whose_host_is_an_unsigned_alias_fails() -> None:
    finding = checks.check_dnssec(
        good_dns(address_authenticated=False, address_aliases=["site.cdn.example.net"])
    )
    assert finding.status is Status.FAIL
    assert "서명되어 있으나" in finding.summary
    assert "`site.cdn.example.net`" in finding.summary


def test_signed_domain_whose_host_does_not_validate_fails_without_an_alias() -> None:
    finding = checks.check_dnssec(good_dns(address_authenticated=False))
    assert finding.status is Status.FAIL
    assert "하위 영역" in finding.summary


def test_failing_validation_fails() -> None:
    finding = checks.check_dnssec(good_dns(address_authenticated=False, address_bogus=True))
    assert finding.status is Status.FAIL
    assert "DNSSEC 검증이 실패합니다" in finding.summary
    assert finding.observed["validation_fails"] is True


def test_dnssec_is_unknown_when_resolvers_disagree() -> None:
    observed = good_dns()
    observed.views[1].address_authenticated = False
    assert checks.check_dnssec(observed).status is Status.UNKNOWN


@pytest.mark.parametrize("field", ["ds_error", "address_error"])
def test_dnssec_is_unknown_when_a_lookup_failed_everywhere(field: str) -> None:
    finding = checks.check_dnssec(good_dns(**{field: "SERVFAIL"}))
    assert finding.status is Status.UNKNOWN
    assert "SERVFAIL" in finding.summary


# --- DNS-03 DNSSEC algorithms ----------------------------------------------------------


def test_recommended_algorithms_pass() -> None:
    finding = checks.check_dnssec_algorithms(good_dns())
    assert finding.status is Status.PASS
    assert "ECDSAP256SHA256(13)" in finding.summary
    assert "SHA-256(2)" in finding.summary
    assert finding.isms_p == ["2.7.1"]


def test_unsigned_domain_has_no_algorithm_to_check() -> None:
    finding = checks.check_dnssec_algorithms(unsigned_dns())
    assert finding.status is Status.NOT_APPLICABLE
    assert "DNS-02" in finding.summary


@pytest.mark.parametrize("algorithm", sorted(checks.SIGNING_FORBIDDEN))
def test_forbidden_signing_algorithms_fail(algorithm: int) -> None:
    finding = checks.check_dnssec_algorithms(
        good_dns(
            ds=[DsRecord(key_tag=1, algorithm=algorithm, digest_type=2)],
            dnskey=[DnskeyRecord(flags=257, algorithm=algorithm, key_bits=2048)],
        )
    )
    assert finding.status is Status.FAIL
    assert checks.algorithm_label(algorithm) in finding.summary


def test_a_forbidden_algorithm_on_a_zone_key_alone_fails() -> None:
    keys = [DnskeyRecord(flags=257, algorithm=13), DnskeyRecord(flags=256, algorithm=7)]
    finding = checks.check_dnssec_algorithms(good_dns(dnskey=keys))
    assert finding.status is Status.FAIL
    assert "RSASHA1-NSEC3-SHA1(7)" in finding.summary


@pytest.mark.parametrize("digest", sorted(checks.DELEGATION_FORBIDDEN))
def test_forbidden_ds_digests_fail_even_next_to_a_good_one(digest: int) -> None:
    records = [
        DsRecord(key_tag=1, algorithm=13, digest_type=2),
        DsRecord(key_tag=1, algorithm=13, digest_type=digest),
    ]
    finding = checks.check_dnssec_algorithms(good_dns(ds=records))
    assert finding.status is Status.FAIL
    assert checks.digest_label(digest) in finding.summary


def test_rsasha512_passes_with_a_remark() -> None:
    finding = checks.check_dnssec_algorithms(
        good_dns(
            ds=[DsRecord(key_tag=1, algorithm=10, digest_type=2)],
            dnskey=[DnskeyRecord(flags=257, algorithm=10, key_bits=2048)],
        )
    )
    assert finding.status is Status.PASS
    assert "RSASHA512(10)" in finding.summary
    assert "권장하지 않는" in finding.summary


def test_algorithm_tables_follow_the_registry() -> None:
    # RFC 9904 (table 2) with the change of RFC 9905: MUST NOT for signing.
    assert {1, 3, 5, 6, 7, 12} == checks.SIGNING_FORBIDDEN
    # RECOMMENDED or MAY for signing must never fail the check.
    assert not {8, 13, 14, 15, 16} & (checks.SIGNING_FORBIDDEN | checks.SIGNING_DISCOURAGED)
    assert {0, 1, 3} == checks.DELEGATION_FORBIDDEN
    assert checks.algorithm_label(99) == "?(99)"


def test_algorithms_are_unknown_without_dnskey_unless_the_ds_already_fails() -> None:
    missing = good_dns(dnskey=[], dnskey_error="Cloudflare: SERVFAIL")
    finding = checks.check_dnssec_algorithms(missing)
    assert finding.status is Status.UNKNOWN
    assert "DNSKEY" in finding.summary

    weak = good_dns(
        ds=[DsRecord(key_tag=1, algorithm=5, digest_type=1)], dnskey=[], dnskey_error="x"
    )
    assert checks.check_dnssec_algorithms(weak).status is Status.FAIL


def test_algorithms_are_unknown_when_resolvers_disagree() -> None:
    observed = good_dns()
    observed.views[1].ds = []
    observed.views[1].dnskey = []
    assert checks.check_dnssec_algorithms(observed).status is Status.UNKNOWN

    observed = good_dns()
    observed.views[1].dnskey = [DnskeyRecord(flags=257, algorithm=8, key_bits=2048)]
    assert checks.check_dnssec_algorithms(observed).status is Status.UNKNOWN


def test_dns_summaries_read_in_english(english: None) -> None:
    for observed in (good_dns(), unsigned_dns()):
        for check in DNS_CHECKS.values():
            finding = check(observed)
            assert not any("가" <= char <= "힣" for char in finding.summary), finding.summary


# --- the scan --------------------------------------------------------------------------


def _site(request: httpx.Request) -> httpx.Response:
    if request.url.scheme == "http":
        return httpx.Response(301, headers={"location": "https://example.com/"})
    return httpx.Response(200, headers={"strict-transport-security": "max-age=31536000"})


def _probes(dns: Any = None) -> ProbeSet:
    return ProbeSet(
        http=HttpProbe(
            budget=RequestBudget(sleep=lambda _s: None), transport=httpx.MockTransport(_site)
        ),
        tls_hello=StaticProbe("tls_hello", good_hello()),
        tls_cert=StaticProbe("tls_cert", good_cert()),
        dns=dns,
    )


def test_scan_runs_the_dns_checks_without_touching_the_request_list(store: DomainStore) -> None:
    resolvers = [FakeRecordResolver("Cloudflare"), FakeRecordResolver("Google")]
    seen: list[str] = []
    report = run_scan(
        verified_target(store),
        probes=_probes(DnsProbe(resolvers=resolvers)),
        on_probe=seen.append,
    )
    assert seen == ["http", "tls_hello", "tls_cert", "dns"]
    by_id = {finding.id: finding for finding in report.findings}
    assert [check_id for check_id in by_id if check_id.startswith("DNS-")] == list(DNS_CHECKS)
    assert by_id["DNS-01"].status is Status.FAIL
    assert by_id["DNS-02"].status is Status.UNKNOWN  # the fake zone has no address record
    assert all(request.method in ("GET", "TLS") for request in report.requests)
    # Only the zone transfer check, which has to be asked for, is left out.
    assert [item.id for item in report.skipped if item.id.startswith("DNS-")] == ["DNS-04"]
    # The DNS checks come after the other default checks and before the exposure checks.
    order = [check_id.split("-")[0] for check_id in load_checks()]
    assert order.index("DNS") > order.index("PQC")
    assert order.index("DNS") < order.index("EXP")


def test_scan_without_a_dns_probe_lists_the_dns_checks_as_not_run(store: DomainStore) -> None:
    report = run_scan(verified_target(store), probes=_probes())
    assert [item.id for item in report.skipped][:3] == list(DNS_CHECKS)
    assert not [finding for finding in report.findings if finding.id.startswith("DNS-")]


def test_reports_say_how_the_dns_checks_were_made(store: DomainStore) -> None:
    report = run_scan(verified_target(store), probes=_probes(StaticProbe("dns", good_dns())))
    markdown = render_markdown(report)
    assert "| DNS-01 | CAA 레코드 | 양호 | 하 |" in markdown
    assert "공개 DNS 리졸버 두 곳(Cloudflare, Google)" in markdown
    assert "DNS 항목의 조회는 공개 DNS 리졸버로 보냈으며 이 표에 포함되지 않습니다." in markdown
    assert "RFC 8659(CAA)" in markdown
    html = render_html(report)
    assert "DNS-03" in html
    assert "TLS, 보안 헤더, 쿠키, 양자내성, DNS)" in html
    assert "RFC 8659(CAA)" in html

    without = render_markdown(run_scan(verified_target(store), probes=_probes()))
    assert "공개 DNS 리졸버" not in without
    assert "| DNS-01 | CAA 레코드 | 이 실행에서는 DNS 조회를 수행하지 않았습니다. |" in without


# --- the probe on the real resolver class ------------------------------------------------


def _wire_zone(request: httpx.Request) -> httpx.Response:
    """A DNS over HTTPS resolver for a signed zone, answering in wire format."""
    zone: dict[tuple[str, str], list[tuple[str, str, list[str]]]] = {
        (f"{DOMAIN}.", "CAA"): [(f"{DOMAIN}.", "CAA", ['0 issue "ca.example.net"'])],
        (f"{DOMAIN}.", "DS"): [(f"{DOMAIN}.", "DS", ["2371 8 2 " + "ab" * 32])],
        (f"{DOMAIN}.", "DNSKEY"): [
            (f"{DOMAIN}.", "DNSKEY", [rsa_dnskey(2048), rsa_dnskey(1024, flags=256)])
        ],
        (f"{HOST}.", "A"): [
            (f"{HOST}.", "CNAME", [f"edge.{DOMAIN}."]),
            (f"edge.{DOMAIN}.", "A", ["93.184.216.34"]),
        ],
    }
    query = dns.message.from_wire(request.content)
    question = query.question[0]
    response = dns.message.make_response(query)
    response.flags |= dns.flags.AD
    for owner, rdtype, values in zone.get(
        (question.name.to_text(), dns.rdatatype.to_text(question.rdtype)), []
    ):
        response.answer.append(dns.rrset.from_text_list(owner, 300, "IN", rdtype, values))
    return httpx.Response(
        200, content=response.to_wire(), headers={"content-type": "application/dns-message"}
    )


def test_the_probe_reads_wire_format_answers_through_the_doh_resolver(
    store: DomainStore,
) -> None:
    resolvers = [
        DohResolver(name, "https://doh.test/dns-query", transport=httpx.MockTransport(_wire_zone))
        for name in ("Cloudflare", "Google")
    ]
    result = run_probe(DnsProbe(resolvers=resolvers), verified_target(store, HOST))
    observed = DnsObservation.from_observation(result)

    view = observed.views[0]
    assert view.caa_found_at == DOMAIN
    assert view.ds == [DsRecord(key_tag=2371, algorithm=8, digest_type=2)]
    assert sorted(key.key_bits or 0 for key in view.dnskey) == [1024, 2048]
    assert view.address_authenticated is True
    assert view.address_aliases == [f"edge.{DOMAIN}"]
    assert observed.lookups == 2 * 5  # CAA twice, DS, DNSKEY and A, at each resolver

    assert checks.check_caa(observed).status is Status.PASS
    assert checks.check_dnssec(observed).status is Status.PASS
    algorithms = checks.check_dnssec_algorithms(observed)
    assert algorithms.status is Status.PASS
    assert "RSASHA256(8)" in algorithms.summary
