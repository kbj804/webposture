"""Checks DNS-01 to DNS-04: certificate issuance control (CAA), DNSSEC and zone transfers.

They read what :mod:`webposture.probes.dns` was told by two public resolvers. A verdict
needs at least one resolver that answered, and every resolver that answered has to say the
same: two different answers usually mean a change that is still spreading, and that is
점검 불가, not a verdict.

The algorithm tables follow the IANA registries as RFC 9904 (November 2025) set them up
and RFC 9905 changed them: an algorithm fails the check when the registry says MUST NOT
for signing, or for delegation in the case of a DS digest.

DNS-04 is different: it reads what :mod:`webposture.probes.zone_transfer` saw when it asked
the name servers of the domain for a zone transfer, and only runs when the scan is asked
for it.
"""

from __future__ import annotations

from typing import Any

from webposture.checks import make_finding, quote
from webposture.i18n import tr
from webposture.models import Finding, Status
from webposture.probes.dns import DnsObservation, ResolverView
from webposture.probes.zone_transfer import (
    MAX_NAME_SERVERS,
    NO_ANSWER,
    REFUSED,
    TRANSFERRED,
    NameServerResult,
    ZoneTransferObservation,
)

ALGORITHM_NAMES = {
    1: "RSAMD5",
    3: "DSA",
    5: "RSASHA1",
    6: "DSA-NSEC3-SHA1",
    7: "RSASHA1-NSEC3-SHA1",
    8: "RSASHA256",
    10: "RSASHA512",
    12: "ECC-GOST",
    13: "ECDSAP256SHA256",
    14: "ECDSAP384SHA384",
    15: "ED25519",
    16: "ED448",
    17: "SM2SM3",
    23: "ECC-GOST12",
}
"""Mnemonics from the IANA "DNS Security Algorithm Numbers" registry."""

SIGNING_FORBIDDEN = frozenset({1, 3, 5, 6, 7, 12})
"""Algorithms a zone MUST NOT be signed with. 5 and 7 (SHA-1) were added by RFC 9905."""

SIGNING_DISCOURAGED = frozenset({10})
"""NOT RECOMMENDED for signing, but not forbidden. Mentioned, never a failure."""

DIGEST_NAMES = {
    0: "NULL",
    1: "SHA-1",
    2: "SHA-256",
    3: "GOST R 34.11-94",
    4: "SHA-384",
    5: "GOST R 34.11-2012",
    6: "SM3",
}
"""Names from the IANA "Digest Algorithms" registry for DS records."""

DELEGATION_FORBIDDEN = frozenset({0, 1, 3})
"""Digest types a DS record MUST NOT use. 0 is only meaningful in a CDS record."""


def algorithm_label(number: int) -> str:
    return f"{ALGORITHM_NAMES.get(number, '?')}({number})"


def digest_label(number: int) -> str:
    return f"{DIGEST_NAMES.get(number, '?')}({number})"


def issuer_of(value: str) -> str:
    """The issuer domain name of an ``issue`` or ``issuewild`` value, without parameters."""
    return value.split(";", 1)[0].strip().lower()


def _names(views: list[ResolverView]) -> str:
    return ", ".join(view.resolver for view in views)


def _errors(observed: DnsObservation, *fields: str) -> list[str]:
    found = []
    for view in observed.views:
        for name in fields:
            error = getattr(view, name)
            if error and error not in found:
                found.append(error)
    return found


def _not_asked(check_id: str, observed: DnsObservation, *fields: str) -> Finding:
    errors = _errors(observed, *fields)
    reason = "; ".join(errors) if errors else tr("응답이 없습니다", "no response")
    return make_finding(
        check_id,
        Status.UNKNOWN,
        tr(
            f"공개 DNS 리졸버에서 답을 받지 못해 확인하지 못했습니다. 이유: {reason}.",
            f"Could not check because the public DNS resolvers gave no answer. Reason: {reason}.",
        ),
        {"resolver_errors": errors},
    )


def _disagree(check_id: str, views: list[ResolverView], seen: dict[str, Any]) -> Finding:
    return make_finding(
        check_id,
        Status.UNKNOWN,
        tr(
            f"리졸버({_names(views)})의 응답이 서로 다릅니다. DNS 설정을 변경한 직후에는 "
            "변경이 전파되는 동안 이렇게 보일 수 있습니다. 시간을 두고 다시 점검하십시오.",
            f"The resolvers ({_names(views)}) gave different answers. This can happen "
            "shortly after a DNS change, while the change spreads. Scan again later.",
        ),
        seen,
    )


# --- DNS-01 CAA ------------------------------------------------------------------------


def _caa_signature(view: ResolverView) -> tuple[Any, ...]:
    return (view.caa_found_at, frozenset((record.tag, record.value) for record in view.caa))


def _quoted(values: list[str]) -> str:
    return ", ".join(quote(value) for value in values)


def check_caa(observed: DnsObservation) -> Finding:
    check_id = "DNS-01"
    views = [view for view in observed.views if view.caa_error is None]
    if not views:
        return _not_asked(check_id, observed, "caa_error")
    view = views[0]
    seen: dict[str, Any] = {
        "resolvers": [item.resolver for item in views],
        "resolver_errors": _errors(observed, "caa_error"),
        "asked": view.caa_asked,
        "found_at": view.caa_found_at,
        "alias": view.caa_alias,
        "records": [record.model_dump() for record in view.caa],
    }
    if len({_caa_signature(item) for item in views}) > 1:
        return _disagree(check_id, views, seen)

    if not view.caa:
        top = view.caa_asked[-1] if view.caa_asked else observed.domain
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"{quote(observed.host)}부터 {quote(top)}까지 CAA 레코드가 없습니다. 이 "
                "도메인의 인증서를 발급할 수 있는 인증기관이 제한되어 있지 않습니다.",
                f"There is no CAA record from {quote(observed.host)} up to {quote(top)}. "
                "Which certification authorities may issue certificates for this domain "
                "is not restricted.",
            ),
            seen,
        )

    where = quote(view.caa_found_at)
    issue = [record for record in view.caa if record.tag == "issue"]
    if not issue:
        tags = _quoted(sorted({record.tag for record in view.caa}))
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"{where}에 CAA 레코드가 있으나 issue 속성이 없어 인증서를 발급할 수 있는 "
                f"인증기관을 제한하지 않습니다. 설정된 속성: {tags}.",
                f"{where} has CAA records, but none with the issue property, so which "
                f"certification authorities may issue certificates is not restricted. "
                f"Properties present: {tags}.",
            ),
            seen,
        )

    issuers = sorted({issuer_of(record.value) for record in issue} - {""})
    if issuers:
        summary = tr(
            f"{where}의 CAA 레코드가 인증서 발급을 다음 인증기관으로 제한합니다: "
            f"{_quoted(issuers)}.",
            f"The CAA records of {where} restrict certificate issuance to these "
            f"certification authorities: {_quoted(issuers)}.",
        )
    else:
        summary = tr(
            f"{where}의 CAA 레코드가 모든 인증기관의 인증서 발급을 금지합니다.",
            f"The CAA records of {where} forbid every certification authority to issue "
            "certificates.",
        )
    wild = [record for record in view.caa if record.tag == "issuewild"]
    if wild:
        wild_issuers = sorted({issuer_of(record.value) for record in wild} - {""})
        summary += " " + (
            tr(
                f"와일드카드 인증서는 다음 인증기관으로 제한합니다: {_quoted(wild_issuers)}.",
                f"Wildcard certificates are restricted to: {_quoted(wild_issuers)}.",
            )
            if wild_issuers
            else tr(
                "와일드카드 인증서의 발급은 금지합니다.",
                "Wildcard certificates may not be issued.",
            )
        )
    if view.caa_alias:
        summary += " " + tr(
            f"이 레코드는 별칭(CNAME) 대상 {quote(view.caa_alias)}에 설정된 것입니다.",
            f"These records are set on {quote(view.caa_alias)}, the target of an alias (CNAME).",
        )
    return make_finding(check_id, Status.PASS, summary, seen)


# --- DNS-02 DNSSEC ---------------------------------------------------------------------


def _signed(view: ResolverView) -> bool:
    return bool(view.ds)


def check_dnssec(observed: DnsObservation) -> Finding:
    check_id = "DNS-02"
    views = [
        view for view in observed.views if view.ds_error is None and view.address_error is None
    ]
    if not views:
        return _not_asked(check_id, observed, "ds_error", "address_error")
    view = views[0]
    seen: dict[str, Any] = {
        "resolvers": [item.resolver for item in views],
        "resolver_errors": _errors(observed, "ds_error", "address_error"),
        "domain": observed.domain,
        "ds_records": len(view.ds),
        "address_type": view.address_type,
        "address_authenticated": view.address_authenticated,
        "address_aliases": view.address_aliases,
        "validation_fails": view.address_bogus,
    }
    states = {(_signed(item), item.address_authenticated, item.address_bogus) for item in views}
    if len(states) > 1:
        return _disagree(check_id, views, seen)

    host = quote(observed.host)
    domain = quote(observed.domain)
    if view.address_bogus:
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"{host}의 DNSSEC 검증이 실패합니다. 서명을 검증하는 DNS를 사용하는 "
                "방문자는 이 이름의 주소를 받지 못합니다. 상위 영역의 DS 레코드와 영역의 "
                "서명 키, 서명의 유효기간을 확인하십시오.",
                f"DNSSEC validation fails for {host}. Visitors whose DNS validates "
                "signatures do not get an address for this name. Check the DS record in "
                "the parent zone against the zone's signing keys, and the validity period "
                "of the signatures.",
            ),
            seen,
        )
    if not _signed(view):
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"{domain}은(는) DNSSEC으로 서명되어 있지 않습니다. 상위 영역에 DS 레코드가 "
                "없습니다.",
                f"{domain} is not signed with DNSSEC. The parent zone has no DS record for it.",
            ),
            seen,
        )
    if view.address_authenticated:
        return make_finding(
            check_id,
            Status.PASS,
            tr(
                f"{domain}이(가) DNSSEC으로 서명되어 있고, {host}의 주소 응답이 "
                f"검증되었습니다(리졸버: {_names(views)}).",
                f"{domain} is signed with DNSSEC, and the address answer for {host} was "
                f"validated (resolvers: {_names(views)}).",
            ),
            seen,
        )
    if view.address_aliases:
        target = quote(view.address_aliases[-1])
        why = tr(
            f"이 이름은 별칭(CNAME)을 거쳐 {target}(으)로 해석되며, 별칭 대상의 영역이 "
            "서명되어 있지 않으면 응답 전체가 검증되지 않습니다.",
            f"The name resolves through an alias (CNAME) to {target}, and when the zone of "
            "the alias target is not signed, the answer as a whole is not validated.",
        )
    else:
        why = tr(
            "이 이름이 따로 위임된 하위 영역에 있고 그 영역이 서명되어 있지 않을 수 있습니다.",
            "The name may be in a separately delegated child zone that is not signed.",
        )
    return make_finding(
        check_id,
        Status.FAIL,
        tr(
            f"{domain}은(는) DNSSEC으로 서명되어 있으나 {host}의 주소 응답은 검증되지 "
            f"않습니다. {why}",
            f"{domain} is signed with DNSSEC, but the address answer for {host} is not "
            f"validated. {why}",
        ),
        seen,
    )


# --- DNS-03 DNSSEC algorithms ----------------------------------------------------------


def _algorithms(view: ResolverView) -> tuple[frozenset[int], frozenset[int]]:
    algorithms = {record.algorithm for record in view.ds} | {key.algorithm for key in view.dnskey}
    return frozenset(algorithms), frozenset(record.digest_type for record in view.ds)


def check_dnssec_algorithms(observed: DnsObservation) -> Finding:
    check_id = "DNS-03"
    answered = [view for view in observed.views if view.ds_error is None]
    if not answered:
        return _not_asked(check_id, observed, "ds_error")
    if not any(_signed(view) for view in answered):
        return make_finding(
            check_id,
            Status.NOT_APPLICABLE,
            tr(
                f"{quote(observed.domain)}이(가) DNSSEC으로 서명되어 있지 않아 확인할 "
                "알고리즘이 없습니다. DNS-02를 참고하십시오.",
                f"{quote(observed.domain)} is not signed with DNSSEC, so there is no "
                "algorithm to check. See DNS-02.",
            ),
        )

    views = [view for view in answered if _signed(view)]
    with_keys = [view for view in views if view.dnskey_error is None and view.dnskey]
    judged = with_keys or views
    view = judged[0]
    algorithms, digests = _algorithms(view)
    seen: dict[str, Any] = {
        "resolvers": [item.resolver for item in judged],
        "resolver_errors": _errors(observed, "ds_error", "dnskey_error"),
        "ds": [record.model_dump() for record in view.ds],
        "dnskey": [key.model_dump() for key in view.dnskey],
    }
    if len(answered) != len(views) or len({_algorithms(item) for item in judged}) > 1:
        return _disagree(check_id, answered, seen)

    bad_algorithms = sorted(algorithms & SIGNING_FORBIDDEN)
    bad_digests = sorted(digests & DELEGATION_FORBIDDEN)
    if bad_algorithms or bad_digests:
        parts = []
        if bad_algorithms:
            names = ", ".join(algorithm_label(number) for number in bad_algorithms)
            parts.append(tr(f"서명 알고리즘 {names}", f"signing algorithm {names}"))
        if bad_digests:
            names = ", ".join(digest_label(number) for number in bad_digests)
            parts.append(tr(f"DS 다이제스트 {names}", f"DS digest {names}"))
        found = "; ".join(parts)
        return make_finding(
            check_id,
            Status.FAIL,
            tr(
                f"사용하지 않도록 정해진 DNSSEC 알고리즘이 있습니다: {found}. RFC 9904와 "
                "RFC 9905는 이 알고리즘으로 영역을 서명하거나 위임하지 않도록 정하며, 이를 "
                "지원하지 않는 검증기는 이 도메인을 서명되지 않은 것으로 취급합니다.",
                f"DNSSEC algorithms that must not be used are present: {found}. RFC 9904 "
                "and RFC 9905 rule them out for signing a zone or for a delegation, and a "
                "validator that does not support them treats this domain as unsigned.",
            ),
            seen,
        )
    if not with_keys:
        errors = _errors(observed, "dnskey_error")
        reason = "; ".join(errors) if errors else tr("응답이 없습니다", "no response")
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"DS 레코드에는 금지된 알고리즘이 없으나 DNSKEY 레코드를 조회하지 못해 "
                f"영역의 키를 확인하지 못했습니다. 이유: {reason}.",
                f"The DS records use no forbidden algorithm, but the DNSKEY records could "
                f"not be looked up, so the zone's keys were not checked. Reason: {reason}.",
            ),
            seen,
        )

    used = ", ".join(algorithm_label(number) for number in sorted(algorithms))
    digest_names = ", ".join(digest_label(number) for number in sorted(digests))
    summary = tr(
        f"사용하는 서명 알고리즘: {used}. DS 다이제스트: {digest_names}. 사용하지 않도록 "
        "정해진 알고리즘은 없습니다.",
        f"Signing algorithms in use: {used}. DS digest: {digest_names}. None of them is ruled out.",
    )
    discouraged = sorted(algorithms & SIGNING_DISCOURAGED)
    if discouraged:
        names = ", ".join(algorithm_label(number) for number in discouraged)
        summary += " " + tr(
            f"{names}은(는) RFC 9904가 새로 서명하는 데 권장하지 않는 알고리즘입니다. "
            "판정에는 반영하지 않습니다.",
            f"RFC 9904 does not recommend {names} for signing. This does not affect the verdict.",
        )
    return make_finding(check_id, Status.PASS, summary, seen)


# --- DNS-04 zone transfer --------------------------------------------------------------


def _server(result: NameServerResult) -> str:
    return quote(result.name)


def _refusal(result: NameServerResult) -> str:
    """How one name server turned the request down, for the summary."""
    if result.rcode:
        return f"{_server(result)} ({result.rcode})"
    return tr(f"{_server(result)} (연결 종료)", f"{_server(result)} (closed the connection)")


def check_zone_transfer(observed: ZoneTransferObservation) -> Finding:
    check_id = "DNS-04"
    domain = quote(observed.domain)
    seen: dict[str, Any] = {
        "domain": observed.domain,
        "resolver": observed.resolver,
        "name_servers": observed.name_servers,
        "asked": [
            result.model_dump(exclude_none=True, exclude={"records"}) for result in observed.results
        ],
    }
    if not observed.results:
        reason = observed.lookup_error or tr("응답이 없습니다", "no response")
        return make_finding(
            check_id,
            Status.UNKNOWN,
            tr(
                f"{domain}의 네임서버 목록을 조회하지 못해 확인하지 못했습니다. 이유: {reason}.",
                f"Could not check because the name servers of {domain} could not be "
                f"looked up. Reason: {reason}.",
            ),
            seen,
        )

    opened = [result for result in observed.results if result.outcome == TRANSFERRED]
    refused = [result for result in observed.results if result.outcome == REFUSED]
    others = [result for result in observed.results if result.outcome not in (TRANSFERRED, REFUSED)]
    left_out = max(observed.name_servers - len(observed.results), 0)
    total = len(observed.results)

    if opened:
        names = ", ".join(_server(result) for result in opened)
        summary = tr(
            f"네임서버 {names}이(가) 영역 전송 요청에 {domain} 영역의 레코드를 보내기 "
            "시작했습니다. 외부의 누구나 이 도메인에 등록된 호스트 이름과 주소의 전체 목록을 "
            "받을 수 있습니다. 응답의 레코드는 읽지 않고 연결을 종료했습니다.",
            f"The name server {names} started to send the records of the {domain} zone in "
            "answer to a zone transfer request. Anyone outside can obtain the full list of "
            "host names and addresses registered in this domain. The records in the answer "
            "were not read, and the connection was closed.",
        )
        if len(opened) < total or left_out:
            summary += " " + tr(
                f"확인한 네임서버 {total}개 가운데 {len(opened)}개가 전송을 허용했습니다.",
                f"{len(opened)} of the {total} name servers asked allowed the transfer.",
            )
        return make_finding(check_id, Status.FAIL, summary, seen)

    if not others and not left_out:
        names = ", ".join(_refusal(result) for result in refused)
        return make_finding(
            check_id,
            Status.PASS,
            tr(
                f"{domain}의 네임서버 {total}개가 모두 영역 전송 요청을 거부했습니다: {names}.",
                f"All {total} name servers of {domain} refused the zone transfer request: {names}.",
            ),
            seen,
        )

    parts = []
    silent = [result for result in others if result.outcome == NO_ANSWER]
    if silent:
        names = ", ".join(_server(result) for result in silent)
        parts.append(
            tr(
                f"{names}은(는) TCP 53번 포트로 연결되지 않았거나 제한 시간 안에 응답하지 "
                "않았습니다",
                f"{names} could not be reached on TCP port 53 or did not answer in time",
            )
        )
    rest = [result for result in others if result.outcome != NO_ANSWER]
    if rest:
        names = ", ".join(_server(result) for result in rest)
        parts.append(
            tr(
                f"{names}은(는) 요청을 보내지 못했거나 응답으로 전송 여부를 가릴 수 없었습니다",
                f"{names} could not be asked, or the answer did not show whether a transfer "
                "was allowed",
            )
        )
    if left_out:
        parts.append(
            tr(
                f"네임서버 {observed.name_servers}개 가운데 {MAX_NAME_SERVERS}개에만 요청했습니다",
                f"only {MAX_NAME_SERVERS} of the {observed.name_servers} name servers were asked",
            )
        )
    summary = tr(
        f"{domain}의 모든 네임서버에서 영역 전송 거부를 확인하지는 못했습니다. "
        f"{'. '.join(parts)}. 전송을 허용한 네임서버는 발견되지 않았습니다.",
        f"A refusal could not be confirmed for every name server of {domain}: "
        f"{'; '.join(parts)}. No name server was found to allow the transfer.",
    )
    if silent and len(silent) == total:
        summary += " " + tr(
            "점검을 실행한 네트워크에서 외부의 TCP 53번 포트로 나가는 연결이 차단되어 있을 수 "
            "있습니다.",
            "The network the scan ran on may block outbound connections to TCP port 53.",
        )
    return make_finding(check_id, Status.UNKNOWN, summary, seen)
