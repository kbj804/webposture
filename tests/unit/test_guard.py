import pytest
from conftest import NOW, FakeResolver

from webposture.ownership.domain import InvalidDomainError
from webposture.ownership.guard import (
    NotVerifiedError,
    TargetAddressError,
    VerificationUnavailableError,
    VerifiedTarget,
    is_public_address,
    require_verified,
)
from webposture.ownership.store import DomainStore
from webposture.ownership.token import record_value

PUBLIC = ["93.184.216.34"]


def _verified(store: DomainStore, domain: str = "example.com") -> list[FakeResolver]:
    record = store.start(domain, NOW)
    store.mark_verified(domain, NOW)
    records = {f"_webposture.{domain}": [record_value(record.token)]}
    return [FakeResolver("a", records), FakeResolver("b", records)]


def _never(host: str) -> list[str]:
    raise AssertionError("an unverified host must not even be resolved")


def test_verified_domain_passes(store: DomainStore) -> None:
    resolvers = _verified(store)
    target = require_verified(
        "example.com", store=store, resolvers=resolvers, lookup=lambda h: PUBLIC, now=NOW
    )
    assert target.host == "example.com"
    assert target.domain == "example.com"
    assert target.addresses == ("93.184.216.34",)
    assert target.checked_at == NOW


def test_subdomain_of_verified_domain_passes(store: DomainStore) -> None:
    resolvers = _verified(store)
    target = require_verified(
        "api.example.com", store=store, resolvers=resolvers, lookup=lambda h: PUBLIC
    )
    assert target.host == "api.example.com"
    assert target.domain == "example.com"
    # The record that is re-checked belongs to the registrable domain.
    assert resolvers[0].queries == ["_webposture.example.com"]


def test_unknown_domain_is_refused_without_any_lookup(store: DomainStore) -> None:
    resolvers = [FakeResolver("a"), FakeResolver("b")]
    with pytest.raises(NotVerifiedError):
        require_verified("example.com", store=store, resolvers=resolvers, lookup=_never)
    assert resolvers[0].queries == []


def test_started_but_unverified_domain_is_refused(store: DomainStore) -> None:
    record = store.start("example.com", NOW)
    records = {"_webposture.example.com": [record_value(record.token)]}
    resolvers = [FakeResolver("a", records), FakeResolver("b", records)]
    with pytest.raises(NotVerifiedError):
        require_verified("example.com", store=store, resolvers=resolvers, lookup=_never)


def test_other_domain_is_not_covered(store: DomainStore) -> None:
    resolvers = _verified(store)
    with pytest.raises(NotVerifiedError):
        require_verified("example.org", store=store, resolvers=resolvers, lookup=_never)
    with pytest.raises(NotVerifiedError):
        require_verified("example.com.evil.net", store=store, resolvers=resolvers, lookup=_never)


def test_removed_txt_record_revokes_access(store: DomainStore) -> None:
    _verified(store)
    gone = [FakeResolver("a"), FakeResolver("b")]
    with pytest.raises(NotVerifiedError, match="TXT"):
        require_verified("example.com", store=store, resolvers=gone, lookup=_never)


def test_dns_outage_is_not_treated_as_verified(store: DomainStore) -> None:
    resolvers = _verified(store)
    resolvers[1].fail = True
    with pytest.raises(VerificationUnavailableError):
        require_verified("example.com", store=store, resolvers=resolvers, lookup=_never)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.1.2.3",
        "192.168.0.10",
        "169.254.169.254",
        "100.64.0.1",
        "::1",
        "fe80::1",
        "fd00::1",
        "::ffff:10.0.0.1",
    ],
)
def test_non_public_address_is_refused(store: DomainStore, address: str) -> None:
    resolvers = _verified(store)
    with pytest.raises(TargetAddressError):
        require_verified(
            "example.com",
            store=store,
            resolvers=resolvers,
            lookup=lambda h: ["93.184.216.34", address],
        )


def test_unresolvable_host_is_unavailable(store: DomainStore) -> None:
    resolvers = _verified(store)
    with pytest.raises(VerificationUnavailableError):
        require_verified("example.com", store=store, resolvers=resolvers, lookup=lambda h: [])


def test_invalid_input_is_rejected(store: DomainStore) -> None:
    with pytest.raises(InvalidDomainError):
        require_verified(
            "co.kr", store=store, resolvers=[FakeResolver("a"), FakeResolver("b")], lookup=_never
        )


def test_public_address_helper() -> None:
    assert is_public_address("93.184.216.34")
    assert is_public_address("2606:4700:4700::1111")
    assert not is_public_address("192.168.1.1")


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.1",
        "169.254.169.254",
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "ff02::1",
        "::ffff:10.0.0.1",
        "::127.0.0.1",
        "64:ff9b::a00:1",  # NAT64 form of 10.0.0.1
        "64:ff9b::a9fe:a9fe",  # NAT64 form of 169.254.169.254
        "64:ff9b:1::a00:1",
    ],
)
def test_non_public_addresses_are_refused(address: str) -> None:
    assert not is_public_address(address)


def test_nat64_form_of_a_public_address_is_allowed() -> None:
    assert is_public_address("64:ff9b::5db8:d822")  # 93.184.216.34


def test_verified_target_cannot_be_built_by_hand() -> None:
    with pytest.raises(TypeError):
        VerifiedTarget(
            host="example.com",
            domain="example.com",
            addresses=("93.184.216.34",),
            checked_at=NOW,
            _seal=object(),
        )
