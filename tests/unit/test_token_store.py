import json
import stat
from pathlib import Path

from conftest import NOW

from webposture.ownership.store import DomainStore
from webposture.ownership.token import new_token, record_name, record_value


def test_token_is_random_and_long_enough() -> None:
    first, second = new_token(), new_token()
    assert first != second
    assert len(first) >= 43  # 32 bytes, url-safe base64 without padding


def test_record_name_and_value() -> None:
    assert record_name("example.com") == "_webposture.example.com"
    # DNS carries the SHA-256 of the token, never the token itself.
    assert (
        record_value("abc")
        == "webposture-verify=ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_public_record_does_not_reveal_the_token() -> None:
    token = new_token()
    assert token not in record_value(token)


def test_start_is_idempotent(store: DomainStore) -> None:
    first = store.start("example.com", NOW)
    again = store.start("example.com", NOW)
    assert first.token == again.token
    assert not first.verified


def test_mark_verified_persists(store: DomainStore, home: Path) -> None:
    store.start("example.com", NOW)
    store.mark_verified("example.com", NOW)

    reloaded = DomainStore().get("example.com")
    assert reloaded is not None
    assert reloaded.verified_at == NOW
    assert [record.domain for record in DomainStore().all()] == ["example.com"]

    raw = json.loads((home / "domains.json").read_text(encoding="utf-8"))
    assert raw["schema_version"] == 1


def test_store_file_is_private(store: DomainStore, home: Path) -> None:
    store.start("example.com", NOW)
    mode = stat.S_IMODE((home / "domains.json").stat().st_mode)
    assert mode == 0o600


def test_unknown_domain(store: DomainStore) -> None:
    assert store.get("example.com") is None
    assert store.all() == []
