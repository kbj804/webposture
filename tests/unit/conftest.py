from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path

import pytest

from naecheck.ownership.dns_verify import DnsLookupError
from naecheck.ownership.store import HOME_ENV, DomainStore

NOW = datetime(2027, 1, 4, 1, 30, tzinfo=UTC)


class FakeResolver:
    """In-memory TXT resolver so no test touches the network."""

    def __init__(
        self, name: str, records: dict[str, list[str]] | None = None, *, fail: bool = False
    ):
        self.name = name
        self.records = records or {}
        self.fail = fail
        self.queries: list[str] = []

    def txt(self, name: str) -> list[str]:
        self.queries.append(name)
        if self.fail:
            raise DnsLookupError(f"{self.name}: timeout")
        return self.records.get(name, [])


@pytest.fixture
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    monkeypatch.setenv(HOME_ENV, str(tmp_path))
    yield tmp_path


@pytest.fixture
def store(home: Path) -> DomainStore:
    return DomainStore()
