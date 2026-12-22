"""Local record of verification tokens and verified domains (``~/.webposture/domains.json``)."""

from __future__ import annotations

import json
import os
import tempfile
from datetime import datetime
from pathlib import Path

from pydantic import BaseModel

from webposture.i18n import tr
from webposture.ownership.token import new_token

STORE_SCHEMA_VERSION = 1
HOME_ENV = "WEBPOSTURE_HOME"


def default_home() -> Path:
    """Directory for webposture's local state. ``WEBPOSTURE_HOME`` overrides ``~/.webposture``."""
    override = os.environ.get(HOME_ENV)
    return Path(override) if override else Path.home() / ".webposture"


class StoreError(Exception):
    """The local store exists but cannot be read."""


class DomainRecord(BaseModel):
    domain: str
    token: str
    created_at: datetime
    verified_at: datetime | None = None

    @property
    def verified(self) -> bool:
        return self.verified_at is not None


class DomainStore:
    """JSON file holding one :class:`DomainRecord` per registrable domain."""

    def __init__(self, path: Path | None = None) -> None:
        self.path = path if path is not None else default_home() / "domains.json"

    def get(self, domain: str) -> DomainRecord | None:
        return self._load().get(domain)

    def all(self) -> list[DomainRecord]:
        return sorted(self._load().values(), key=lambda record: record.domain)

    def start(self, domain: str, now: datetime) -> DomainRecord:
        """Return the record for ``domain``, creating a token the first time.

        Running it again keeps the existing token, so a TXT record that is already in DNS
        stays valid.
        """
        records = self._load()
        record = records.get(domain)
        if record is None:
            record = DomainRecord(domain=domain, token=new_token(), created_at=now)
            records[domain] = record
            self._save(records)
        return record

    def mark_verified(self, domain: str, when: datetime) -> DomainRecord:
        records = self._load()
        record = records[domain].model_copy(update={"verified_at": when})
        records[domain] = record
        self._save(records)
        return record

    def _load(self) -> dict[str, DomainRecord]:
        if not self.path.exists():
            return {}
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            return {
                domain: DomainRecord.model_validate(value)
                for domain, value in raw["domains"].items()
            }
        except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
            # ValueError covers both broken JSON and pydantic's ValidationError.
            raise StoreError(
                tr(
                    f"인증 기록 파일({self.path})을 읽지 못했습니다. "
                    "파일이 손상됐을 수 있습니다. "
                    "파일을 지우고 `webposture verify start`부터 다시 하면 됩니다.",
                    f"Could not read the verification record file ({self.path}). "
                    "The file may be corrupted. "
                    "Delete the file and start again from `webposture verify start`.",
                )
            ) from exc

    def _save(self, records: dict[str, DomainRecord]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        payload = {
            "schema_version": STORE_SCHEMA_VERSION,
            "domains": {
                domain: record.model_dump(mode="json") for domain, record in records.items()
            },
        }
        # Write to a temporary file first so a crash never leaves a half-written store.
        # mkstemp creates the file readable by the owner only, which is what a token file needs.
        fd, tmp_name = tempfile.mkstemp(dir=self.path.parent, prefix=".domains-", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
            os.replace(tmp_name, self.path)
        except BaseException:
            Path(tmp_name).unlink(missing_ok=True)
            raise
