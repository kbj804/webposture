"""What a network-device audit records: one finding per KISA network item.

The verdict vocabulary (:class:`~webposture.serverside.model.ItemStatus`, its label and the
evidence cutter) is shared with the server-side inspection. The guide's network-device
chapter has 38 items, N-01 to N-38; this module judges a saved device configuration, so a
finding has no server kind and is its own model.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from importlib import resources
from typing import Any, Final, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from webposture.i18n import get_language, tr
from webposture.serverside.model import ItemStatus, cut

NET_AUDIT_KIND: Final = "webposture-net-audit"
NET_AUDIT_SCHEMA_VERSION: Final = "0.1"

TOTAL_GUIDE_ITEMS: Final = 38
"""The network-device chapter has 38 items; this module judges the ones in :data:`NET_ITEMS`."""


class Importance(StrEnum):
    """The guide's importance for an item."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Category(StrEnum):
    """The guide's grouping of the network-device items."""

    ACCOUNT = "account"
    ACCESS = "access"
    PATCH = "patch"
    LOG = "log"
    FUNCTION = "function"


class Vendor(StrEnum):
    """The device family a configuration is read as. Only Cisco IOS is judged so far; the
    others are named in the guide but need their own parser."""

    CISCO = "cisco"
    ALTEON = "alteon"
    PASSPORT = "passport"
    JUNIPER = "juniper"
    PIOLINK = "piolink"
    OTHER = "other"


BUILT_VENDORS: Final[tuple[Vendor, ...]] = (Vendor.CISCO,)
"""The vendors whose configuration this module can judge today."""


def vendor_label(vendor: Vendor) -> str:
    return {
        Vendor.CISCO: "Cisco IOS",
        Vendor.ALTEON: "Radware Alteon",
        Vendor.PASSPORT: "Nortel Passport",
        Vendor.JUNIPER: "Juniper Junos",
        Vendor.PIOLINK: "PIOLINK PLOS",
        Vendor.OTHER: tr("기타", "other"),
    }[vendor]


def category_label(category: Category) -> str:
    return {
        Category.ACCOUNT: tr("계정 관리", "Account management"),
        Category.ACCESS: tr("접근 관리", "Access management"),
        Category.PATCH: tr("패치 관리", "Patch management"),
        Category.LOG: tr("로그 관리", "Log management"),
        Category.FUNCTION: tr("기능 관리", "Function management"),
    }[category]


class NetItem(BaseModel):
    """One KISA network-device item: what it is, not the verdict on it."""

    model_config = ConfigDict(frozen=True)

    code: str
    importance: Importance
    category: Category
    name_ko: str
    name_en: str

    @property
    def title(self) -> str:
        return self.name_ko if get_language() == "ko" else self.name_en


def _load_items() -> dict[str, NetItem]:
    """The items this module judges, from the data file. The names are webposture's own
    wording, not the guide's text."""
    text = resources.files("webposture.standards").joinpath("kisa_network.yaml").read_text("utf-8")
    loaded: dict[str, Any] = yaml.safe_load(text)
    items: dict[str, NetItem] = {}
    for code, spec in loaded["items"].items():
        items[code] = NetItem(
            code=code,
            importance=Importance(spec["importance"]),
            category=Category(spec["category"]),
            name_ko=spec["name"],
            name_en=spec["name_en"],
        )
    return items


NET_ITEMS: Final[dict[str, NetItem]] = _load_items()

AUDITED_CODES: Final[tuple[str, ...]] = tuple(NET_ITEMS)


class NetFinding(BaseModel):
    """The verdict on one network-device item."""

    model_config = ConfigDict(frozen=True)

    code: str
    status: ItemStatus
    summary: str
    evidence: tuple[str, ...] = ()
    """The configuration lines the verdict rests on. Passwords, SNMP community strings and
    other secrets are never copied here."""


class NetAudit(BaseModel):
    """The result of ``webposture net-audit``."""

    kind: Literal["webposture-net-audit"] = NET_AUDIT_KIND
    schema_version: str = NET_AUDIT_SCHEMA_VERSION
    tool_version: str
    audited_at: datetime
    language: str
    vendor: str
    """The device family the configuration was read as (e.g. ``cisco``)."""

    source: str
    """A label for the configuration that was read (the file name), not its contents."""

    findings: tuple[NetFinding, ...] = ()
    notes: tuple[str, ...] = Field(default=())


def finding(
    code: str, status: ItemStatus, summary: str, evidence: list[str] | None = None
) -> NetFinding:
    # Mask every evidence line here, so a check that forgot to mask cannot leak a secret.
    from webposture.netaudit.config import mask_secret

    masked = [mask_secret(line) for line in (evidence or [])]
    return NetFinding(code=code, status=status, summary=summary, evidence=cut(masked))


def review(code: str, summary: str, evidence: list[str] | None = None) -> NetFinding:
    return finding(code, ItemStatus.REVIEW, summary, evidence)
