"""What a Windows audit records: one finding per KISA Windows server item.

The verdict vocabulary (:class:`ItemStatus`, its label, and the evidence cutter) is shared
with the server-side inspection, the OS audit and the DBMS audit. The guide's importance is
reused from the OS audit.
"""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from importlib import resources
from typing import Any, Final, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from webposture.i18n import get_language, tr
from webposture.osaudit.model import Importance
from webposture.serverside.model import ItemStatus, cut

AUDIT_KIND: Final = "webposture-windows-audit"
AUDIT_SCHEMA_VERSION: Final = "0.1"

TOTAL_GUIDE_ITEMS: Final = 64
"""The Windows server chapter has 64 items (W-01 to W-64)."""


class Category(StrEnum):
    """The guide's grouping of the Windows server items."""

    ACCOUNT = "account"
    SERVICE = "service"
    PATCH = "patch"
    LOG = "log"
    SECURITY = "security"


def category_label(category: Category) -> str:
    return {
        Category.ACCOUNT: tr("계정 관리", "Account management"),
        Category.SERVICE: tr("서비스 관리", "Service management"),
        Category.PATCH: tr("패치 관리", "Patch management"),
        Category.LOG: tr("로그 관리", "Log management"),
        Category.SECURITY: tr("보안 관리", "Security management"),
    }[category]


class WinItem(BaseModel):
    """One KISA Windows item: what it is, not the verdict on it."""

    model_config = ConfigDict(frozen=True)

    code: str
    importance: Importance
    category: Category
    name_ko: str
    name_en: str

    @property
    def title(self) -> str:
        return self.name_ko if get_language() == "ko" else self.name_en


def _load_items() -> dict[str, WinItem]:
    """The Windows items, from the data file. The names are webposture's own wording, not the
    guide's text."""
    text = resources.files("webposture.standards").joinpath("kisa_windows.yaml").read_text("utf-8")
    loaded: dict[str, Any] = yaml.safe_load(text)
    items: dict[str, WinItem] = {}
    for code, spec in loaded["items"].items():
        items[code] = WinItem(
            code=code,
            importance=Importance(spec["importance"]),
            category=Category(spec["category"]),
            name_ko=spec["name"],
            name_en=spec["name_en"],
        )
    return items


WIN_ITEMS: Final[dict[str, WinItem]] = _load_items()

AUDITED_CODES: Final[tuple[str, ...]] = tuple(WIN_ITEMS)


class WinFinding(BaseModel):
    """The verdict on one Windows item."""

    model_config = ConfigDict(frozen=True)

    code: str
    status: ItemStatus
    summary: str
    evidence: tuple[str, ...] = ()
    """The settings and account facts the verdict rests on. Password hashes, SNMP community
    strings and other secret values are never copied here."""


class WinAudit(BaseModel):
    """The result of ``webposture windows-audit``."""

    kind: Literal["webposture-windows-audit"] = AUDIT_KIND
    schema_version: str = AUDIT_SCHEMA_VERSION
    tool_version: str
    audited_at: datetime
    language: str
    os_version: str
    """The Windows version string the host reported. It carries no secret."""

    findings: tuple[WinFinding, ...] = ()
    notes: tuple[str, ...] = Field(default=())


def finding(
    code: str, status: ItemStatus, summary: str, evidence: list[str] | None = None
) -> WinFinding:
    return WinFinding(code=code, status=status, summary=summary, evidence=cut(evidence or []))


def review(code: str, summary: str, evidence: list[str] | None = None) -> WinFinding:
    return finding(code, ItemStatus.REVIEW, summary, evidence)


def not_applicable(code: str, summary: str) -> WinFinding:
    return finding(code, ItemStatus.NOT_APPLICABLE, summary)


def win_hold_back(result: WinFinding, gaps: list[str]) -> WinFinding:
    """A pass that rests on a setting that could not be read becomes "could not check".
    ``gaps`` names what could not be read. Any fail or review stands."""
    from webposture.serverside.model import redact

    if not gaps or result.status not in {ItemStatus.PASS, ItemStatus.NOT_APPLICABLE}:
        return result
    reasons = redact("; ".join(gaps[:3]))
    return WinFinding(
        code=result.code,
        status=ItemStatus.UNKNOWN,
        summary=tr(
            f"점검에 필요한 정보를 읽지 못해 양호로 판정하지 않았습니다({reasons}). "
            f"읽은 범위에서는 다음과 같습니다: {result.summary}",
            f"Information needed for the check could not be read, so the item is not judged a "
            f"pass ({reasons}). Within what was read: {result.summary}",
        ),
        evidence=result.evidence,
    )
