"""What a Unix audit records: one finding per KISA Unix item.

The verdict vocabulary (:class:`ItemStatus`, its label, and the evidence cutter) is shared
with the server-side inspection. A finding has no "server kind", so it is its own model
rather than a :class:`~webposture.serverside.model.Verdict`.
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

AUDIT_KIND: Final = "webposture-os-audit"
AUDIT_SCHEMA_VERSION: Final = "0.1"


class Importance(StrEnum):
    """The guide's importance for an item."""

    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Category(StrEnum):
    """The guide's grouping of the Unix items."""

    ACCOUNT = "account"
    FILE = "file"
    SERVICE = "service"
    PATCH = "patch"
    LOG = "log"


class OsFamily(StrEnum):
    """The Unix family the guide treats as one set of 67 items with per-OS commands."""

    LINUX = "linux"
    SOLARIS = "solaris"
    AIX = "aix"
    HPUX = "hpux"
    OTHER = "other"


def os_family(os_name: str) -> OsFamily:
    """The family for a ``platform.system()`` name. Solaris reports ``SunOS``."""
    return {
        "Linux": OsFamily.LINUX,
        "SunOS": OsFamily.SOLARIS,
        "AIX": OsFamily.AIX,
        "HP-UX": OsFamily.HPUX,
    }.get(os_name, OsFamily.OTHER)


def family_label(family: OsFamily) -> str:
    return {
        OsFamily.LINUX: "Linux",
        OsFamily.SOLARIS: "Solaris",
        OsFamily.AIX: "AIX",
        OsFamily.HPUX: "HP-UX",
        OsFamily.OTHER: tr("기타", "other"),
    }[family]


def category_label(category: Category) -> str:
    return {
        Category.ACCOUNT: tr("계정 관리", "Account management"),
        Category.FILE: tr("파일 및 디렉터리 관리", "File and directory management"),
        Category.SERVICE: tr("서비스 관리", "Service management"),
        Category.PATCH: tr("패치 관리", "Patch management"),
        Category.LOG: tr("로그 관리", "Log management"),
    }[category]


class OsItem(BaseModel):
    """One KISA Unix item: what it is, not the verdict on it."""

    model_config = ConfigDict(frozen=True)

    code: str
    importance: Importance
    category: Category
    name_ko: str
    name_en: str

    @property
    def title(self) -> str:
        return self.name_ko if get_language() == "ko" else self.name_en


def _load_items() -> dict[str, OsItem]:
    """The items this module judges, from the data file. The full chapter has 67 items; the
    data file holds the ones webposture judges so far, and more are added as they are built.
    The names are webposture's own wording, not the guide's text."""
    text = resources.files("webposture.standards").joinpath("kisa_unix.yaml").read_text("utf-8")
    loaded: dict[str, Any] = yaml.safe_load(text)
    items: dict[str, OsItem] = {}
    for code, spec in loaded["items"].items():
        items[code] = OsItem(
            code=code,
            importance=Importance(spec["importance"]),
            category=Category(spec["category"]),
            name_ko=spec["name"],
            name_en=spec["name_en"],
        )
    return items


OS_ITEMS: Final[dict[str, OsItem]] = _load_items()

AUDITED_CODES: Final[tuple[str, ...]] = tuple(OS_ITEMS)

TOTAL_GUIDE_ITEMS: Final = 67
"""The Unix chapter has 67 items; this module judges the ones in :data:`OS_ITEMS` so far."""


class OsFinding(BaseModel):
    """The verdict on one Unix item."""

    model_config = ConfigDict(frozen=True)

    code: str
    status: ItemStatus
    summary: str
    evidence: tuple[str, ...] = ()
    """The file modes and configuration lines the verdict rests on. The contents of the
    shadow file and other secrets are never copied here."""


class OsAudit(BaseModel):
    """The result of ``webposture audit``."""

    kind: Literal["webposture-os-audit"] = AUDIT_KIND
    schema_version: str = AUDIT_SCHEMA_VERSION
    tool_version: str
    audited_at: datetime
    language: str
    hostname: str
    """The name of the machine the audit ran on. It is not checked against any domain.
    Empty for a copied tree of settings, which is not that machine."""

    os_name: str
    """The operating system judged (e.g. ``Linux``): the one the host reports, or for a
    copied tree the one its ``/etc/os-release`` names."""

    findings: tuple[OsFinding, ...] = ()
    notes: tuple[str, ...] = Field(default=())


def finding(
    code: str, status: ItemStatus, summary: str, evidence: list[str] | None = None
) -> OsFinding:
    return OsFinding(code=code, status=status, summary=summary, evidence=cut(evidence or []))


def review(code: str, summary: str, evidence: list[str] | None = None) -> OsFinding:
    return finding(code, ItemStatus.REVIEW, summary, evidence)


def os_hold_back(result: OsFinding, gaps: list[str]) -> OsFinding:
    """A pass that rests on a file read only in part, or not at all, becomes "could not
    check". ``gaps`` names what could not be read. Any fail or review stands: what was read
    is enough to fail or to ask for a review, but not to pass."""
    from webposture.serverside.model import redact

    if not gaps or result.status not in {ItemStatus.PASS, ItemStatus.NOT_APPLICABLE}:
        return result
    reasons = redact("; ".join(gaps[:3]))
    return OsFinding(
        code=result.code,
        status=ItemStatus.UNKNOWN,
        summary=tr(
            f"점검에 필요한 파일을 일부 읽지 못해 양호로 판정하지 않았습니다({reasons}). "
            f"읽은 범위에서는 다음과 같습니다: {result.summary}",
            f"A file needed for the check could not be read, so the item is not judged a "
            f"pass ({reasons}). Within what was read: {result.summary}",
        ),
        evidence=result.evidence,
    )


def os_hold_back_copy(result: OsFinding, missing: list[str]) -> OsFinding:
    """A pass judged on a copied tree that lacks a file every host has becomes "could not
    check". ``missing`` names those files. A real host always has them, so their absence
    shows that the copy holds only part of the settings, and a pass that rests on an
    absent file says nothing about the host. Any fail or review stands."""
    if not missing or result.status not in {ItemStatus.PASS, ItemStatus.NOT_APPLICABLE}:
        return result
    names = ", ".join(missing)
    return OsFinding(
        code=result.code,
        status=ItemStatus.UNKNOWN,
        summary=tr(
            f"사본에 이 항목이 읽는 파일({names})이 없어 판정하지 않았습니다. 호스트에 항상 "
            "있는 파일이므로 사본이 설정의 일부만 담은 것으로 봅니다. 이 파일을 포함한 "
            "사본으로 다시 점검하십시오.",
            f"The copy does not hold a file this item reads ({names}), so the item is not "
            "judged. Every host has this file, so the copy is taken to hold only part of "
            "the settings. Audit a copy that holds the file.",
        ),
        evidence=result.evidence,
    )
