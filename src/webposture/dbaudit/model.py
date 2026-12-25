"""What a DBMS audit records: one finding per KISA DBMS item.

The verdict vocabulary (:class:`ItemStatus`, its label, and the evidence cutter) is shared
with the server-side inspection and the OS audit. A DBMS finding is its own model, like the
OS audit's. The guide's importance is reused from the OS audit.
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

AUDIT_KIND: Final = "webposture-db-audit"
AUDIT_SCHEMA_VERSION: Final = "0.1"

TOTAL_GUIDE_ITEMS: Final = 26
"""The DBMS chapter has 26 items (D-01 to D-26)."""


class Category(StrEnum):
    """The guide's grouping of the DBMS items."""

    ACCOUNT = "account"
    ACCESS = "access"
    OPTION = "option"
    PATCH = "patch"


def category_label(category: Category) -> str:
    return {
        Category.ACCOUNT: tr("계정 관리", "Account management"),
        Category.ACCESS: tr("접근 관리", "Access management"),
        Category.OPTION: tr("옵션 관리", "Option management"),
        Category.PATCH: tr("패치 관리", "Patch management"),
    }[category]


class Product(StrEnum):
    """A DBMS product the guide covers. webposture judges POSTGRESQL and MYSQL so far."""

    ORACLE = "oracle"
    MSSQL = "mssql"
    MYSQL = "mysql"
    ALTIBASE = "altibase"
    TIBERO = "tibero"
    POSTGRESQL = "postgresql"
    CUBRID = "cubrid"
    WINDOWS = "windows"


BUILT_PRODUCTS: Final[tuple[Product, ...]] = (Product.POSTGRESQL, Product.MYSQL)
"""The products webposture can judge today."""


def product_label(product: Product) -> str:
    return {
        Product.ORACLE: "Oracle",
        Product.MSSQL: "MS-SQL",
        Product.MYSQL: "MySQL",
        Product.ALTIBASE: "Altibase",
        Product.TIBERO: "Tibero",
        Product.POSTGRESQL: "PostgreSQL",
        Product.CUBRID: "Cubrid",
        Product.WINDOWS: "Windows",
    }[product]


class DbItem(BaseModel):
    """One KISA DBMS item: what it is, not the verdict on it."""

    model_config = ConfigDict(frozen=True)

    code: str
    importance: Importance
    category: Category
    name_ko: str
    name_en: str
    products: tuple[Product, ...]

    @property
    def title(self) -> str:
        return self.name_ko if get_language() == "ko" else self.name_en


def _load_items() -> dict[str, DbItem]:
    """The DBMS items, from the data file. The names are webposture's own wording, not the
    guide's text."""
    text = resources.files("webposture.standards").joinpath("kisa_dbms.yaml").read_text("utf-8")
    loaded: dict[str, Any] = yaml.safe_load(text)
    items: dict[str, DbItem] = {}
    for code, spec in loaded["items"].items():
        items[code] = DbItem(
            code=code,
            importance=Importance(spec["importance"]),
            category=Category(spec["category"]),
            name_ko=spec["name"],
            name_en=spec["name_en"],
            products=tuple(Product(p) for p in spec["products"]),
        )
    return items


DB_ITEMS: Final[dict[str, DbItem]] = _load_items()

AUDITED_CODES: Final[tuple[str, ...]] = tuple(DB_ITEMS)


class DbFinding(BaseModel):
    """The verdict on one DBMS item."""

    model_config = ConfigDict(frozen=True)

    code: str
    status: ItemStatus
    summary: str
    evidence: tuple[str, ...] = ()
    """The settings and privilege facts the verdict rests on. Password hashes, connection
    strings and other secret values are never copied here."""


class DbAudit(BaseModel):
    """The result of ``webposture db-audit``."""

    kind: Literal["webposture-db-audit"] = AUDIT_KIND
    schema_version: str = AUDIT_SCHEMA_VERSION
    tool_version: str
    audited_at: datetime
    language: str
    product: str
    """The DBMS product judged (e.g. ``postgresql``)."""

    server_version: str
    """The server version string the database reported. It carries no secret."""

    findings: tuple[DbFinding, ...] = ()
    notes: tuple[str, ...] = Field(default=())


def finding(
    code: str, status: ItemStatus, summary: str, evidence: list[str] | None = None
) -> DbFinding:
    return DbFinding(code=code, status=status, summary=summary, evidence=cut(evidence or []))


def review(code: str, summary: str, evidence: list[str] | None = None) -> DbFinding:
    return finding(code, ItemStatus.REVIEW, summary, evidence)


def not_applicable(code: str, summary: str) -> DbFinding:
    return finding(code, ItemStatus.NOT_APPLICABLE, summary)


def db_hold_back(result: DbFinding, gaps: list[str]) -> DbFinding:
    """A pass that rests on a catalog or setting that could not be read becomes "could not
    check". ``gaps`` names what could not be read. Any fail or review stands."""
    from webposture.serverside.model import redact

    if not gaps or result.status not in {ItemStatus.PASS, ItemStatus.NOT_APPLICABLE}:
        return result
    reasons = redact("; ".join(gaps[:3]))
    return DbFinding(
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
