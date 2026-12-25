"""Run the DBMS audit against one database and render the result.

The audit judges the KISA DBMS items that target the connected product. PostgreSQL and MySQL
are judged so far. Items the guide does not list for that product are left "not applicable";
items it lists but webposture does not judge yet are left "could not check" with a note.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from webposture import __version__
from webposture.dbaudit import mysql, postgres
from webposture.dbaudit.client import DbClient
from webposture.dbaudit.model import (
    AUDITED_CODES,
    DB_ITEMS,
    TOTAL_GUIDE_ITEMS,
    DbAudit,
    DbFinding,
    Product,
    finding,
    not_applicable,
    product_label,
)
from webposture.i18n import get_language, tr
from webposture.serverside.model import ItemStatus

Check = Callable[[DbClient], DbFinding]

CHECKS_BY_PRODUCT: dict[Product, dict[str, Check]] = {
    Product.POSTGRESQL: postgres.CHECKS,
    Product.MYSQL: mysql.CHECKS,
}


def _guarded(code: str, check: Check, client: DbClient) -> DbFinding:
    """One finding. Any error while judging the item costs that item only, not the run."""
    try:
        return check(client)
    except Exception as exc:
        return finding(
            code,
            ItemStatus.UNKNOWN,
            tr(
                f"점검 중 오류가 나 판정하지 못했습니다: {exc}",
                f"The check could not be run: {exc}",
            ),
        )


def run_db_audit(client: DbClient) -> DbAudit:
    """Audit the connected database. The product comes from the client."""
    product = client.product
    try:
        version = client.server_version()
    except Exception:
        version = ""
    checks = CHECKS_BY_PRODUCT.get(product, {})
    findings: list[DbFinding] = []
    for code in AUDITED_CODES:
        item = DB_ITEMS[code]
        if product not in item.products:
            findings.append(
                not_applicable(
                    code,
                    tr(
                        f"{product_label(product)} 대상 항목이 아닙니다.",
                        f"Not in scope for {product_label(product)}.",
                    ),
                )
            )
            continue
        check = checks.get(code)
        if check is None:
            findings.append(
                finding(
                    code,
                    ItemStatus.UNKNOWN,
                    tr(
                        "이 제품의 대상이지만 아직 점검을 만들지 않았습니다.",
                        "In scope for this product, but webposture does not judge it yet.",
                    ),
                )
            )
            continue
        findings.append(_guarded(code, check, client))

    in_scope = [c for c in AUDITED_CODES if product in DB_ITEMS[c].products]
    built = [c for c in in_scope if c in checks]
    notes = [
        tr(
            f"{product_label(product)}를 점검했습니다. KISA DBMS 장 {TOTAL_GUIDE_ITEMS}개 항목 중 "
            f"이 제품 대상은 {len(in_scope)}개이고, 그중 {len(built)}개를 판정했습니다. "
            "다른 제품(Oracle·MS-SQL·Altibase·Tibero·Cubrid)은 실제 서버나 샘플이 있어야 "
            "점검할 수 있어 아직 판정하지 않습니다.",
            f"Judged {product_label(product)}. Of the {TOTAL_GUIDE_ITEMS} KISA DBMS items, "
            f"{len(in_scope)} are in scope for this product and {len(built)} were judged. "
            "The other products (Oracle, MS-SQL, Altibase, Tibero, Cubrid) need a real server "
            "or a sample and are not judged yet.",
        )
    ]
    order = list(AUDITED_CODES)
    findings.sort(key=lambda f: order.index(f.code))
    return DbAudit(
        tool_version=__version__,
        audited_at=datetime.now(UTC),
        language=get_language(),
        product=str(product),
        server_version=version,
        findings=tuple(findings),
        notes=tuple(notes),
    )


def render_db_audit(audit: DbAudit) -> str:
    """The audit as the JSON document ``webposture db-audit`` writes."""
    return audit.model_dump_json(indent=2) + "\n"
