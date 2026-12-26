"""Run the Unix audit on this host and render the result.

On Linux all five categories of the Unix chapter are judged (account U-01 to U-13, file and
directory U-14 to U-33, service U-34 to U-63, patch U-64, log U-65 to U-67). The guide treats
Solaris, AIX and HP-UX as the same chapter with per-OS files and commands; on those families
the categories ported so far (see ``PORTED_BY_FAMILY``) are judged and the rest are left
"could not check". On any other operating system every item is left "could not check".
"""

from __future__ import annotations

import platform
import socket
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from webposture import __version__
from webposture.i18n import get_language, tr
from webposture.osaudit import accounts, files, logs, services
from webposture.osaudit.facts import Facts, load
from webposture.osaudit.model import (
    AUDITED_CODES,
    OS_ITEMS,
    TOTAL_GUIDE_ITEMS,
    Category,
    OsAudit,
    OsFamily,
    OsFinding,
    category_label,
    family_label,
    finding,
    os_family,
    os_hold_back,
)
from webposture.serverside.model import ItemStatus

Check = Callable[[Facts], OsFinding]

# Categories judged on the Unix families other than Linux, as they are ported one by one.
# Linux judges every category; the others judge these, and leave the rest "could not check".
_ALL = {Category.ACCOUNT, Category.FILE, Category.SERVICE, Category.PATCH, Category.LOG}
PORTED_BY_FAMILY: dict[OsFamily, set[Category]] = {
    OsFamily.SOLARIS: _ALL,
    OsFamily.AIX: _ALL,
    OsFamily.HPUX: _ALL,
}


def _guarded(code: str, check: Check, facts: Facts) -> OsFinding:
    """One finding. Any error while judging the item costs that item only, not the run."""
    try:
        return check(facts)
    except Exception as exc:
        return finding(
            code,
            ItemStatus.UNKNOWN,
            tr(
                f"점검 중 오류가 나 판정하지 못했습니다: {exc}",
                f"The check could not be run: {exc}",
            ),
        )


def run_audit(root: Path | str = "/", *, os_name: str | None = None) -> OsAudit:
    """Audit the host rooted at ``root``. ``os_name`` overrides the detected OS (for tests)."""
    name = os_name or platform.system()
    family = os_family(name)
    notes: list[str] = []
    findings: list[OsFinding] = []
    if family is OsFamily.OTHER:
        notes.append(
            tr(
                f"이 점검은 Unix 계열(Linux·Solaris·AIX·HP-UX)만 판정합니다. 현재 OS({name})의 "
                "항목은 점검 불가로 둡니다.",
                f"This audit judges the Unix family only (Linux, Solaris, AIX, HP-UX). On the "
                f"current OS ({name}) the items are left 'could not check'.",
            )
        )
        for code in AUDITED_CODES:
            findings.append(
                finding(
                    code,
                    ItemStatus.UNKNOWN,
                    tr(
                        "Unix 계열이 아니어서 점검하지 않았습니다.",
                        "Not judged: the host is not a supported Unix family.",
                    ),
                )
            )
    else:
        facts = load(root, family=family)
        ported = PORTED_BY_FAMILY.get(family)  # None means Linux: every category
        all_checks = (*accounts.CHECKS, *files.CHECKS, *services.CHECKS, *logs.CHECKS)
        by_code = {code: (check, needed) for code, check, needed in all_checks}
        for code in AUDITED_CODES:
            if ported is not None and OS_ITEMS[code].category not in ported:
                findings.append(
                    finding(
                        code,
                        ItemStatus.UNKNOWN,
                        tr(
                            f"이 분야는 아직 {family_label(family)}에서 판정하지 않습니다.",
                            f"This category is not judged on {family_label(family)} yet.",
                        ),
                    )
                )
                continue
            check, needed = by_code[code]
            result = _guarded(code, check, facts)
            findings.append(os_hold_back(result, facts.unreadable(*needed)))
        judged_categories = [
            c
            for c in Category
            if (ported is None or c in ported)
            and any(OS_ITEMS[k].category == c for k in AUDITED_CODES)
        ]
        missing = [c for c in Category if c not in judged_categories]
        done = sum(1 for k in AUDITED_CODES if OS_ITEMS[k].category in judged_categories)
        # category_label follows the active language, so one pair of labels fits every arm.
        covered_label = ", ".join(category_label(c) for c in judged_categories)
        missing_label = ", ".join(category_label(c) for c in missing)
        if missing:
            notes.append(
                tr(
                    f"{family_label(family)}에서 {covered_label} 분야 {done}개 항목을 "
                    f"점검했습니다. Unix 장 전체 {TOTAL_GUIDE_ITEMS}개 중 나머지 "
                    f"분야({missing_label})는 아직 이 OS에서 판정하지 않습니다.",
                    f"On {family_label(family)}, judged {done} items in: {covered_label}. Of "
                    f"the {TOTAL_GUIDE_ITEMS} Unix items, the other categories ({missing_label}) "
                    "are not judged on this OS yet.",
                )
            )
        else:
            notes.append(
                tr(
                    f"{family_label(family)}에서 Unix 서버 장 전체 {done}개 항목을 점검했습니다.",
                    f"On {family_label(family)}, judged all {done} items of the Unix server "
                    "chapter.",
                )
            )

    order = list(AUDITED_CODES)
    findings.sort(key=lambda f: order.index(f.code))
    return OsAudit(
        tool_version=__version__,
        audited_at=datetime.now(UTC),
        language=get_language(),
        hostname=socket.gethostname(),
        os_name=name,
        findings=tuple(findings),
        notes=tuple(notes),
    )


def render_audit(audit: OsAudit) -> str:
    """The audit as the JSON document ``webposture audit`` writes."""
    return audit.model_dump_json(indent=2) + "\n"
