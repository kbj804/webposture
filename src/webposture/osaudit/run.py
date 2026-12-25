"""Run the Unix audit on this host and render the result.

All five categories of the Unix chapter are judged (account U-01 to U-13, file and directory
U-14 to U-33, service U-34 to U-63, patch U-64, log U-65 to U-67), and only on Linux. On
another operating system the items are left "could not check"; the guide also covers Solaris,
AIX and HP-UX, which are not read yet.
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
    OsFinding,
    category_label,
    finding,
    os_hold_back,
)
from webposture.serverside.model import ItemStatus

Check = Callable[[Facts], OsFinding]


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
    notes: list[str] = []
    findings: list[OsFinding] = []
    if name != "Linux":
        notes.append(
            tr(
                f"이 점검은 아직 Linux만 판정합니다. 현재 OS({name})의 항목은 점검 불가로 둡니다.",
                f"This audit judges only Linux so far. On the current OS ({name}) the items "
                "are left 'could not check'.",
            )
        )
        for code in AUDITED_CODES:
            findings.append(
                finding(
                    code,
                    ItemStatus.UNKNOWN,
                    tr(
                        "Linux가 아니어서 점검하지 않았습니다.",
                        "Not judged: the host is not Linux.",
                    ),
                )
            )
    else:
        facts = load(root)
        all_checks = (*accounts.CHECKS, *files.CHECKS, *services.CHECKS, *logs.CHECKS)
        for code, check, needed in all_checks:
            result = _guarded(code, check, facts)
            findings.append(os_hold_back(result, facts.unreadable(*needed)))
        done = len(AUDITED_CODES)
        covered = [c for c in Category if any(OS_ITEMS[k].category == c for k in AUDITED_CODES)]
        missing = [c for c in Category if c not in covered]
        # category_label follows the active language, so one pair of labels fits both arms.
        covered_label = ", ".join(category_label(c) for c in covered)
        missing_label = ", ".join(category_label(c) for c in missing)
        if missing:
            notes.append(
                tr(
                    f"{covered_label} 분야 {done}개 항목을 점검했습니다. Unix 장 전체 "
                    f"{TOTAL_GUIDE_ITEMS}개 중 나머지 분야({missing_label})는 아직 점검하지 "
                    "않습니다.",
                    f"Judged {done} items in: {covered_label}. Of the {TOTAL_GUIDE_ITEMS} Unix "
                    f"items, the other categories ({missing_label}) are not judged yet.",
                )
            )
        else:
            notes.append(
                tr(
                    f"Unix 서버 장 전체 {done}개 항목을 점검했습니다(Linux 기준). 다른 OS"
                    "(Solaris·AIX·HP-UX)는 아직 점검하지 않습니다.",
                    f"Judged all {done} items of the Unix server chapter (on Linux). The other "
                    "operating systems (Solaris, AIX, HP-UX) are not judged yet.",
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
