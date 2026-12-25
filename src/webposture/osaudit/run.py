"""Run the Unix audit on this host and render the result.

Only the account-management items (U-01 to U-13) are judged so far, and only on Linux. On
another operating system the items are left "could not check"; the guide also covers
Solaris, AIX and HP-UX, which are not read yet.
"""

from __future__ import annotations

import platform
import socket
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from webposture import __version__
from webposture.i18n import get_language, tr
from webposture.osaudit import accounts
from webposture.osaudit.facts import Facts, load
from webposture.osaudit.model import (
    AUDITED_CODES,
    TOTAL_GUIDE_ITEMS,
    OsAudit,
    OsFinding,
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
        for code, check, needed in accounts.CHECKS:
            result = _guarded(code, check, facts)
            findings.append(os_hold_back(result, facts.unreadable(*needed)))
        done = len(AUDITED_CODES)
        notes.append(
            tr(
                f"계정 관리 {done}개 항목을 점검했습니다. Unix 장 전체 {TOTAL_GUIDE_ITEMS}개 중 "
                "나머지 분야(파일·디렉터리, 서비스, 패치, 로그)는 아직 점검하지 않습니다.",
                f"Judged {done} account-management items. Of the {TOTAL_GUIDE_ITEMS} Unix "
                "items, the other categories (file/directory, service, patch, log) are not "
                "judged yet.",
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
