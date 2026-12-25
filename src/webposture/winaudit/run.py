"""Run the Windows audit against this host and render the result.

The audit judges the KISA Windows server items that webposture builds. The account-management
category (W-01 to W-14) is built; the other categories are left "could not check" with a note
until they are built. Any error while judging one item costs that item only, not the run.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from webposture import __version__
from webposture.i18n import get_language, tr
from webposture.serverside.model import ItemStatus
from webposture.winaudit import account, service
from webposture.winaudit.collector import Collector
from webposture.winaudit.model import (
    AUDITED_CODES,
    TOTAL_GUIDE_ITEMS,
    WinAudit,
    WinFinding,
    finding,
)

Check = Callable[[Collector], WinFinding]

CHECKS: dict[str, Check] = {**account.CHECKS, **service.CHECKS}


def _guarded(code: str, check: Check, collector: Collector) -> WinFinding:
    try:
        return check(collector)
    except Exception as exc:
        return finding(
            code,
            ItemStatus.UNKNOWN,
            tr(
                f"점검 중 오류가 나 판정하지 못했습니다: {exc}",
                f"The check could not be run: {exc}",
            ),
        )


def run_windows_audit(collector: Collector) -> WinAudit:
    """Audit this Windows host with the given collector."""
    try:
        os_version = collector.os_version()
    except Exception:
        os_version = ""
    findings: list[WinFinding] = []
    for code in AUDITED_CODES:
        check = CHECKS.get(code)
        if check is None:
            findings.append(
                finding(
                    code,
                    ItemStatus.UNKNOWN,
                    tr(
                        "아직 점검을 만들지 않은 항목입니다.",
                        "webposture does not judge this item yet.",
                    ),
                )
            )
            continue
        findings.append(_guarded(code, check, collector))

    built = [c for c in AUDITED_CODES if c in CHECKS]
    notes = [
        tr(
            f"KISA Windows 서버 장 {TOTAL_GUIDE_ITEMS}개 항목 중 "
            f"{len(built)}개(계정·서비스 관리)를 판정했습니다. "
            "나머지 범주(패치·로그·보안 관리)는 아직 만들지 않아 '점검 불가'로 둡니다.",
            f"Of the {TOTAL_GUIDE_ITEMS} KISA Windows server items, {len(built)} were judged "
            "(account and service management). The other categories (patch, log and security "
            "management) are not built yet and are left 'could not check'.",
        )
    ]
    order = list(AUDITED_CODES)
    findings.sort(key=lambda f: order.index(f.code))
    return WinAudit(
        tool_version=__version__,
        audited_at=datetime.now(UTC),
        language=get_language(),
        os_version=os_version,
        findings=tuple(findings),
        notes=tuple(notes),
    )


def render_windows_audit(audit: WinAudit) -> str:
    """The audit as the JSON document ``webposture windows-audit`` writes."""
    return audit.model_dump_json(indent=2) + "\n"
