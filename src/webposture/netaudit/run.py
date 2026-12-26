"""Run the network-device audit on a saved configuration and render the result.

Only Cisco IOS is judged. The configuration is read from a file; nothing is sent over the
network. A ``show running-config`` omits most defaults, so when the input is not
``show running-config all`` a note says so: for a feature on by default, the absence of its
disabling line is read as a fail, following the guide's per-item defaults.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from webposture import __version__
from webposture.i18n import get_language, tr
from webposture.netaudit import cisco
from webposture.netaudit.config import CiscoConfig
from webposture.netaudit.model import (
    AUDITED_CODES,
    TOTAL_GUIDE_ITEMS,
    NetAudit,
    NetFinding,
    Vendor,
    finding,
    vendor_label,
)
from webposture.serverside.model import ItemStatus

Check = Callable[[CiscoConfig], NetFinding]


def _guarded(code: str, check: Check, cfg: CiscoConfig) -> NetFinding:
    """One finding. Any error while judging an item costs that item only, not the run."""
    try:
        return check(cfg)
    except Exception as exc:  # pragma: no cover - defensive
        return finding(
            code,
            ItemStatus.UNKNOWN,
            tr(
                f"점검 중 오류가 나 판정하지 못했습니다: {exc}",
                f"The check could not be run: {exc}",
            ),
        )


def run_net_audit(
    config_text: str, *, vendor: Vendor = Vendor.CISCO, source: str = "config"
) -> NetAudit:
    """Audit a saved device configuration. Only Cisco IOS is judged today."""
    notes: list[str] = []
    findings: list[NetFinding] = []

    if vendor is not Vendor.CISCO:
        notes.append(
            tr(
                f"{vendor_label(vendor)} 설정은 아직 판정하지 않습니다. 현재는 Cisco IOS만 "
                "지원합니다.",
                f"{vendor_label(vendor)} configurations are not judged yet; only Cisco IOS is "
                "supported today.",
            )
        )
        for code in AUDITED_CODES:
            findings.append(
                finding(
                    code,
                    ItemStatus.UNKNOWN,
                    tr(
                        f"{vendor_label(vendor)}는 아직 판정하지 않습니다.",
                        f"{vendor_label(vendor)} is not judged yet.",
                    ),
                )
            )
    else:
        cfg = CiscoConfig.parse(config_text)
        by_code = dict(cisco.CHECKS)
        for code in AUDITED_CODES:
            findings.append(_guarded(code, by_code[code], cfg))
        notes.append(
            tr(
                f"Cisco IOS 설정에서 네트워크 장비 장 {len(AUDITED_CODES)}개 항목을 "
                f"점검했습니다(전체 {TOTAL_GUIDE_ITEMS}개).",
                f"Judged {len(AUDITED_CODES)} network-device items from the Cisco IOS "
                f"configuration (of {TOTAL_GUIDE_ITEMS} in the chapter).",
            )
        )
        if not cfg.has_all:
            notes.append(
                tr(
                    "입력이 'show running-config all'이 아니면 기본값 줄은 생략됩니다. "
                    "기본값이 켜진 기능은 끄는 줄이 없을 때 취약으로 판정했습니다.",
                    "Unless the input is 'show running-config all', default lines are omitted; "
                    "a feature on by default is judged a fail when its disabling line is absent.",
                )
            )
        notes.append(
            tr(
                "비밀번호와 SNMP community 문자열은 결과에 가려서 남겼습니다.",
                "Passwords and SNMP community strings are masked in the result.",
            )
        )

    order = list(AUDITED_CODES)
    findings.sort(key=lambda f: order.index(f.code))
    return NetAudit(
        tool_version=__version__,
        audited_at=datetime.now(UTC),
        language=get_language(),
        vendor=vendor.value,
        source=source,
        findings=tuple(findings),
        notes=tuple(notes),
    )


def render_net_audit(audit: NetAudit) -> str:
    """The audit as the JSON document ``webposture net-audit`` writes."""
    return audit.model_dump_json(indent=2) + "\n"
