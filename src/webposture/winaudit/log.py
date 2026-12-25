"""KISA Windows log-management checks (W-40 to W-43).

Time synchronisation is judged from the W32Time service; the audit policy, event-log
retention and log-file permissions turn on policy that a connection reads only partly (the
advanced audit policy can override the `secedit` values, and the retention-by-days setting
cannot be set on recent Windows), so those are left "needs review" with the facts.
"""

from __future__ import annotations

from webposture.i18n import tr
from webposture.serverside.model import ItemStatus
from webposture.winaudit.collector import Collector
from webposture.winaudit.model import WinFinding, finding, review

_AUDIT_KEYS = (
    "AuditAccountLogon",
    "AuditLogonEvents",
    "AuditPrivilegeUse",
    "AuditPolicyChange",
    "AuditAccountManage",
    "AuditDSAccess",
)


def w40(c: Collector) -> WinFinding:
    values = [(key, c.policy(key)) for key in _AUDIT_KEYS]
    ev = [tr(f"{key} = {value}", f"{key} = {value}") for key, value in values]
    return review(
        "W-40",
        tr(
            "감사 정책이 권고대로인지 확인하세요(고급 감사 정책은 auditpol로 확인).",
            "Review that the audit policy matches the recommendation (confirm the advanced "
            "policy with auditpol).",
        ),
        ev,
    )


def w41(c: Collector) -> WinFinding:
    state = c.service_state("W32Time")
    if state is not None and state[0].lower() == "running":
        return finding(
            "W-41",
            ItemStatus.PASS,
            tr(
                "시각 동기화 서비스가 실행 중입니다.",
                "The time-synchronisation service is running.",
            ),
        )
    return finding(
        "W-41",
        ItemStatus.FAIL,
        tr(
            "시각 동기화 서비스가 실행되고 있지 않습니다.",
            "The time-synchronisation service is not running.",
        ),
    )


def w42(c: Collector) -> WinFinding:
    return review(
        "W-42",
        tr(
            "이벤트 로그 크기가 충분하고 오래된 기록만 덮어쓰는지 확인하세요.",
            "Review that the event logs are large enough and overwrite only old entries.",
        ),
    )


def w43(c: Collector) -> WinFinding:
    return review(
        "W-43",
        tr(
            "로그 폴더에 Everyone 권한이 없는지 확인하세요.",
            "Review that the log folders do not grant access to Everyone.",
        ),
    )


CHECKS = {"W-40": w40, "W-41": w41, "W-42": w42, "W-43": w43}
