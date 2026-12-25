"""KISA Windows account-management checks (W-01 to W-14).

Each check reads the host through the collector and returns one finding. A value that rests
on a person's judgement (which accounts are necessary, who should hold a logon right) is left
"needs review" with the facts; a concrete policy or registry setting is judged pass or fail.
No password hash or other secret is ever read into the evidence.
"""

from __future__ import annotations

from webposture.i18n import tr
from webposture.serverside.model import ItemStatus
from webposture.winaudit.collector import Collector
from webposture.winaudit.model import WinFinding, finding, review

LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
POLICIES = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"


def _int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def w01(c: Collector) -> WinFinding:
    admin = next((u for u in c.local_users() if u.rid == 500), None)
    if admin is None:
        return review(
            "W-01",
            tr(
                "기본 관리자(RID 500) 계정을 찾지 못했습니다.",
                "The built-in administrator account (RID 500) was not found.",
            ),
        )
    renamed = admin.name.lower() != "administrator"
    ev = [tr(f"RID 500 계정 이름: {admin.name}", f"RID 500 account name: {admin.name}")]
    note = (
        tr("기본 이름에서 바뀌었습니다.", "It has been renamed from the default.")
        if renamed
        else tr("기본 이름 그대로입니다.", "It still has the default name.")
    )
    return review(
        "W-01",
        tr(
            f"{note} 비밀번호 강도는 접속 없이 알 수 없어 확인이 필요합니다.",
            f"{note} Password strength cannot be read without signing in, so review it.",
        ),
        ev,
    )


def w02(c: Collector) -> WinFinding:
    guest = next((u for u in c.local_users() if u.rid == 501), None)
    if guest is None or not guest.enabled:
        return finding(
            "W-02",
            ItemStatus.PASS,
            tr(
                "Guest 계정이 비활성화돼 있거나 없습니다.",
                "The Guest account is disabled or absent.",
            ),
        )
    ev = [tr(f"Guest 계정: {guest.name}, 사용", f"Guest account: {guest.name}, enabled")]
    return finding(
        "W-02",
        ItemStatus.FAIL,
        tr("Guest 계정이 켜져 있습니다.", "The Guest account is enabled."),
        ev,
    )


def w03(c: Collector) -> WinFinding:
    users = c.local_users()
    names = ", ".join(u.name for u in users)
    ev = [tr(f"로컬 계정: {names}", f"Local accounts: {names}")] if users else []
    return review(
        "W-03",
        tr(
            "쓰지 않는 계정이 있는지 계정 목록을 확인하세요.",
            "Review the account list for any that are no longer used.",
        ),
        ev,
    )


def w04(c: Collector) -> WinFinding:
    v = _int(c.policy("LockoutBadCount"))
    if v is None:
        return finding(
            "W-04",
            ItemStatus.FAIL,
            tr("잠금 임계값이 설정돼 있지 않습니다.", "No lockout threshold is set."),
        )
    ev = [tr(f"잠금 임계값: {v}회", f"Lockout threshold: {v}")]
    if 1 <= v <= 5:
        return finding(
            "W-04", ItemStatus.PASS, tr("1~5회로 설정돼 있습니다.", "Set to 1–5 attempts."), ev
        )
    if v == 0:
        return finding(
            "W-04",
            ItemStatus.FAIL,
            tr("0이라 계정을 잠그지 않습니다.", "0 never locks an account."),
            ev,
        )
    return finding("W-04", ItemStatus.FAIL, tr("5회를 넘습니다.", "Greater than 5 attempts."), ev)


def w05(c: Collector) -> WinFinding:
    v = _int(c.policy("ClearTextPassword"))
    if v == 0:
        return finding(
            "W-05",
            ItemStatus.PASS,
            tr("가역 암호화 저장이 꺼져 있습니다.", "Reversible password encryption is off."),
        )
    if v == 1:
        return finding(
            "W-05",
            ItemStatus.FAIL,
            tr("가역 암호화 저장이 켜져 있습니다.", "Reversible password encryption is on."),
        )
    return finding(
        "W-05",
        ItemStatus.UNKNOWN,
        tr(
            "가역 암호화 정책을 읽지 못했습니다.",
            "The reversible-encryption policy could not be read.",
        ),
    )


def w06(c: Collector) -> WinFinding:
    members = c.group_members("S-1-5-32-544")
    joined = ", ".join(members)
    ev = (
        [tr(f"Administrators 구성원: {joined}", f"Administrators members: {joined}")]
        if members
        else []
    )
    return review(
        "W-06",
        tr(
            "관리자 그룹에 불필요한 계정이 없는지 구성원을 확인하세요.",
            "Review the Administrators members for any that need not be there.",
        ),
        ev,
    )


def w07(c: Collector) -> WinFinding:
    v = c.registry_dword(LSA, "EveryoneIncludesAnonymous")
    if v in (None, 0):
        return finding(
            "W-07",
            ItemStatus.PASS,
            tr(
                "익명 사용자에 Everyone 권한을 주지 않습니다.",
                "Anonymous users are not given Everyone rights.",
            ),
        )
    return finding(
        "W-07",
        ItemStatus.FAIL,
        tr(
            "익명 사용자에 Everyone 권한이 적용됩니다.",
            "Everyone rights extend to anonymous users.",
        ),
        [tr(f"EveryoneIncludesAnonymous = {v}", f"EveryoneIncludesAnonymous = {v}")],
    )


def w08(c: Collector) -> WinFinding:
    duration = _int(c.policy("LockoutDuration"))
    reset = _int(c.policy("ResetLockoutCount"))
    ev = [
        tr(f"잠금 기간: {duration}분", f"Lockout duration: {duration} min"),
        tr(f"초기화 시간: {reset}분", f"Reset counter after: {reset} min"),
    ]
    if duration is not None and reset is not None and duration >= 60 and reset >= 60:
        return finding(
            "W-08",
            ItemStatus.PASS,
            tr("둘 다 60분 이상입니다.", "Both are 60 minutes or more."),
            ev,
        )
    return finding(
        "W-08",
        ItemStatus.FAIL,
        tr(
            "잠금 기간이나 초기화 시간이 60분 미만이거나 설정돼 있지 않습니다.",
            "The lockout duration or reset time is under 60 minutes or not set.",
        ),
        ev,
    )


def w09(c: Collector) -> WinFinding:
    complexity = _int(c.policy("PasswordComplexity"))
    length = _int(c.policy("MinimumPasswordLength"))
    max_age = _int(c.policy("MaximumPasswordAge"))
    min_age = _int(c.policy("MinimumPasswordAge"))
    history = _int(c.policy("PasswordHistorySize"))
    ev = [
        tr(f"복잡성: {complexity}", f"Complexity: {complexity}"),
        tr(f"최소 길이: {length}", f"Minimum length: {length}"),
        tr(f"최대 사용 기간: {max_age}일", f"Maximum age: {max_age} days"),
        tr(f"최소 사용 기간: {min_age}일", f"Minimum age: {min_age} days"),
        tr(f"기억할 비밀번호 수: {history}", f"Password history: {history}"),
    ]
    ok = (
        complexity == 1
        and length is not None
        and length >= 8
        and max_age is not None
        and 0 < max_age <= 90
        and min_age is not None
        and min_age >= 1
        and history is not None
        and history >= 4
    )
    if ok:
        return finding(
            "W-09",
            ItemStatus.PASS,
            tr(
                "복잡성·길이·사용 기간·기록을 모두 권고대로 설정했습니다.",
                "Complexity, length, age and history all meet the recommendation.",
            ),
            ev,
        )
    return finding(
        "W-09",
        ItemStatus.FAIL,
        tr(
            "비밀번호 정책 중 하나 이상이 권고에 못 미칩니다.",
            "One or more password-policy settings fall short of the recommendation.",
        ),
        ev,
    )


def w10(c: Collector) -> WinFinding:
    v = c.registry_dword(POLICIES, "DontDisplayLastUserName")
    if v == 1:
        return finding(
            "W-10",
            ItemStatus.PASS,
            tr("마지막 로그온 사용자 이름을 숨깁니다.", "The last logged-on user name is hidden."),
        )
    return finding(
        "W-10",
        ItemStatus.FAIL,
        tr("마지막 로그온 사용자 이름이 표시됩니다.", "The last logged-on user name is shown."),
        [tr(f"DontDisplayLastUserName = {v}", f"DontDisplayLastUserName = {v}")],
    )


def w11(c: Collector) -> WinFinding:
    holders = c.privilege_holders("SeInteractiveLogonRight")
    joined = ", ".join(holders)
    ev = (
        [tr(f"로컬 로그온 허용: {joined}", f"Allowed to log on locally: {joined}")]
        if holders
        else []
    )
    return review(
        "W-11",
        tr(
            "로컬 로그온 권한이 관리자와 필요한 계정에만 있는지 확인하세요.",
            "Review that the local logon right is held only by administrators and needed accounts.",
        ),
        ev,
    )


def w12(c: Collector) -> WinFinding:
    v = _int(c.policy("LSAAnonymousNameLookup"))
    if v in (None, 0):
        return finding(
            "W-12",
            ItemStatus.PASS,
            tr("익명 SID·이름 변환이 꺼져 있습니다.", "Anonymous SID/name translation is off."),
        )
    return finding(
        "W-12",
        ItemStatus.FAIL,
        tr("익명 SID·이름 변환이 켜져 있습니다.", "Anonymous SID/name translation is on."),
        [tr(f"LSAAnonymousNameLookup = {v}", f"LSAAnonymousNameLookup = {v}")],
    )


def w13(c: Collector) -> WinFinding:
    v = c.registry_dword(LSA, "LimitBlankPasswordUse")
    if v in (None, 1):
        return finding(
            "W-13",
            ItemStatus.PASS,
            tr(
                "빈 암호 계정은 로컬 로그온으로만 제한됩니다.",
                "Blank-password accounts are limited to local logon.",
            ),
        )
    return finding(
        "W-13",
        ItemStatus.FAIL,
        tr(
            "빈 암호 계정의 원격 사용이 제한되지 않습니다.",
            "Blank-password accounts are not limited.",
        ),
        [tr(f"LimitBlankPasswordUse = {v}", f"LimitBlankPasswordUse = {v}")],
    )


def w14(c: Collector) -> WinFinding:
    members = c.group_members("S-1-5-32-555")
    holders = c.privilege_holders("SeRemoteInteractiveLogonRight")
    ev = []
    if members:
        joined = ", ".join(members)
        ev.append(tr(f"원격 데스크톱 사용자: {joined}", f"Remote Desktop Users: {joined}"))
    if holders:
        joined2 = ", ".join(holders)
        ev.append(tr(f"원격 로그온 허용: {joined2}", f"Allowed to log on through RDS: {joined2}"))
    return review(
        "W-14",
        tr(
            "원격 접속이 전용 계정으로만 되고 불필요한 계정이 없는지 확인하세요.",
            "Review that remote access is limited to dedicated accounts and no spare ones.",
        ),
        ev,
    )


CHECKS = {
    "W-01": w01,
    "W-02": w02,
    "W-03": w03,
    "W-04": w04,
    "W-05": w05,
    "W-06": w06,
    "W-07": w07,
    "W-08": w08,
    "W-09": w09,
    "W-10": w10,
    "W-11": w11,
    "W-12": w12,
    "W-13": w13,
    "W-14": w14,
}
