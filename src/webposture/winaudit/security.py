"""KISA Windows security-management checks (W-44 to W-64).

Concrete registry, service and policy settings are judged pass or fail. Items that turn on a
file or folder ACL, a per-user setting, or domain membership are left "needs review" with the
facts. The legacy network-hardening values (W-54) are reported for review because several no
longer take effect on current Windows.
"""

from __future__ import annotations

from webposture.i18n import tr
from webposture.serverside.model import ItemStatus
from webposture.winaudit.collector import Collector
from webposture.winaudit.model import WinFinding, finding, review

LSA = r"SYSTEM\CurrentControlSet\Control\Lsa"
POLICIES = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
WINLOGON = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"
TCPIP = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters"
NETBT = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters"
LANMAN = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
PRINT = r"SYSTEM\CurrentControlSet\Control\Print\Providers\LanMan Print Services\Servers"
NETLOGON = r"SYSTEM\CurrentControlSet\Services\Netlogon\Parameters"
FIREWALL = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy"


def _int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _flag(
    code: str, value: int | None, good: int, good_text: str, bad_text: str, *, default_ok: bool
) -> WinFinding:
    """A pass/fail on one registry flag. ``default_ok`` makes an absent value a pass."""
    if value == good or (value is None and default_ok):
        return finding(code, ItemStatus.PASS, good_text)
    if value is None:
        return review(code, bad_text)
    return finding(code, ItemStatus.FAIL, bad_text, [tr(f"값: {value}", f"value: {value}")])


def w44(c: Collector) -> WinFinding:
    state = c.service_state("RemoteRegistry")
    if state is None or state[0].lower() != "running":
        return finding(
            "W-44",
            ItemStatus.PASS,
            tr(
                "원격 레지스트리 서비스가 꺼져 있습니다.", "The Remote Registry service is stopped."
            ),
        )
    return finding(
        "W-44",
        ItemStatus.FAIL,
        tr("원격 레지스트리 서비스가 실행 중입니다.", "The Remote Registry service is running."),
    )


def w45(c: Collector) -> WinFinding:
    state = c.service_state("WinDefend")
    if state is not None and state[0].lower() == "running":
        return finding(
            "W-45",
            ItemStatus.PASS,
            tr("백신(Defender)이 실행 중입니다.", "Antivirus (Defender) is running."),
        )
    return review(
        "W-45",
        tr(
            "백신이 설치·실행 중인지 확인하세요.",
            "Review that an antivirus product is installed and running.",
        ),
    )


def w46(c: Collector) -> WinFinding:
    return review(
        "W-46",
        tr(
            "SAM 파일 권한이 Administrators와 SYSTEM으로만 제한되는지 확인하세요.",
            "Review that the SAM file is readable only by Administrators and SYSTEM.",
        ),
    )


def w47(c: Collector) -> WinFinding:
    return review(
        "W-47",
        tr(
            "화면 보호기가 10분 이하이고 해제 시 암호를 요구하는지 확인하세요.",
            "Review that the screen saver locks within 10 minutes and needs a password to clear.",
        ),
    )


def w48(c: Collector) -> WinFinding:
    return _flag(
        "W-48",
        c.registry_dword(POLICIES, "ShutdownWithoutLogon"),
        0,
        tr("로그온 없이 종료가 꺼져 있습니다.", "Shutdown without logon is off."),
        tr("로그온 없이 종료가 켜져 있습니다.", "Shutdown without logon is on."),
        default_ok=False,
    )


def w49(c: Collector) -> WinFinding:
    holders = c.privilege_holders("SeRemoteShutdownPrivilege")
    joined = ", ".join(holders)
    ev = [tr(f"원격 종료 권한: {joined}", f"Remote shutdown right: {joined}")] if holders else []
    return review(
        "W-49",
        tr(
            "원격 강제 종료 권한이 Administrators로만 제한되는지 확인하세요.",
            "Review that the remote forced-shutdown right is held only by Administrators.",
        ),
        ev,
    )


def w50(c: Collector) -> WinFinding:
    return _flag(
        "W-50",
        c.registry_dword(LSA, "CrashOnAuditFail"),
        0,
        tr("감사 실패 시 종료가 꺼져 있습니다.", "Halt-on-audit-failure is off."),
        tr("감사 실패 시 종료가 켜져 있습니다.", "Halt-on-audit-failure is on."),
        default_ok=True,
    )


def w51(c: Collector) -> WinFinding:
    anon = c.registry_dword(LSA, "RestrictAnonymous")
    anon_sam = c.registry_dword(LSA, "RestrictAnonymousSAM")
    ev = [
        tr(f"RestrictAnonymous = {anon}", f"RestrictAnonymous = {anon}"),
        tr(f"RestrictAnonymousSAM = {anon_sam}", f"RestrictAnonymousSAM = {anon_sam}"),
    ]
    if anon == 1 and anon_sam == 1:
        return finding(
            "W-51",
            ItemStatus.PASS,
            tr("익명 SAM·공유 열거가 차단돼 있습니다.", "Anonymous enumeration is blocked."),
            ev,
        )
    return finding(
        "W-51",
        ItemStatus.FAIL,
        tr("익명 SAM·공유 열거가 차단돼 있지 않습니다.", "Anonymous enumeration is not blocked."),
        ev,
    )


def w52(c: Collector) -> WinFinding:
    return _flag(
        "W-52",
        c.registry_dword(WINLOGON, "AutoAdminLogon"),
        0,
        tr("자동 로그온이 꺼져 있습니다.", "Automatic logon is off."),
        tr("자동 로그온이 켜져 있습니다.", "Automatic logon is on."),
        default_ok=True,
    )


def w53(c: Collector) -> WinFinding:
    return _flag(
        "W-53",
        c.registry_dword(WINLOGON, "AllocateDASD"),
        0,
        tr(
            "이동식 미디어 포맷이 관리자로 제한됩니다.",
            "Formatting removable media is limited to administrators.",
        ),
        tr("이동식 미디어 포맷 제한이 약합니다.", "The removable-media restriction is weak."),
        default_ok=True,
    )


def w54(c: Collector) -> WinFinding:
    syn = c.registry_dword(TCPIP, "SynAttackProtect")
    dead = c.registry_dword(TCPIP, "EnableDeadGWDetect")
    keep = c.registry_dword(TCPIP, "KeepAliveTime")
    noname = c.registry_dword(NETBT, "NoNameReleaseOnDemand")
    ev = [
        tr(f"SynAttackProtect = {syn}", f"SynAttackProtect = {syn}"),
        tr(f"EnableDeadGWDetect = {dead}", f"EnableDeadGWDetect = {dead}"),
        tr(f"KeepAliveTime = {keep}", f"KeepAliveTime = {keep}"),
        tr(f"NoNameReleaseOnDemand = {noname}", f"NoNameReleaseOnDemand = {noname}"),
    ]
    return review(
        "W-54",
        tr(
            "DoS 방어 레지스트리 값은 최신 Windows에서 일부만 유효하니 값을 확인하세요.",
            "Review the DoS-hardening registry values; several no longer take effect on current "
            "Windows.",
        ),
        ev,
    )


def w55(c: Collector) -> WinFinding:
    return _flag(
        "W-55",
        c.registry_dword(PRINT, "AddPrinterDrivers"),
        1,
        tr("프린터 드라이버 설치가 제한됩니다.", "Printer driver installation is restricted."),
        tr(
            "프린터 드라이버 설치가 제한되지 않습니다.",
            "Printer driver installation is not restricted.",
        ),
        default_ok=False,
    )


def w56(c: Collector) -> WinFinding:
    forced = c.registry_dword(LANMAN, "EnableForcedLogOff")
    auto = c.registry_dword(LANMAN, "AutoDisconnect")
    ev = [
        tr(f"EnableForcedLogOff = {forced}", f"EnableForcedLogOff = {forced}"),
        tr(f"AutoDisconnect = {auto}분", f"AutoDisconnect = {auto} min"),
    ]
    if forced is None or auto is None:
        return review(
            "W-56",
            tr("SMB 세션 중단 설정을 찾지 못했습니다.", "The SMB session settings were not found."),
            ev,
        )
    if forced == 1 and 0 <= auto <= 15:
        return finding(
            "W-56",
            ItemStatus.PASS,
            tr(
                "유휴 SMB 세션이 15분 이내에 끊깁니다.", "Idle SMB sessions drop within 15 minutes."
            ),
            ev,
        )
    return finding(
        "W-56",
        ItemStatus.FAIL,
        tr(
            "유휴 SMB 세션 중단이 권고에 못 미칩니다.",
            "Idle SMB session handling is below the recommendation.",
        ),
        ev,
    )


def w57(c: Collector) -> WinFinding:
    return review(
        "W-57",
        tr(
            "로그온 경고 메시지(제목·내용)가 설정돼 있는지 확인하세요.",
            "Review that a logon warning message (caption and text) is set.",
        ),
    )


def w58(c: Collector) -> WinFinding:
    return review(
        "W-58",
        tr(
            "사용자 프로필 폴더에 Everyone 권한이 없는지 확인하세요.",
            "Review that the user profile folders do not grant access to Everyone.",
        ),
    )


def w59(c: Collector) -> WinFinding:
    v = c.registry_dword(LSA, "LmCompatibilityLevel")
    if v is None:
        return review(
            "W-59",
            tr(
                "LAN Manager 인증 수준을 찾지 못했습니다.",
                "The LAN Manager authentication level was not found.",
            ),
        )
    ev = [tr(f"LmCompatibilityLevel = {v}", f"LmCompatibilityLevel = {v}")]
    if v >= 3:
        return finding(
            "W-59",
            ItemStatus.PASS,
            tr("NTLMv2만 보내도록 설정돼 있습니다.", "Set to send NTLMv2 only."),
            ev,
        )
    return finding(
        "W-59", ItemStatus.FAIL, tr("LM이나 NTLM이 허용됩니다.", "LM or NTLM is still allowed."), ev
    )


def w60(c: Collector) -> WinFinding:
    sign_seal = c.registry_dword(NETLOGON, "RequireSignOrSeal")
    seal = c.registry_dword(NETLOGON, "SealSecureChannel")
    sign = c.registry_dword(NETLOGON, "SignSecureChannel")
    if sign_seal == 1 and seal == 1 and sign == 1:
        return finding(
            "W-60",
            ItemStatus.PASS,
            tr(
                "보안 채널 암호화·서명이 모두 켜져 있습니다.",
                "Secure-channel signing and encryption are all on.",
            ),
        )
    return review(
        "W-60",
        tr(
            "도메인 구성원이면 보안 채널 암호화·서명 3개가 모두 켜져 있는지 확인하세요.",
            "If this is a domain member, review that all three secure-channel settings are on.",
        ),
    )


def w61(c: Collector) -> WinFinding:
    return review(
        "W-61",
        tr(
            "데이터 볼륨이 NTFS인지 확인하세요.",
            "Review that the data volumes use the NTFS file system.",
        ),
    )


def w62(c: Collector) -> WinFinding:
    return review(
        "W-62",
        tr(
            "시작 프로그램에 불필요하거나 의심스러운 항목이 없는지 확인하세요.",
            "Review the startup programs for anything unnecessary or suspicious.",
        ),
    )


def w63(c: Collector) -> WinFinding:
    v = _int(c.policy("MaxClockSkew"))
    if v is None:
        return review(
            "W-63",
            tr(
                "Kerberos 시계 오차 정책을 찾지 못했습니다.",
                "The Kerberos clock-skew policy was not found.",
            ),
        )
    ev = [tr(f"MaxClockSkew = {v}분", f"MaxClockSkew = {v} min")]
    if v <= 5:
        return finding(
            "W-63",
            ItemStatus.PASS,
            tr("시계 오차 허용이 5분 이하입니다.", "Clock-skew tolerance is 5 minutes or less."),
            ev,
        )
    return finding(
        "W-63",
        ItemStatus.FAIL,
        tr("시계 오차 허용이 5분을 넘습니다.", "Clock-skew tolerance is over 5 minutes."),
        ev,
    )


def w64(c: Collector) -> WinFinding:
    profiles = ("DomainProfile", "StandardProfile", "PublicProfile")
    values = [c.registry_dword(f"{FIREWALL}\\{p}", "EnableFirewall") for p in profiles]
    if any(v == 0 for v in values):
        return finding(
            "W-64",
            ItemStatus.FAIL,
            tr("방화벽이 꺼진 프로필이 있습니다.", "The firewall is off for a profile."),
        )
    if all(v == 1 for v in values):
        return finding(
            "W-64",
            ItemStatus.PASS,
            tr("모든 프로필에서 방화벽이 켜져 있습니다.", "The firewall is on for every profile."),
        )
    return review(
        "W-64",
        tr("방화벽 프로필 설정을 확인하세요.", "Review the firewall profile settings."),
    )


CHECKS = {
    "W-44": w44,
    "W-45": w45,
    "W-46": w46,
    "W-47": w47,
    "W-48": w48,
    "W-49": w49,
    "W-50": w50,
    "W-51": w51,
    "W-52": w52,
    "W-53": w53,
    "W-54": w54,
    "W-55": w55,
    "W-56": w56,
    "W-57": w57,
    "W-58": w58,
    "W-59": w59,
    "W-60": w60,
    "W-61": w61,
    "W-62": w62,
    "W-63": w63,
    "W-64": w64,
}
