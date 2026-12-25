"""KISA Windows service-management checks (W-15 to W-37).

A concrete registry or service setting is judged pass or fail. Items that turn on business
need, file permissions, or an IIS/FTP configuration file are left "needs review" with the
facts, and a network service that is not installed makes its items a pass ("not in use").
No SNMP community string or other secret is read into the evidence.
"""

from __future__ import annotations

from webposture.i18n import tr
from webposture.serverside.model import ItemStatus
from webposture.winaudit.collector import Collector
from webposture.winaudit.model import WinFinding, finding, review

CRYPTO = r"SOFTWARE\Policies\Microsoft\Cryptography"
LANMAN = r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"
NETBT_IF = r"SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces"
W3SVC_PARAMS = r"SYSTEM\CurrentControlSet\Services\W3SVC\Parameters"
RDP = r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
TSP = r"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"
SNMP = r"SYSTEM\CurrentControlSet\Services\SNMP\Parameters"
CURVER = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"


def _absent(c: Collector, *names: str) -> bool:
    return all(c.service_state(n) is None for n in names)


def w15(c: Collector) -> WinFinding:
    v = c.registry_dword(CRYPTO, "ForceKeyProtection")
    if v == 2:
        return finding(
            "W-15",
            ItemStatus.PASS,
            tr(
                "개인 키를 쓸 때마다 암호를 묻습니다.",
                "A password is required each time a private key is used.",
            ),
        )
    return finding(
        "W-15",
        ItemStatus.FAIL,
        tr(
            "개인 키 사용 시 암호를 묻도록 설정돼 있지 않습니다.",
            "Private-key use does not require a password.",
        ),
        [tr(f"ForceKeyProtection = {v}", f"ForceKeyProtection = {v}")],
    )


def w16(c: Collector) -> WinFinding:
    non_admin = [s for s in c.shares() if not s.name.endswith("$")]
    everyone = [s for s in non_admin if s.allows_everyone]
    ev = [tr(f"공유: {s.name} ({s.path})", f"Share: {s.name} ({s.path})") for s in non_admin]
    if everyone:
        return finding(
            "W-16",
            ItemStatus.FAIL,
            tr("Everyone 권한이 있는 공유가 있습니다.", "A share grants access to Everyone."),
            ev,
        )
    return finding(
        "W-16",
        ItemStatus.PASS,
        tr(
            "Everyone 권한이 있는 일반 공유가 없습니다.",
            "No general share grants access to Everyone.",
        ),
        ev,
    )


def w17(c: Collector) -> WinFinding:
    auto = c.registry_dword(LANMAN, "AutoShareServer")
    if auto is None:
        auto = c.registry_dword(LANMAN, "AutoShareWks")
    admin = [s for s in c.shares() if s.name.endswith("$") and s.name.upper() != "IPC$"]
    ev = [tr(f"AutoShareServer = {auto}", f"AutoShareServer = {auto}")]
    if admin:
        names = ", ".join(s.name for s in admin)
        ev.append(tr(f"기본 공유: {names}", f"Default shares: {names}"))
    if auto == 0 and not admin:
        return finding(
            "W-17",
            ItemStatus.PASS,
            tr(
                "자동 공유가 꺼져 있고 기본 공유가 없습니다.",
                "Auto-sharing is off and there are no default shares.",
            ),
            ev,
        )
    return finding(
        "W-17",
        ItemStatus.FAIL,
        tr(
            "자동 공유가 켜져 있거나 기본 공유가 있습니다.",
            "Auto-sharing is on or a default share exists.",
        ),
        ev,
    )


def w18(c: Collector) -> WinFinding:
    return review(
        "W-18",
        tr(
            "실행 중인 서비스 중 업무에 불필요한 것이 있는지 확인하세요.",
            "Review the running services for any not needed for the server's role.",
        ),
    )


def w19(c: Collector) -> WinFinding:
    if _absent(c, "W3SVC"):
        return finding(
            "W-19", ItemStatus.PASS, tr("IIS를 사용하지 않습니다.", "IIS is not in use.")
        )
    return review(
        "W-19",
        tr(
            "IIS가 실행 중입니다. 필요해서 쓰는지 확인하세요.",
            "IIS is running; confirm it is needed.",
        ),
    )


def w20(c: Collector) -> WinFinding:
    interfaces = c.registry_subkeys(NETBT_IF)
    if not interfaces:
        return review(
            "W-20",
            tr(
                "NetBIOS 인터페이스 설정을 찾지 못했습니다.",
                "NetBIOS interface settings were not found.",
            ),
        )
    unbound = [i for i in interfaces if c.registry_dword(f"{NETBT_IF}\\{i}", "NetbiosOptions") != 2]
    if not unbound:
        return finding(
            "W-20",
            ItemStatus.PASS,
            tr(
                "모든 인터페이스에서 NetBIOS가 해제돼 있습니다.",
                "NetBIOS is disabled on every interface.",
            ),
        )
    return finding(
        "W-20",
        ItemStatus.FAIL,
        tr(
            f"{len(unbound)}개 인터페이스에서 NetBIOS가 해제되지 않았습니다.",
            f"NetBIOS is not disabled on {len(unbound)} interface(s).",
        ),
    )


def w21(c: Collector) -> WinFinding:
    if _absent(c, "FTPSVC", "MSFTPSVC"):
        return finding(
            "W-21", ItemStatus.PASS, tr("FTP를 사용하지 않습니다.", "FTP is not in use.")
        )
    return review(
        "W-21",
        tr(
            "FTP가 실행 중입니다. 암호화 FTP만 허용하는지 확인하세요.",
            "FTP is running; confirm only encrypted FTP is allowed.",
        ),
    )


def w22(c: Collector) -> WinFinding:
    if _absent(c, "FTPSVC", "MSFTPSVC"):
        return finding(
            "W-22", ItemStatus.PASS, tr("FTP를 사용하지 않습니다.", "FTP is not in use.")
        )
    return review(
        "W-22",
        tr(
            "FTP 홈 디렉터리에 Everyone 권한이 없는지 확인하세요.",
            "Review that the FTP home directory does not grant Everyone access.",
        ),
    )


def w23(c: Collector) -> WinFinding:
    return review(
        "W-23",
        tr(
            "공유 서비스(FTP·SMB·NFS)의 익명 접근이 막혀 있는지 확인하세요.",
            "Review that anonymous access to file services (FTP, SMB, NFS) is blocked.",
        ),
    )


def w24(c: Collector) -> WinFinding:
    if _absent(c, "FTPSVC", "MSFTPSVC"):
        return finding(
            "W-24", ItemStatus.PASS, tr("FTP를 사용하지 않습니다.", "FTP is not in use.")
        )
    return review(
        "W-24",
        tr(
            "FTP 접속이 지정한 IP로만 제한되는지 확인하세요.",
            "Review that FTP access is limited to named IPs.",
        ),
    )


def w25(c: Collector) -> WinFinding:
    if _absent(c, "DNS"):
        return finding(
            "W-25", ItemStatus.PASS, tr("DNS를 사용하지 않습니다.", "DNS is not in use.")
        )
    return review(
        "W-25",
        tr(
            "DNS 영역 전송이 지정 서버로만 제한되는지 확인하세요.",
            "Review that DNS zone transfer is limited to named servers.",
        ),
    )


def w26(c: Collector) -> WinFinding:
    if _absent(c, "W3SVC"):
        return finding(
            "W-26", ItemStatus.PASS, tr("IIS를 사용하지 않습니다.", "IIS is not in use.")
        )
    if "ADCLaunch" in c.registry_subkeys(W3SVC_PARAMS):
        return review(
            "W-26",
            tr(
                "RDS(ADCLaunch) 키가 있습니다. 필요한지 확인하세요.",
                "The RDS (ADCLaunch) key exists; confirm it is needed.",
            ),
        )
    return finding(
        "W-26",
        ItemStatus.PASS,
        tr("RDS(ADCLaunch) 키가 없습니다.", "The RDS (ADCLaunch) key is absent."),
    )


def w27(c: Collector) -> WinFinding:
    ev = []
    build = c.registry_dword(CURVER, "CurrentBuildNumber") or c.registry_dword(
        CURVER, "CurrentBuild"
    )
    if build is not None:
        ev.append(tr(f"현재 빌드: {build}", f"Current build: {build}"))
    return review(
        "W-27",
        tr(
            "최신 빌드이고 패치 적용 절차가 있는지 확인하세요.",
            "Review that the OS build is current and there is a patch procedure.",
        ),
        ev,
    )


def w28(c: Collector) -> WinFinding:
    v = c.registry_dword(RDP, "MinEncryptionLevel")
    if v is None:
        return review(
            "W-28",
            tr(
                "터미널 서비스 설정을 찾지 못했습니다.",
                "The Terminal Services setting was not found.",
            ),
        )
    ev = [tr(f"MinEncryptionLevel = {v}", f"MinEncryptionLevel = {v}")]
    if v >= 2:
        return finding(
            "W-28",
            ItemStatus.PASS,
            tr("암호화 수준이 중간 이상입니다.", "The encryption level is medium or higher."),
            ev,
        )
    return finding(
        "W-28", ItemStatus.FAIL, tr("암호화 수준이 낮습니다.", "The encryption level is low."), ev
    )


def w29(c: Collector) -> WinFinding:
    if _absent(c, "SNMP"):
        return finding(
            "W-29", ItemStatus.PASS, tr("SNMP를 사용하지 않습니다.", "SNMP is not in use.")
        )
    return review(
        "W-29",
        tr(
            "SNMP가 실행 중입니다. 필요해서 쓰는지 확인하세요.",
            "SNMP is running; confirm it is needed.",
        ),
    )


def w30(c: Collector) -> WinFinding:
    if _absent(c, "SNMP"):
        return finding(
            "W-30", ItemStatus.PASS, tr("SNMP를 사용하지 않습니다.", "SNMP is not in use.")
        )
    names = {n.lower() for n in c.registry_value_names(f"{SNMP}\\ValidCommunities")}
    if names & {"public", "private"}:
        # The community strings themselves are never read into the evidence.
        return finding(
            "W-30",
            ItemStatus.FAIL,
            tr(
                "기본 커뮤니티 문자열(public/private)이 설정돼 있습니다.",
                "A default community string (public/private) is set.",
            ),
        )
    return review(
        "W-30",
        tr(
            "커뮤니티 문자열이 기본값은 아닙니다. 추측하기 어려운 값인지 확인하세요.",
            "The community string is not a default; confirm it is hard to guess.",
        ),
    )


def w31(c: Collector) -> WinFinding:
    if _absent(c, "SNMP"):
        return finding(
            "W-31", ItemStatus.PASS, tr("SNMP를 사용하지 않습니다.", "SNMP is not in use.")
        )
    return review(
        "W-31",
        tr(
            "SNMP 접근이 지정 호스트로만 제한되는지 확인하세요.",
            "Review that SNMP access is limited to named hosts.",
        ),
    )


def w32(c: Collector) -> WinFinding:
    if _absent(c, "DNS"):
        return finding(
            "W-32", ItemStatus.PASS, tr("DNS를 사용하지 않습니다.", "DNS is not in use.")
        )
    return review(
        "W-32",
        tr(
            "DNS 동적 업데이트가 꺼져 있거나 안전하게 설정됐는지 확인하세요.",
            "Review that DNS dynamic updates are off or set to a secure mode.",
        ),
    )


def w33(c: Collector) -> WinFinding:
    return review(
        "W-33",
        tr(
            "HTTP·FTP·SMTP 서비스가 버전 배너를 숨기는지 확인하세요.",
            "Review that the HTTP, FTP and SMTP services hide their version banners.",
        ),
    )


def w34(c: Collector) -> WinFinding:
    state = c.service_state("TlntSvr")
    if state is None or state[0].lower() != "running":
        return finding(
            "W-34",
            ItemStatus.PASS,
            tr("Telnet이 꺼져 있거나 없습니다.", "Telnet is stopped or absent."),
        )
    return review(
        "W-34",
        tr(
            "Telnet이 실행 중입니다. NTLM 인증만 쓰는지 확인하세요.",
            "Telnet is running; confirm it uses NTLM authentication only.",
        ),
    )


def w35(c: Collector) -> WinFinding:
    return review(
        "W-35",
        tr(
            "쓰지 않는 ODBC·OLE-DB 데이터 원본이 있는지 확인하세요.",
            "Review for ODBC/OLE-DB data sources that are no longer used.",
        ),
    )


def w36(c: Collector) -> WinFinding:
    v = c.registry_dword(TSP, "MaxIdleTime")
    if v is None:
        v = c.registry_dword(RDP, "MaxIdleTime")
    if v is None:
        return review(
            "W-36",
            tr(
                "원격 터미널 유휴 제한을 찾지 못했습니다.",
                "No remote-terminal idle limit was found.",
            ),
        )
    ev = [tr(f"MaxIdleTime = {v}ms", f"MaxIdleTime = {v} ms")]
    if 0 < v <= 1_800_000:
        return finding(
            "W-36",
            ItemStatus.PASS,
            tr("유휴 제한이 30분 이하입니다.", "The idle limit is 30 minutes or less."),
            ev,
        )
    return finding(
        "W-36",
        ItemStatus.FAIL,
        tr(
            "유휴 제한이 없거나 30분을 넘습니다.",
            "There is no idle limit, or it is over 30 minutes.",
        ),
        ev,
    )


def w37(c: Collector) -> WinFinding:
    return review(
        "W-37",
        tr(
            "의심스러운 예약 작업이 있는지 주기적으로 확인하세요.",
            "Review the scheduled tasks for any that are suspicious.",
        ),
    )


CHECKS = {
    "W-15": w15,
    "W-16": w16,
    "W-17": w17,
    "W-18": w18,
    "W-19": w19,
    "W-20": w20,
    "W-21": w21,
    "W-22": w22,
    "W-23": w23,
    "W-24": w24,
    "W-25": w25,
    "W-26": w26,
    "W-27": w27,
    "W-28": w28,
    "W-29": w29,
    "W-30": w30,
    "W-31": w31,
    "W-32": w32,
    "W-33": w33,
    "W-34": w34,
    "W-35": w35,
    "W-36": w36,
    "W-37": w37,
}
