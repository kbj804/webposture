"""The KISA network-device items (N-01 to N-38) judged from a Cisco IOS running-config.

Each check reads a :class:`~webposture.netaudit.config.CiscoConfig` and returns one finding.
Items that turn on an organisation's policy, the network topology, whether a service is
needed, or an up-to-date version are left "needs review": the configuration alone cannot
settle them. A running-config omits most defaults, so for a feature that is on by default
the absence of its disabling line is read as a fail, and for one off by default the absence
is read as a pass; the per-item defaults follow the guide. Passwords and SNMP community
strings are never copied into the evidence.
"""

from __future__ import annotations

import re
from collections.abc import Callable

from webposture.i18n import tr
from webposture.netaudit.config import CiscoConfig, Section
from webposture.netaudit.model import NetFinding, finding, review
from webposture.serverside.model import ItemStatus

Check = Callable[[CiscoConfig], NetFinding]


def _pass(code: str, summary: str, evidence: list[str] | None = None) -> NetFinding:
    return finding(code, ItemStatus.PASS, summary, evidence)


def _fail(code: str, summary: str, evidence: list[str] | None = None) -> NetFinding:
    return finding(code, ItemStatus.FAIL, summary, evidence)


def _char_classes(text: str) -> int:
    classes = 0
    if re.search(r"[a-z]", text):
        classes += 1
    if re.search(r"[A-Z]", text):
        classes += 1
    if re.search(r"[0-9]", text):
        classes += 1
    if re.search(r"[^A-Za-z0-9]", text):
        classes += 1
    return classes


# --- 1. account management (N-01 .. N-05) -----------------------------------------------


def n01(cfg: CiscoConfig) -> NetFinding:
    enable = cfg.find_global(r"^enable\s+(secret|password)\b")
    evidence = cfg.masked(enable) if enable else []
    if not enable and not cfg.has(r"^\s*(login local|login authentication)"):
        return _fail(
            "N-01",
            tr(
                "enable 비밀번호와 라인 인증이 보이지 않습니다. 비밀번호가 없는지 확인하세요.",
                "No enable password or line authentication is set; check that the device is "
                "not left without a password.",
            ),
        )
    return review(
        "N-01",
        tr(
            "출고 시 기본 비밀번호를 바꿨는지는 설정만으로 알 수 없어 확인이 필요합니다.",
            "Whether the factory default password was changed cannot be told from the "
            "configuration alone; confirm it.",
        ),
        evidence,
    )


def n02(cfg: CiscoConfig) -> NetFinding:
    minlen = cfg.find_global(r"^security passwords min-length")
    return review(
        "N-02",
        tr(
            "비밀번호 복잡성은 기관 정책에 맞는지 확인이 필요합니다.",
            "Whether the password complexity matches the organisation's policy needs review.",
        ),
        minlen,
    )


def n03(cfg: CiscoConfig) -> NetFinding:
    enc = cfg.has_global(r"^service password-encryption")
    secret = cfg.has(r"\bsecret\b")
    plain = cfg.find_global(r"^enable password\b")
    if enc or (secret and not plain):
        return _pass(
            "N-03",
            tr(
                "비밀번호 암호화가 적용되어 있습니다.",
                "Password encryption is applied.",
            ),
            cfg.masked(
                cfg.find_global(r"^service password-encryption")
                + cfg.find_global(r"^enable secret")
            ),
        )
    return _fail(
        "N-03",
        tr(
            "평문 enable 비밀번호가 있고 암호화 설정이 없습니다. enable secret나 "
            "service password-encryption을 적용하세요.",
            "A cleartext enable password is set without encryption; apply enable secret or "
            "service password-encryption.",
        ),
        cfg.masked(plain),
    )


def n04(cfg: CiscoConfig) -> NetFinding:
    block = cfg.find_global(r"^login block-for\b")
    if not block:
        return _fail(
            "N-04",
            tr(
                "로그인 실패 임계값(login block-for ... attempts)이 없습니다.",
                "No login failure threshold (login block-for ... attempts) is set.",
            ),
        )
    match = re.search(r"attempts\s+(\d+)", block[0], re.IGNORECASE)
    attempts = int(match.group(1)) if match else None
    if attempts is not None and attempts <= 5:
        return _pass(
            "N-04",
            tr(
                f"로그인 실패 임계값이 {attempts}회로 5회 이하입니다.",
                f"The login failure threshold is {attempts}, which is 5 or fewer.",
            ),
            block,
        )
    return _fail(
        "N-04",
        tr(
            "로그인 실패 임계값이 5회를 넘거나 읽을 수 없습니다.",
            "The login failure threshold is over 5 or could not be read.",
        ),
        block,
    )


def n05(cfg: CiscoConfig) -> NetFinding:
    priv = cfg.find(r"\bprivilege\b")
    return review(
        "N-05",
        tr(
            "계정·명령어별 권한 분리는 업무와 관리자 수에 달려 있어 확인이 필요합니다. "
            "관리자가 한 명이면 해당 없음입니다.",
            "Separating privilege by account and command depends on the work and the number "
            "of administrators and needs review; not applicable with a single administrator.",
        ),
        priv[:12],
    )


# --- 2. access management (N-06 .. N-11) ------------------------------------------------


def n06(cfg: CiscoConfig) -> NetFinding:
    vtys = cfg.line_sections("vty")
    if not vtys:
        return review(
            "N-06",
            tr("line vty 설정이 없어 확인이 필요합니다.", "No line vty section to judge; review."),
        )
    missing = [v.header for v in vtys if not v.has(r"access-class\s+\S+\s+in")]
    if missing:
        return _fail(
            "N-06",
            tr(
                "원격 터미널 접근을 제한하는 ACL(access-class in)이 없는 vty 라인이 있습니다.",
                "Some vty lines have no access-class in to restrict remote terminal access.",
            ),
            missing,
        )
    return _pass(
        "N-06",
        tr(
            "vty 라인에 접근 제어 ACL이 적용되어 있습니다.",
            "The vty lines apply an access-class ACL.",
        ),
        [v.header for v in vtys],
    )


def _timeout_ok(section_lines: list[str]) -> tuple[bool, str | None]:
    for line in section_lines:
        match = re.match(r"exec-timeout\s+(\d+)\s+(\d+)", line, re.IGNORECASE)
        if match:
            minutes, seconds = int(match.group(1)), int(match.group(2))
            if minutes == 0 and seconds == 0:
                return False, line  # unlimited
            return (minutes <= 10), line
    return False, None  # absent


def n07(cfg: CiscoConfig) -> NetFinding:
    sections = cfg.line_sections("con") + cfg.line_sections("vty") + cfg.line_sections("aux")
    if not sections:
        return review(
            "N-07",
            tr("line 설정이 없어 확인이 필요합니다.", "No line section to judge; review."),
        )
    bad: list[str] = []
    seen: list[str] = []
    for sec in sections:
        ok, line = _timeout_ok(list(sec.body))
        seen.append(f"{sec.header}: {line or 'no exec-timeout'}")
        if not ok:
            bad.append(sec.header)
    if bad:
        return _fail(
            "N-07",
            tr(
                "유휴 제한(exec-timeout)이 없거나 10분을 넘거나 0(무제한)인 라인이 있습니다.",
                "Some lines have no exec-timeout, one over 10 minutes, or 0 (unlimited).",
            ),
            seen,
        )
    return _pass(
        "N-07",
        tr(
            "모든 라인의 유휴 제한이 10분 이하입니다.",
            "Every line's idle timeout is 10 minutes or less.",
        ),
        seen,
    )


def n08(cfg: CiscoConfig) -> NetFinding:
    vtys = cfg.line_sections("vty")
    if not vtys:
        return review(
            "N-08",
            tr("line vty 설정이 없어 확인이 필요합니다.", "No line vty section to judge; review."),
        )
    bad: list[str] = []
    seen: list[str] = []
    for v in vtys:
        transport = v.find(r"transport input")
        text = transport[0] if transport else "no transport input"
        seen.append(f"{v.header}: {text}")
        allows_telnet = any(
            re.search(r"transport input .*(telnet|all)", t, re.IGNORECASE) for t in transport
        )
        only_ssh = any(re.search(r"transport input\s+ssh\b", t, re.IGNORECASE) for t in transport)
        if allows_telnet or not only_ssh:
            bad.append(v.header)
    if bad:
        return _fail(
            "N-08",
            tr(
                "Telnet 등 평문 접속을 허용하거나 SSH로 제한하지 않은 vty 라인이 있습니다.",
                "Some vty lines allow cleartext access such as Telnet or are not limited to SSH.",
            ),
            seen,
        )
    return _pass(
        "N-08",
        tr("vty 원격 접속이 SSH로 제한되어 있습니다.", "vty remote access is limited to SSH."),
        seen,
    )


def n09(cfg: CiscoConfig) -> NetFinding:
    aux = cfg.line_sections("aux")
    body = [f"{aux[0].header}: " + "; ".join(aux[0].body)] if aux else []
    return review(
        "N-09",
        tr(
            "보조 입출력 포트(aux) 제한은 사용 여부에 달려 있어 확인이 필요합니다. "
            "쓰지 않으면 no exec, transport input none을 권고합니다.",
            "Restricting the auxiliary port depends on whether it is used and needs review; "
            "when unused, no exec and transport input none are recommended.",
        ),
        body,
    )


def n10(cfg: CiscoConfig) -> NetFinding:
    banners = cfg.find_global(r"^banner\s+(motd|login|exec)")
    if banners:
        return _pass(
            "N-10",
            tr("로그인 경고 배너가 설정되어 있습니다.", "A login warning banner is set."),
            banners,
        )
    return _fail(
        "N-10",
        tr(
            "로그인 경고 배너(banner motd/login/exec)가 없습니다.",
            "No login warning banner (banner motd/login/exec) is set.",
        ),
    )


def n11(cfg: CiscoConfig) -> NetFinding:
    hosts = cfg.find_global(r"^logging\s+(host\s+)?\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")
    hosts += cfg.find_global(r"^logging\s+host\b")
    if hosts:
        return _pass(
            "N-11",
            tr("원격 로그 서버가 설정되어 있습니다.", "A remote log server is configured."),
            sorted(set(hosts)),
        )
    return _fail(
        "N-11",
        tr(
            "별도 로그 서버(logging <서버 IP>)가 없습니다.",
            "No separate log server (logging <server IP>) is configured.",
        ),
    )


# --- 3. patch management (N-12) ---------------------------------------------------------


def n12(cfg: CiscoConfig) -> NetFinding:
    return review(
        "N-12",
        tr(
            "보안 패치와 벤더 권고 적용은 현재 버전과 최신 버전·지원 종료일을 비교해야 "
            "하므로 확인이 필요합니다.",
            "Applying security patches and vendor advisories needs review against the current "
            "version, the latest version and the end-of-support date.",
        ),
    )


# --- 4. log management (N-13 .. N-16) ---------------------------------------------------


def n13(cfg: CiscoConfig) -> NetFinding:
    buf = cfg.find_global(r"^logging buffered")
    return review(
        "N-13",
        tr(
            "로깅 버퍼 크기가 쌓이는 로그보다 큰지는 로그량을 재야 하므로 확인이 필요합니다.",
            "Whether the logging buffer is larger than the logs it holds needs review against "
            "the log volume.",
        ),
        buf,
    )


def n14(cfg: CiscoConfig) -> NetFinding:
    return review(
        "N-14",
        tr(
            "정책에 맞는 로깅인지는 기관의 로그 정책과 대조해야 하므로 확인이 필요합니다.",
            "Whether logging matches policy needs review against the organisation's log policy.",
        ),
        cfg.find_global(r"^logging\b")[:12],
    )


def n15(cfg: CiscoConfig) -> NetFinding:
    ntp = cfg.find_global(r"^ntp server\b")
    if ntp:
        return _pass(
            "N-15",
            tr("NTP 서버와 시각을 동기화합니다.", "Time is synchronised with an NTP server."),
            ntp,
        )
    return _fail(
        "N-15",
        tr("NTP 서버(ntp server <IP>) 연동이 없습니다.", "No NTP server (ntp server <IP>) is set."),
    )


def n16(cfg: CiscoConfig) -> NetFinding:
    ts = cfg.find_global(r"^service timestamps log\b")
    if ts:
        return _pass(
            "N-16",
            tr("로그에 시각(timestamp)이 기록됩니다.", "Logs are timestamped."),
            ts,
        )
    return _fail(
        "N-16",
        tr(
            "로그 타임스탬프(service timestamps log datetime)가 없습니다.",
            "No log timestamp (service timestamps log datetime) is set.",
        ),
    )


# --- 5. function management (N-17 .. N-38) ----------------------------------------------


def _snmp_communities(cfg: CiscoConfig) -> list[str]:
    return cfg.find_global(r"^snmp-server community\b")


def n17(cfg: CiscoConfig) -> NetFinding:
    snmp = cfg.find_global(r"^snmp-server\b")
    if not snmp:
        return _pass(
            "N-17",
            tr("SNMP 서비스가 설정되어 있지 않습니다.", "No SNMP service is configured."),
        )
    return review(
        "N-17",
        tr(
            "SNMP가 켜져 있습니다. 필요하지 않으면 끄고, 필요하면 SNMPv3를 권고합니다. "
            "사용 여부는 확인이 필요합니다.",
            "SNMP is enabled. Turn it off if it is not needed, and prefer SNMPv3 if it is; "
            "whether it is needed needs review.",
        ),
        cfg.masked(snmp)[:12],
    )


def n18(cfg: CiscoConfig) -> NetFinding:
    communities = _snmp_communities(cfg)
    if not communities:
        return _pass(
            "N-18",
            tr("SNMP community가 설정되어 있지 않습니다.", "No SNMP community string is set."),
        )
    weak: list[str] = []
    for line in communities:
        match = re.match(r"snmp-server community\s+(\S+)", line, re.IGNORECASE)
        if not match:
            continue
        value = match.group(1)
        if len(value) < 8 or _char_classes(value) < 3 or value.lower() in {"public", "private"}:
            weak.append(line)
    if weak:
        return _fail(
            "N-18",
            tr(
                "제조사 기본값이거나 8자 미만 또는 문자 종류가 3가지 미만인 SNMP community가 "
                "있습니다.",
                "An SNMP community string is a vendor default, under 8 characters, or uses "
                "fewer than 3 character classes.",
            ),
            cfg.masked(weak),
        )
    return _pass(
        "N-18",
        tr(
            "SNMP community 문자열이 8자 이상, 3가지 이상 문자 종류입니다. "
            "가이드의 제조사 기본값 목록과는 대조하지 않았습니다.",
            "The SNMP community strings are at least 8 characters with 3 or more character "
            "classes. They were not compared against the guide's vendor-default list.",
        ),
        cfg.masked(communities),
    )


def n19(cfg: CiscoConfig) -> NetFinding:
    communities = _snmp_communities(cfg)
    if not communities:
        return _pass(
            "N-19",
            tr("SNMP가 꺼져 있어 접근 제어가 필요 없습니다.", "SNMP is off, so no ACL is needed."),
        )
    no_acl = [c for c in communities if not re.search(r"(RO|RW)\s+\S+\s*$", c, re.IGNORECASE)]
    if no_acl:
        return _fail(
            "N-19",
            tr(
                "접근 ACL이 없는 SNMP community가 있습니다.",
                "An SNMP community has no access-control ACL.",
            ),
            cfg.masked(no_acl),
        )
    return _pass(
        "N-19",
        tr(
            "SNMP community에 접근 ACL이 적용되어 있습니다.",
            "The SNMP communities apply an access ACL.",
        ),
        cfg.masked(communities),
    )


def n20(cfg: CiscoConfig) -> NetFinding:
    communities = _snmp_communities(cfg)
    if not communities:
        return _pass(
            "N-20",
            tr("SNMP가 꺼져 있습니다.", "SNMP is off."),
        )
    rw = [c for c in communities if re.search(r"\bRW\b", c, re.IGNORECASE)]
    if rw:
        return _fail(
            "N-20",
            tr(
                "읽기·쓰기(RW) 권한의 SNMP community가 있습니다. 읽기 전용(RO)을 권고합니다.",
                "An SNMP community has read-write (RW) access; read-only (RO) is recommended.",
            ),
            cfg.masked(rw),
        )
    return _pass(
        "N-20",
        tr("SNMP community가 읽기 전용(RO)입니다.", "The SNMP communities are read-only (RO)."),
        cfg.masked(communities),
    )


def n21(cfg: CiscoConfig) -> NetFinding:
    server = cfg.find_global(r"^tftp-server\b")
    if server:
        return _fail(
            "N-21",
            tr(
                "TFTP 서버 기능(tftp-server)이 켜져 있습니다. no service tftp로 차단하세요.",
                "The TFTP server (tftp-server) is enabled; block it with no service tftp.",
            ),
            server,
        )
    return _pass(
        "N-21",
        tr("TFTP 서버 기능이 보이지 않습니다.", "No TFTP server is configured."),
    )


def n22(cfg: CiscoConfig) -> NetFinding:
    acls = cfg.find_global(r"^access-list\s+1[0-9][0-9]\b")
    groups = cfg.find(r"ip access-group\s+\S+\s+in")
    return review(
        "N-22",
        tr(
            "스푸핑 방지 필터는 외부 연결 인터페이스에 적용했는지 망 구성에 달려 있어 "
            "확인이 필요합니다.",
            "Anti-spoofing filtering depends on which interface faces outside and needs "
            "review of the network topology.",
        ),
        (acls + groups)[:12],
    )


def n23(cfg: CiscoConfig) -> NetFinding:
    return review(
        "N-23",
        tr(
            "DDoS 방어는 방어 설정이나 대응 장비가 공격 상황에 맞는지 확인이 필요합니다.",
            "DDoS defense needs review of whether the configuration or a separate device fits "
            "the threat.",
        ),
    )


def n24(cfg: CiscoConfig) -> NetFinding:
    up = [s.header for s in cfg.interfaces() if not s.has(r"^shutdown$")]
    return review(
        "N-24",
        tr(
            "사용하지 않는 인터페이스를 꺼야 하는지는 어느 인터페이스를 쓰는지에 달려 있어 "
            "확인이 필요합니다.",
            "Whether unused interfaces are shut down depends on which interfaces are in use "
            "and needs review.",
        ),
        up[:12],
    )


def n25(cfg: CiscoConfig) -> NetFinding:
    has_in = cfg.has_global(r"^service tcp-keepalives-in")
    has_out = cfg.has_global(r"^service tcp-keepalives-out")
    if has_in and has_out:
        return _pass(
            "N-25",
            tr(
                "TCP Keepalive(in/out)가 설정되어 있습니다.", "TCP keepalives (in and out) are set."
            ),
        )
    return _fail(
        "N-25",
        tr(
            "TCP Keepalive(service tcp-keepalives-in/out)가 설정되어 있지 않습니다.",
            "TCP keepalives (service tcp-keepalives-in/out) are not set.",
        ),
    )


def _default_on_block(code: str, cfg: CiscoConfig, pattern: str, good: str, bad: str) -> NetFinding:
    """A feature on by default: a pass needs the disabling line, else it is a fail."""
    if cfg.has_global(pattern):
        return _pass(code, good, cfg.find_global(pattern))
    return _fail(code, bad)


def _default_off_enabled(
    code: str, cfg: CiscoConfig, pattern: str, good: str, bad: str
) -> NetFinding:
    """A feature off by default: an enabling line is a fail, its absence is a pass."""
    hit = cfg.find_global(pattern)
    if hit:
        return _fail(code, bad, hit)
    return _pass(code, good)


def n26(cfg: CiscoConfig) -> NetFinding:
    return _default_off_enabled(
        "N-26",
        cfg,
        r"^(ip finger|service finger)\b",
        tr(
            "Finger 서비스가 보이지 않습니다(기본값 꺼짐).",
            "The finger service is not enabled (off by default).",
        ),
        tr("Finger 서비스가 켜져 있습니다.", "The finger service is enabled."),
    )


def n27(cfg: CiscoConfig) -> NetFinding:
    plain = cfg.find_global(r"^ip http server\b")
    if plain:
        return _fail(
            "N-27",
            tr(
                "평문 웹 서비스(ip http server)가 켜져 있습니다. 필요 없으면 끄거나 "
                "허용 IP만 접속하게 하세요.",
                "The cleartext web service (ip http server) is on; turn it off or restrict it "
                "to allowed IPs.",
            ),
            plain,
        )
    secure = cfg.find_global(r"^ip http secure-server\b")
    if secure and not cfg.has_global(r"^ip http access-class"):
        return review(
            "N-27",
            tr(
                "HTTPS 관리(ip http secure-server)가 켜져 있습니다. 허용 IP 제한을 확인하세요.",
                "HTTPS management (ip http secure-server) is on; confirm it is restricted to "
                "allowed IPs.",
            ),
            secure,
        )
    return _pass(
        "N-27",
        tr("불필요한 웹 서비스가 켜져 있지 않습니다.", "No unneeded web service is on."),
    )


def n28(cfg: CiscoConfig) -> NetFinding:
    hit = cfg.find_global(r"^service (tcp|udp)-small-servers")
    if hit:
        return _fail(
            "N-28",
            tr(
                "TCP/UDP small 서비스가 켜져 있습니다.",
                "TCP/UDP small services are enabled.",
            ),
            hit,
        )
    return _pass(
        "N-28",
        tr(
            "TCP/UDP small 서비스가 보이지 않습니다(기본값 꺼짐).",
            "No TCP/UDP small servers are enabled (off by default).",
        ),
    )


def n29(cfg: CiscoConfig) -> NetFinding:
    if cfg.has_global(r"^no ip bootp server") or cfg.has_global(r"^ip dhcp bootp ignore"):
        return _pass(
            "N-29",
            tr("BOOTP 서버가 차단되어 있습니다.", "The BOOTP server is blocked."),
            cfg.find_global(r"bootp"),
        )
    return review(
        "N-29",
        tr(
            "BOOTP 차단(no ip bootp server) 설정이 없습니다. 기본값이 버전마다 달라 "
            "확인이 필요합니다.",
            "No BOOTP block (no ip bootp server) is set; the default varies by version, so "
            "this needs review.",
        ),
    )


def n30(cfg: CiscoConfig) -> NetFinding:
    if cfg.has_global(r"^no cdp run"):
        return _pass(
            "N-30",
            tr("CDP가 전역으로 차단되어 있습니다.", "CDP is disabled globally."),
            cfg.find_global(r"^no cdp run"),
        )
    return _fail(
        "N-30",
        tr(
            "CDP 차단(no cdp run)이 없습니다. 기본값이 켜짐이라 취약으로 봅니다. "
            "IP 전화가 쓰는지 먼저 확인하세요.",
            "No CDP block (no cdp run) is set; it is on by default, so this is a fail. Check "
            "first whether IP phones use it.",
        ),
    )


def _l3_interfaces(cfg: CiscoConfig) -> list[Section]:
    return [s for s in cfg.interfaces() if s.has(r"ip address")]


def n31(cfg: CiscoConfig) -> NetFinding:
    l3 = _l3_interfaces(cfg)
    enabled = [s.header for s in l3 if s.has(r"^ip directed-broadcast")]
    if enabled:
        return _fail(
            "N-31",
            tr(
                "directed broadcast가 켜진 인터페이스가 있습니다.",
                "Some interfaces have directed broadcast enabled.",
            ),
            enabled,
        )
    return _pass(
        "N-31",
        tr(
            "directed broadcast가 켜진 인터페이스가 없습니다(기본값 꺼짐).",
            "No interface enables directed broadcast (off by default).",
        ),
    )


def n32(cfg: CiscoConfig) -> NetFinding:
    return _default_on_block(
        "N-32",
        cfg,
        r"^no ip source-route",
        tr("source routing이 차단되어 있습니다.", "Source routing is blocked."),
        tr(
            "source routing 차단(no ip source-route)이 없습니다. 기본이 켜짐이라 취약으로 봅니다.",
            "No source-route block (no ip source-route) is set; it is on by default, so this "
            "is a fail.",
        ),
    )


def n33(cfg: CiscoConfig) -> NetFinding:
    l3 = _l3_interfaces(cfg)
    if not l3:
        return review(
            "N-33",
            tr(
                "IP 주소가 있는 인터페이스가 없어 확인이 필요합니다.",
                "No L3 interface to judge; review.",
            ),
        )
    missing = [s.header for s in l3 if not s.has(r"^no ip proxy-arp")]
    if missing:
        return _fail(
            "N-33",
            tr(
                "Proxy ARP를 끄지 않은 인터페이스가 있습니다(기본값 켜짐).",
                "Some interfaces do not disable Proxy ARP (on by default).",
            ),
            missing,
        )
    return _pass(
        "N-33",
        tr(
            "모든 L3 인터페이스에서 Proxy ARP를 껐습니다.", "Every L3 interface disables Proxy ARP."
        ),
    )


def n34(cfg: CiscoConfig) -> NetFinding:
    l3 = _l3_interfaces(cfg)
    if not l3:
        return review(
            "N-34",
            tr(
                "IP 주소가 있는 인터페이스가 없어 확인이 필요합니다.",
                "No L3 interface to judge; review.",
            ),
        )
    bad: list[str] = []
    for s in l3:
        if not s.has(r"^no ip unreachables") or not s.has(r"^no ip redirects"):
            bad.append(s.header)
    if bad:
        return _fail(
            "N-34",
            tr(
                "ICMP unreachable 또는 redirect를 끄지 않은 인터페이스가 있습니다(기본값 켜짐).",
                "Some interfaces do not disable ICMP unreachable or redirect (on by default).",
            ),
            bad,
        )
    return _pass(
        "N-34",
        tr(
            "모든 L3 인터페이스에서 ICMP unreachable와 redirect를 껐습니다.",
            "Every L3 interface disables ICMP unreachable and redirect.",
        ),
    )


def n35(cfg: CiscoConfig) -> NetFinding:
    return _default_off_enabled(
        "N-35",
        cfg,
        r"^ip identd\b",
        tr(
            "identd 서비스가 보이지 않습니다(기본값 꺼짐).",
            "The identd service is not enabled (off by default).",
        ),
        tr("identd 서비스가 켜져 있습니다.", "The identd service is enabled."),
    )


def n36(cfg: CiscoConfig) -> NetFinding:
    if cfg.has_global(r"^no ip domain.lookup"):
        return _pass(
            "N-36",
            tr("Domain lookup이 차단되어 있습니다.", "Domain lookup is blocked."),
            cfg.find_global(r"^no ip domain.lookup"),
        )
    return _fail(
        "N-36",
        tr(
            "Domain lookup 차단(no ip domain-lookup)이 없습니다. 기본값이 켜짐이라 "
            "취약으로 봅니다.",
            "No domain-lookup block (no ip domain-lookup) is set; it is on by default, so "
            "this is a fail.",
        ),
    )


def n37(cfg: CiscoConfig) -> NetFinding:
    return _default_on_block(
        "N-37",
        cfg,
        r"^no service pad",
        tr("PAD 서비스가 차단되어 있습니다.", "The PAD service is blocked."),
        tr(
            "PAD 차단(no service pad)이 없습니다. 기본값이 켜짐이라 취약으로 봅니다.",
            "No PAD block (no service pad) is set; it is on by default, so this is a fail.",
        ),
    )


def n38(cfg: CiscoConfig) -> NetFinding:
    l3 = _l3_interfaces(cfg)
    enabled = [s.header for s in l3 if s.has(r"^ip mask-reply")]
    if enabled:
        return _fail(
            "N-38",
            tr(
                "mask-reply가 켜진 인터페이스가 있습니다.",
                "Some interfaces enable ICMP mask-reply.",
            ),
            enabled,
        )
    return _pass(
        "N-38",
        tr(
            "mask-reply가 켜진 인터페이스가 없습니다(기본값 꺼짐).",
            "No interface enables ICMP mask-reply (off by default).",
        ),
    )


CHECKS: tuple[tuple[str, Check], ...] = (
    ("N-01", n01), ("N-02", n02), ("N-03", n03), ("N-04", n04), ("N-05", n05),
    ("N-06", n06), ("N-07", n07), ("N-08", n08), ("N-09", n09), ("N-10", n10), ("N-11", n11),
    ("N-12", n12),
    ("N-13", n13), ("N-14", n14), ("N-15", n15), ("N-16", n16),
    ("N-17", n17), ("N-18", n18), ("N-19", n19), ("N-20", n20), ("N-21", n21), ("N-22", n22),
    ("N-23", n23), ("N-24", n24), ("N-25", n25), ("N-26", n26), ("N-27", n27), ("N-28", n28),
    ("N-29", n29), ("N-30", n30), ("N-31", n31), ("N-32", n32), ("N-33", n33), ("N-34", n34),
    ("N-35", n35), ("N-36", n36), ("N-37", n37), ("N-38", n38),
)  # fmt: skip
