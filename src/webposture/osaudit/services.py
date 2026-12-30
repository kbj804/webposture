"""The service-management items of the KISA Unix chapter (U-34 to U-63), per OS family.

Many items ask whether a network service is turned off. On a real host the guide runs
``systemctl``/``svcs``/``ps``; this audit only reads files, so it judges a service's
*configured* state: an uncommented line in ``/etc/inetd.conf``, an xinetd file without
``disable = yes``, or a systemd ``.wants`` symlink means the service is enabled. A service
with no trace in any of these is read as not configured to run. The run's note says this
rests on configuration, not the live process list, so where that distinction matters the
operator confirms with the service manager.

Version items (mail, DNS) and the broader policy items are left "needs review". SNMP
community strings are secret-like: their values are never copied into the evidence.
"""

from __future__ import annotations

import re

from webposture import confine
from webposture.i18n import tr
from webposture.osaudit.facts import Facts
from webposture.osaudit.files import _is_root, perm_over
from webposture.osaudit.model import OsFamily, OsFinding, finding, review
from webposture.serverside.model import ItemStatus

NO_LOGIN_SHELLS = frozenset({"/bin/false", "/sbin/nologin", "/usr/sbin/nologin", "/usr/bin/false"})


def _pass(code: str, summary: str, evidence: list[str] | None = None) -> OsFinding:
    return finding(code, ItemStatus.PASS, summary, evidence)


def _fail(code: str, summary: str, evidence: list[str] | None = None) -> OsFinding:
    return finding(code, ItemStatus.FAIL, summary, evidence)


# --- service enable-state ----------------------------------------------------------------


def _systemd_enabled(facts: Facts, unit: str) -> bool:
    """Whether a systemd unit is enabled, read as a ``.wants`` symlink under
    /etc/systemd/system (the file the enable step writes). The live state is not read."""
    base = facts.root / "etc/systemd/system"
    try:
        exists = base.is_dir()
    except OSError:
        return False
    if not exists:
        return False
    for dirpath, _dirs, files in confine.walk(base, followlinks=False):
        if dirpath.endswith(".wants") and unit in files:
            return True
    return False


def _enabled(
    facts: Facts,
    inetd: tuple[str, ...] = (),
    xinetd: tuple[str, ...] = (),
    systemd: tuple[str, ...] = (),
) -> list[str]:
    """The given services that are configured to run, each as a short label for the evidence."""
    found: list[str] = []
    text = facts.text("/etc/inetd.conf")
    if text:
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            # The first field is [host:]service[/rpc-version]; keep the service name.
            first = line.split()[0].rsplit(":", 1)[-1]
            name = first.split("/", 1)[0]
            if name in inetd:
                found.append(f"inetd:{name}")
    for name in xinetd:
        conf = facts.text(f"/etc/xinetd.d/{name}")
        if conf is None:
            continue
        if re.search(r"disable\s*=\s*yes", conf):
            continue
        found.append(f"xinetd:{name}")
    for unit in systemd:
        if _systemd_enabled(facts, unit):
            found.append(f"systemd:{unit}")
    return found


def _off_item(
    facts: Facts,
    code: str,
    label: str,
    *,
    inetd: tuple[str, ...] = (),
    xinetd: tuple[str, ...] = (),
    systemd: tuple[str, ...] = (),
) -> OsFinding:
    """An item whose criterion is that a service is turned off: fail when it is configured to
    run, pass otherwise. ``label`` is the already-localized service name for the message."""
    on = _enabled(facts, inetd, xinetd, systemd)
    if on:
        return _fail(
            code,
            tr(
                f"{label} 서비스가 켜져 있습니다. 쓰지 않으면 끄십시오.",
                f"The {label} service is configured to run. Turn it off if it is not needed.",
            ),
            on,
        )
    # On Linux the readable files (inetd.conf, xinetd, systemd .wants) are the whole picture,
    # so "not found" means off. On Solaris, AIX and HP-UX a service can be enabled through a
    # service manager this audit cannot read (SMF/inetadm, SRC/lssrc, rc.config.d), so "not in
    # inetd.conf" is not proof it is off: ask for a check instead of passing.
    if facts.family is not OsFamily.LINUX:
        manager = _service_manager(facts.family)
        return review(
            code,
            tr(
                f"{label} 서비스가 inetd 설정에는 없지만, {manager}로 켜져 있을 수 있어 "
                "확인이 필요합니다. 쓰지 않으면 끄십시오.",
                f"The {label} service is not in the inetd configuration, but it may be enabled "
                f"through {manager}, which this check cannot read; confirm it. Turn it off if "
                "it is not needed.",
            ),
        )
    return _pass(
        code,
        tr(
            f"{label} 서비스가 켜져 있지 않습니다(설정 기준).",
            f"The {label} service is not configured to run (by configuration).",
        ),
    )


def _service_manager(family: OsFamily) -> str:
    """The service manager whose state this file-based audit cannot read, per family."""
    return {
        OsFamily.SOLARIS: "inetadm·svcs",
        OsFamily.AIX: "lssrc",
        OsFamily.HPUX: "ps·/etc/rc.config.d",
    }.get(family, "")


# --- service items -----------------------------------------------------------------------


def u34_finger(facts: Facts) -> OsFinding:
    return _off_item(facts, "U-34", tr("Finger", "finger"), inetd=("finger",), xinetd=("finger",))


def u35_anonymous(facts: Facts) -> OsFinding:
    bad = []
    for entry in facts.passwd() or []:
        if entry.name in ("ftp", "anonymous"):
            bad.append(tr(f"{entry.name} 계정 존재", f"{entry.name} account present"))
    vsftpd = facts.kv("/etc/vsftpd/vsftpd.conf") or facts.kv("/etc/vsftpd.conf")
    if vsftpd and vsftpd.get("anonymous_enable", "no").lower() in ("yes", "true", "1"):
        bad.append("vsftpd anonymous_enable=YES")
    proftpd = facts.text("/etc/proftpd/proftpd.conf") or facts.text("/etc/proftpd.conf")
    if proftpd and re.search(r"<Anonymous", proftpd, re.IGNORECASE):
        bad.append("proftpd <Anonymous> block")
    smb = facts.text("/etc/samba/smb.conf")
    if smb and re.search(r"guest\s+ok\s*=\s*yes", smb, re.IGNORECASE):
        bad.append("samba guest ok = yes")
    if bad:
        return _fail(
            "U-35",
            tr(
                "FTP·Samba 등 공유 서비스에 익명 접근이 열려 있습니다.",
                "Anonymous access to a shared service (FTP, Samba) is open.",
            ),
            bad,
        )
    return _pass(
        "U-35",
        tr(
            "익명 접근이 열린 공유 서비스를 찾지 못했습니다.",
            "No shared service with anonymous access was found.",
        ),
    )


def u36_rservices(facts: Facts) -> OsFinding:
    return _off_item(
        facts,
        "U-36",
        tr("r 계열(rlogin·rsh·rexec)", "r-services (rlogin, rsh, rexec)"),
        inetd=("shell", "login", "exec", "rlogin", "rsh", "rexec"),
        xinetd=("rlogin", "rsh", "rexec", "rlogin", "shell", "login", "exec"),
    )


def u37_cron_perms(facts: Facts) -> OsFinding:
    names = facts.uid_names()
    bad = []
    for binary in ("/usr/bin/crontab", "/usr/bin/at"):
        info = facts.stat(binary)
        if info is None:
            continue
        if not _is_root(info.uid, names) or perm_over(info.mode, 0o750):
            bad.append(f"{binary}: {info.mode:04o}")
    for control in (
        "/etc/cron.allow",
        "/etc/cron.deny",
        "/etc/at.allow",
        "/etc/at.deny",
        "/etc/crontab",
    ):
        info = facts.stat(control)
        if info is None:
            continue
        if perm_over(info.mode, 0o640):
            bad.append(f"{control}: {info.mode:04o}")
    if bad:
        return _fail(
            "U-37",
            tr(
                "cron·at 명령이나 제어 파일의 권한이 기준을 벗어납니다(명령 ≤750·SUID 제거, "
                "제어 파일 ≤640).",
                "A cron/at command or control file is outside the criterion (commands <= 750 "
                "with no SUID, control files <= 640).",
            ),
            bad,
        )
    return _pass(
        "U-37",
        tr(
            "cron·at 명령과 제어 파일의 권한이 기준에 맞습니다.",
            "The cron/at commands and control files meet the permission criterion.",
        ),
    )


def u38_dos_services(facts: Facts) -> OsFinding:
    return _off_item(
        facts,
        "U-38",
        tr(
            "DoS에 취약한(echo·discard·daytime·chargen)",
            "DoS-prone (echo, discard, daytime, chargen)",
        ),
        inetd=("echo", "discard", "daytime", "chargen"),
        xinetd=(
            "echo",
            "discard",
            "daytime",
            "chargen",
            "echo-stream",
            "echo-dgram",
            "chargen-stream",
            "chargen-dgram",
            "daytime-stream",
            "daytime-dgram",
            "discard-stream",
            "discard-dgram",
        ),
    )


def u39_nfs(facts: Facts) -> OsFinding:
    return _off_item(
        facts,
        "U-39",
        tr("불필요한 NFS", "unnecessary NFS"),
        systemd=("nfs-server.service", "nfs.service", "nfs-kernel-server.service"),
    )


def u40_nfs_access(facts: Facts) -> OsFinding:
    text = facts.text("/etc/exports")
    if text is None:
        return _pass(
            "U-40",
            tr("NFS 익스포트 설정이 없습니다(해당 없음).", "No NFS exports are configured."),
        )
    bad = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        # "/path host(opts) host2(opts)" — a share with no host, or one open to everyone.
        fields = line.split()
        if len(fields) < 2 or any(f.startswith("*") or f.startswith("(") for f in fields[1:]):
            bad.append(line)
    info = facts.stat("/etc/exports")
    if info is not None and perm_over(info.mode, 0o644):
        bad.append(f"/etc/exports: {info.mode:04o}")
    if bad:
        return _fail(
            "U-40",
            tr(
                "NFS 공유가 모든 호스트에 열려 있거나 설정 파일 권한이 644를 넘습니다.",
                "An NFS share is open to every host, or the exports file is more permissive "
                "than 644.",
            ),
            bad,
        )
    return _pass(
        "U-40",
        tr(
            "NFS 공유가 특정 대상으로 제한돼 있습니다.",
            "The NFS shares are limited to specific hosts.",
        ),
    )


def u41_automount(facts: Facts) -> OsFinding:
    return _off_item(
        facts, "U-41", tr("automountd(autofs)", "automountd (autofs)"), systemd=("autofs.service",)
    )


def u42_rpc(facts: Facts) -> OsFinding:
    return _off_item(
        facts,
        "U-42",
        tr("불필요한 RPC", "unnecessary RPC"),
        inetd=(
            "rstatd",
            "rusersd",
            "sprayd",
            "walld",
            "rquotad",
            "rpc.cmsd",
            "ttdbserver",
            "rpc.rstatd",
            "rpc.rusersd",
            "rpc.sprayd",
            "rpc.walld",
            "rpc.rquotad",
        ),
        systemd=("rpcbind.service", "rpcbind.socket"),
    )


def u43_nis(facts: Facts) -> OsFinding:
    return _off_item(
        facts,
        "U-43",
        tr("NIS(ypserv 등)", "NIS (ypserv and the like)"),
        systemd=(
            "ypserv.service",
            "ypbind.service",
            "ypxfrd.service",
            "rpc.yppasswdd.service",
            "rpc.ypupdated.service",
        ),
    )


def u44_tftp_talk(facts: Facts) -> OsFinding:
    return _off_item(
        facts,
        "U-44",
        tr("tftp·talk", "tftp and talk"),
        inetd=("tftp", "talk", "ntalk"),
        xinetd=("tftp", "talk", "ntalk"),
        systemd=("tftp.socket", "tftp.service"),
    )


def _mail_configs(facts: Facts) -> dict[str, str]:
    """The readable configuration of each mail server present, keyed by server name."""
    configs = {}
    for name, path in (
        ("sendmail", "/etc/mail/sendmail.cf"),
        ("postfix", "/etc/postfix/main.cf"),
        ("exim", "/etc/exim/exim.conf"),
        ("exim", "/etc/exim4/exim4.conf"),
    ):
        text = facts.text(path)
        if text is not None:
            configs[name] = text
    return configs


def u45_mail_version(facts: Facts) -> OsFinding:
    return review(
        "U-45",
        tr(
            "메일 서비스 버전이 최신인지는 설치된 버전과 벤더의 권고를 함께 확인해야 합니다. "
            "쓰지 않으면 중지하십시오.",
            "Whether the mail service is up to date is confirmed against the installed version "
            "and the vendor's advisories. Turn it off if it is not used.",
        ),
    )


def u46_mail_queue(facts: Facts) -> OsFinding:
    configs = _mail_configs(facts)
    if not configs:
        return _pass(
            "U-46",
            tr("메일 서비스 설정이 없습니다(해당 없음).", "No mail service is configured."),
        )
    if "sendmail" in configs:
        if re.search(r"PrivacyOptions.*restrictqrun", configs["sendmail"]):
            return _pass(
                "U-46",
                tr(
                    "Sendmail에 restrictqrun이 설정돼 일반 사용자의 큐 조작이 제한됩니다.",
                    "Sendmail sets restrictqrun, so ordinary users cannot work the queue.",
                ),
            )
        return _fail(
            "U-46",
            tr(
                "Sendmail PrivacyOptions에 restrictqrun이 없어 일반 사용자가 메일 큐를 다룰 수 "
                "있습니다.",
                "Sendmail's PrivacyOptions lacks restrictqrun, so ordinary users can work the "
                "mail queue.",
            ),
        )
    return review(
        "U-46",
        tr(
            "일반 사용자의 메일 큐 조작 제한은 postsuper·exiqgrep 등의 실행 권한을 함께 "
            "확인해야 합니다.",
            "Restricting ordinary users from the mail queue is confirmed together with the "
            "execute permission of postsuper/exiqgrep.",
        ),
    )


def u47_mail_relay(facts: Facts) -> OsFinding:
    configs = _mail_configs(facts)
    if not configs:
        return _pass(
            "U-47",
            tr("메일 서비스 설정이 없습니다(해당 없음).", "No mail service is configured."),
        )
    if "sendmail" in configs and "promiscuous_relay" in configs["sendmail"]:
        return _fail(
            "U-47",
            tr(
                "Sendmail에 promiscuous_relay가 있어 릴레이가 열려 있습니다.",
                "Sendmail has promiscuous_relay, so mail relay is open.",
            ),
        )
    if "postfix" in configs:
        kv = facts.kv("/etc/postfix/main.cf") or {}
        networks = kv.get("mynetworks", "")
        if "0.0.0.0/0" in networks or networks.strip() == "0.0.0.0":
            return _fail(
                "U-47",
                tr(
                    "Postfix mynetworks가 모든 주소를 허용해 릴레이가 열려 있습니다.",
                    "Postfix mynetworks allows every address, so mail relay is open.",
                ),
            )
    return review(
        "U-47",
        tr(
            "릴레이 제한은 메일 서버의 릴레이·수신 정책 전체를 함께 확인해야 합니다.",
            "Relay restriction is confirmed together with the mail server's whole relay and "
            "recipient policy.",
        ),
    )


def u48_expn_vrfy(facts: Facts) -> OsFinding:
    configs = _mail_configs(facts)
    if not configs:
        return _pass(
            "U-48",
            tr("메일 서비스 설정이 없습니다(해당 없음).", "No mail service is configured."),
        )
    if "sendmail" in configs:
        text = configs["sendmail"]
        # The guide requires BOTH EXPN and VRFY blocked; goaway covers both at once.
        both_blocked = "noexpn" in text and "novrfy" in text
        if "goaway" in text or both_blocked:
            return _pass(
                "U-48",
                tr("Sendmail에서 EXPN·VRFY가 제한됩니다.", "Sendmail restricts EXPN and VRFY."),
            )
        return _fail(
            "U-48",
            tr(
                "Sendmail PrivacyOptions에 noexpn·novrfy(또는 goaway)가 없습니다.",
                "Sendmail's PrivacyOptions lacks noexpn/novrfy (or goaway).",
            ),
        )
    if "postfix" in configs:
        kv = facts.kv("/etc/postfix/main.cf") or {}
        if kv.get("disable_vrfy_command", "no").lower() in ("yes", "true"):
            return _pass(
                "U-48",
                tr(
                    "Postfix에서 VRFY가 비활성화돼 있습니다(EXPN 미지원).",
                    "Postfix disables VRFY (EXPN is not supported).",
                ),
            )
        return _fail(
            "U-48",
            tr(
                "Postfix disable_vrfy_command이 yes가 아닙니다.",
                "Postfix disable_vrfy_command is not set to yes.",
            ),
        )
    return review(
        "U-48",
        tr(
            "EXPN·VRFY 제한을 해당 메일 서버 설정에서 확인하십시오.",
            "Confirm the EXPN/VRFY restriction in the mail server's own configuration.",
        ),
    )


def u49_dns_version(facts: Facts) -> OsFinding:
    return review(
        "U-49",
        tr(
            "DNS 서비스(BIND) 버전이 최신인지는 설치된 버전과 ISC 취약점 정보를 함께 확인해야 "
            "합니다. 쓰지 않으면 중지하십시오.",
            "Whether the DNS service (BIND) is up to date is confirmed against the installed "
            "version and ISC's advisories. Turn it off if it is not used.",
        ),
    )


def _named_conf(facts: Facts) -> str | None:
    for path in ("/etc/named.conf", "/etc/bind/named.conf.options", "/etc/bind/named.conf"):
        text = facts.text(path)
        if text is not None:
            return text
    return None


def u50_zone_transfer(facts: Facts) -> OsFinding:
    text = _named_conf(facts)
    if text is None:
        return _pass(
            "U-50",
            tr("DNS(BIND) 설정이 없습니다(해당 없음).", "No DNS (BIND) configuration is present."),
        )
    blocks = re.findall(r"allow-transfer\s*\{([^}]*)\}", text)
    if not blocks:
        return review(
            "U-50",
            tr(
                "named 설정에 allow-transfer가 없습니다. include 파일을 포함해 영역 전송 대상이 "
                "제한되는지 확인하십시오.",
                "The named configuration has no allow-transfer. Confirm the zone-transfer "
                "targets are restricted, including any include files.",
            ),
        )
    if any(re.search(r"\bany\b", value) for value in blocks):
        return _fail(
            "U-50",
            tr(
                "allow-transfer가 any로 설정돼 누구에게나 영역 전송을 허용합니다.",
                "allow-transfer is set to any, allowing a zone transfer to anyone.",
            ),
        )
    return _pass(
        "U-50",
        tr(
            "영역 전송이 지정한 대상으로 제한돼 있습니다.",
            "Zone transfer is limited to specified targets.",
        ),
    )


def u51_dynamic_update(facts: Facts) -> OsFinding:
    text = _named_conf(facts)
    if text is None:
        return _pass(
            "U-51",
            tr("DNS(BIND) 설정이 없습니다(해당 없음).", "No DNS (BIND) configuration is present."),
        )
    blocks = re.findall(r"allow-update\s*\{([^}]*)\}", text)
    if not blocks:
        return review(
            "U-51",
            tr(
                "named 설정에 allow-update가 없습니다. include 파일을 포함해 동적 업데이트가 "
                "제한되는지 확인하십시오.",
                "The named configuration has no allow-update. Confirm dynamic update is "
                "restricted, including any include files.",
            ),
        )
    if any(re.search(r"\bany\b", value) for value in blocks):
        return _fail(
            "U-51",
            tr(
                "allow-update가 any로 설정돼 누구나 동적 업데이트를 할 수 있습니다.",
                "allow-update is set to any, letting anyone send dynamic updates.",
            ),
        )
    return _pass(
        "U-51",
        tr(
            "동적 업데이트가 꺼져 있거나 지정한 대상으로 제한돼 있습니다.",
            "Dynamic update is off or limited to specified targets.",
        ),
    )


def u52_telnet(facts: Facts) -> OsFinding:
    return _off_item(
        facts,
        "U-52",
        tr("Telnet", "Telnet"),
        inetd=("telnet",),
        xinetd=("telnet",),
        systemd=("telnet.socket", "telnet.service"),
    )


def u53_ftp_banner(facts: Facts) -> OsFinding:
    vsftpd = facts.kv("/etc/vsftpd/vsftpd.conf") or facts.kv("/etc/vsftpd.conf")
    if vsftpd is not None:
        if vsftpd.get("ftpd_banner"):
            return _pass(
                "U-53",
                tr(
                    "vsftpd에 사용자 지정 접속 배너가 설정돼 기본 버전 정보가 드러나지 않습니다.",
                    "vsftpd sets a custom connection banner, so the default version string is "
                    "not shown.",
                ),
            )
        return review(
            "U-53",
            tr(
                "vsftpd에 ftpd_banner가 없습니다. 접속 배너에서 서비스·버전 정보를 숨기도록 "
                "설정하십시오.",
                "vsftpd has no ftpd_banner. Set a banner that hides the service and version.",
            ),
        )
    proftpd = facts.text("/etc/proftpd/proftpd.conf") or facts.text("/etc/proftpd.conf")
    if proftpd is not None:
        if re.search(r"ServerIdent\s+off", proftpd, re.IGNORECASE):
            return _pass(
                "U-53",
                tr("ProFTPD ServerIdent가 off입니다.", "ProFTPD ServerIdent is off."),
            )
        return review(
            "U-53",
            tr(
                "ProFTPD ServerIdent 설정을 확인하십시오.",
                "Confirm the ProFTPD ServerIdent setting.",
            ),
        )
    return _pass(
        "U-53",
        tr("FTP 서비스 설정이 없습니다(해당 없음).", "No FTP service is configured."),
    )


def u54_plaintext_ftp(facts: Facts) -> OsFinding:
    return _off_item(
        facts,
        "U-54",
        tr("평문 FTP", "plaintext FTP"),
        inetd=("ftp",),
        xinetd=("ftp",),
        systemd=("vsftpd.service", "proftpd.service"),
    )


def u55_ftp_shell(facts: Facts) -> OsFinding:
    for entry in facts.passwd() or []:
        if entry.name == "ftp":
            if entry.shell in NO_LOGIN_SHELLS:
                return _pass(
                    "U-55",
                    tr(
                        "ftp 계정의 셸이 로그인할 수 없는 셸입니다.",
                        "The ftp account's shell is a non-login shell.",
                    ),
                    [f"ftp: {entry.shell}"],
                )
            return _fail(
                "U-55",
                tr(
                    "ftp 계정의 셸이 로그인 가능한 셸입니다. /sbin/nologin 등으로 바꾸십시오.",
                    "The ftp account has a login shell. Change it to /sbin/nologin or similar.",
                ),
                [f"ftp: {entry.shell}"],
            )
    return _pass(
        "U-55",
        tr("ftp 계정이 없습니다(해당 없음).", "There is no ftp account (not applicable)."),
    )


def _ftpusers_paths(facts: Facts) -> list[str]:
    return ["/etc/ftpusers", "/etc/ftpd/ftpusers", "/etc/vsftpd/ftpusers", "/etc/vsftpd.ftpusers"]


def u56_ftp_access(facts: Facts) -> OsFinding:
    present = [p for p in _ftpusers_paths(facts) if facts.text(p) is not None]
    vsftpd = facts.kv("/etc/vsftpd/vsftpd.conf") or facts.kv("/etc/vsftpd.conf")
    if not present and vsftpd is None:
        return _pass(
            "U-56",
            tr("FTP 서비스 설정이 없습니다(해당 없음).", "No FTP service is configured."),
        )
    return review(
        "U-56",
        tr(
            "FTP 접속 허용 대상 제한은 ftpusers·user_list와 접근 제어 정책을 함께 확인해야 합니다.",
            "Restricting who may connect to FTP is confirmed together with ftpusers/user_list "
            "and the access-control policy.",
        ),
    )


def u57_ftpusers_root(facts: Facts) -> OsFinding:
    present = []
    for path in _ftpusers_paths(facts):
        text = facts.text(path)
        if text is None:
            continue
        present.append(path)
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if line == "root":
                return _pass(
                    "U-57",
                    tr(
                        "ftpusers에 root가 있어 root로 FTP 접속이 차단됩니다.",
                        "ftpusers lists root, so root cannot log in over FTP.",
                    ),
                    [path],
                )
    if present:  # a file is there, but none of them lists root
        return _fail(
            "U-57",
            tr(
                "ftpusers에 root가 없어 root로 FTP 접속이 가능합니다.",
                "ftpusers does not list root, so root can log in over FTP.",
            ),
            present,
        )
    return _pass(
        "U-57",
        tr("FTP 서비스 설정이 없습니다(해당 없음).", "No FTP service is configured."),
    )


def u58_snmp(facts: Facts) -> OsFinding:
    return _off_item(
        facts, "U-58", tr("불필요한 SNMP", "unnecessary SNMP"), systemd=("snmpd.service",)
    )


def _snmp_communities(facts: Facts) -> tuple[list[tuple[str, str]], bool]:
    """The (community, source) pairs configured, and whether any v3 user is configured.
    The community string is returned only so U-60 can judge its strength; it is never put
    into evidence by the callers."""
    text = facts.text("/etc/snmp/snmpd.conf")
    if text is None:
        return [], False
    pairs: list[tuple[str, str]] = []
    v3 = False
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        key = parts[0].lower()
        if key in ("createuser", "rouser", "rwuser"):
            v3 = True
        elif key in ("rocommunity", "rwcommunity") and len(parts) >= 2:
            source = parts[2] if len(parts) >= 3 else "default"
            pairs.append((parts[1], source))
        elif key == "com2sec" and len(parts) >= 4:
            # com2sec <name> <source> <community>
            pairs.append((parts[3], parts[2]))
    return pairs, v3


def u59_snmp_version(facts: Facts) -> OsFinding:
    if facts.text("/etc/snmp/snmpd.conf") is None:
        return _pass(
            "U-59",
            tr("SNMP 설정이 없습니다(해당 없음).", "No SNMP configuration is present."),
        )
    communities, v3 = _snmp_communities(facts)
    if communities:
        return _fail(
            "U-59",
            tr(
                "SNMP v1/v2c 커뮤니티 설정이 있습니다. v3(인증·암호화)를 사용하십시오.",
                "An SNMP v1/v2c community is configured. Use v3 (authentication and privacy).",
            ),
        )
    if v3:
        return _pass(
            "U-59",
            tr("SNMP가 v3 사용자로 설정돼 있습니다.", "SNMP is configured with a v3 user."),
        )
    return review(
        "U-59",
        tr(
            "SNMP 설정에서 사용 중인 버전을 확인하십시오.",
            "Confirm which SNMP version is in use from the configuration.",
        ),
    )


def _weak_community(value: str) -> bool:
    if value in ("public", "private"):
        return True
    has_alpha = any(c.isalpha() for c in value)
    has_digit = any(c.isdigit() for c in value)
    has_special = any(not c.isalnum() for c in value)
    strong_alnum = has_alpha and has_digit and len(value) >= 10
    strong_special = has_alpha and has_digit and has_special and len(value) >= 8
    return not (strong_alnum or strong_special)


def u60_snmp_community(facts: Facts) -> OsFinding:
    if facts.text("/etc/snmp/snmpd.conf") is None:
        return _pass(
            "U-60",
            tr("SNMP 설정이 없습니다(해당 없음).", "No SNMP configuration is present."),
        )
    communities, _v3 = _snmp_communities(facts)
    if not communities:
        return _pass(
            "U-60",
            tr(
                "v1/v2c 커뮤니티 문자열이 설정돼 있지 않습니다.",
                "No v1/v2c community string is configured.",
            ),
        )
    # The community string itself is a secret and is never placed in the evidence.
    if any(_weak_community(value) for value, _ in communities):
        return _fail(
            "U-60",
            tr(
                "SNMP 커뮤니티 문자열이 public/private이거나 복잡도 기준(영문+숫자 10자 이상, "
                "또는 특수문자 포함 8자 이상)에 못 미칩니다.",
                "An SNMP community string is public/private or below the complexity criterion "
                "(10+ alphanumeric, or 8+ with a special character).",
            ),
        )
    return _pass(
        "U-60",
        tr(
            "SNMP 커뮤니티 문자열이 복잡도 기준을 만족합니다.",
            "The SNMP community strings meet the complexity criterion.",
        ),
    )


def u61_snmp_access(facts: Facts) -> OsFinding:
    if facts.text("/etc/snmp/snmpd.conf") is None:
        return _pass(
            "U-61",
            tr("SNMP 설정이 없습니다(해당 없음).", "No SNMP configuration is present."),
        )
    communities, _ = _snmp_communities(facts)
    if not communities:
        return review(
            "U-61",
            tr(
                "SNMP 접근 제어는 설정에서 허용 네트워크가 제한되는지 확인하십시오.",
                "For SNMP access control, confirm the allowed network is restricted in the "
                "configuration.",
            ),
        )
    if any(src in ("default", "0.0.0.0/0", "0.0.0.0", "") for _, src in communities):
        return _fail(
            "U-61",
            tr(
                "SNMP 접근 출발지가 제한돼 있지 않습니다(default 또는 모든 주소).",
                "The SNMP access source is not restricted (default or every address).",
            ),
        )
    return _pass(
        "U-61",
        tr(
            "SNMP 접근이 특정 네트워크로 제한돼 있습니다.",
            "SNMP access is limited to specific networks.",
        ),
    )


def u62_login_banner(facts: Facts) -> OsFinding:
    for path in ("/etc/motd", "/etc/issue", "/etc/issue.net"):
        text = facts.text(path)
        if text and text.strip():
            return _pass(
                "U-62",
                tr(
                    "접속 시 경고 문구(배너)가 설정돼 있습니다. Telnet·FTP·SMTP·DNS 등 각 "
                    "서비스 배너도 함께 확인하십시오.",
                    "A login warning banner is set. Also confirm the banner of each service "
                    "(Telnet, FTP, SMTP, DNS).",
                ),
                [path],
            )
    return review(
        "U-62",
        tr(
            "서버와 각 서비스 접속 시 경고 문구가 설정됐는지 확인하십시오(/etc/motd, "
            "/etc/issue 등이 비어 있습니다).",
            "Confirm a warning banner is set for the server and each service (/etc/motd, "
            "/etc/issue and the like are empty).",
        ),
    )


def u63_sudoers(facts: Facts) -> OsFinding:
    info = facts.stat("/etc/sudoers")
    if info is None:
        return _pass(
            "U-63",
            tr("/etc/sudoers 파일이 없습니다(해당 없음).", "/etc/sudoers is not present."),
        )
    names = facts.uid_names()
    if _is_root(info.uid, names) and not perm_over(info.mode, 0o640):
        return _pass(
            "U-63",
            tr(
                "/etc/sudoers의 소유자가 root이고 권한이 640 이하입니다.",
                "/etc/sudoers is owned by root and no more permissive than 640.",
            ),
            [f"/etc/sudoers: {info.mode:04o}"],
        )
    return _fail(
        "U-63",
        tr(
            "/etc/sudoers의 소유자나 권한이 기준을 벗어납니다(root 소유, ≤640).",
            "/etc/sudoers' owner or permissions are outside the criterion (root, <= 640).",
        ),
        [f"/etc/sudoers: {info.mode:04o}"],
    )


# The ``needed`` paths are files a check reads that, if present but unreadable (a common case
# for root-only configs like /etc/snmp/snmpd.conf 0600 or named.conf 0640), must hold a pass
# back to "could not check" rather than read as "service not configured".
_INETD = ("/etc/inetd.conf",)
_VSFTPD = ("/etc/vsftpd/vsftpd.conf", "/etc/vsftpd.conf")
_PROFTPD = ("/etc/proftpd/proftpd.conf", "/etc/proftpd.conf")
_FTPUSERS = ("/etc/ftpusers", "/etc/ftpd/ftpusers", "/etc/vsftpd/ftpusers", "/etc/vsftpd.ftpusers")
_NAMED = ("/etc/named.conf", "/etc/bind/named.conf.options", "/etc/bind/named.conf")
_MAIL = ("/etc/mail/sendmail.cf", "/etc/postfix/main.cf", "/etc/exim/exim.conf",
         "/etc/exim4/exim4.conf")  # fmt: skip
_SNMP = ("/etc/snmp/snmpd.conf",)
_CRON = ("/usr/bin/crontab", "/usr/bin/at", "/etc/cron.allow", "/etc/cron.deny",
         "/etc/at.allow", "/etc/at.deny", "/etc/crontab")  # fmt: skip

CHECKS = (
    ("U-34", u34_finger, _INETD),
    ("U-35", u35_anonymous, ("/etc/passwd", *_VSFTPD, "/etc/samba/smb.conf")),
    ("U-36", u36_rservices, _INETD),
    ("U-37", u37_cron_perms, _CRON),
    ("U-38", u38_dos_services, _INETD),
    ("U-39", u39_nfs, ()),
    ("U-40", u40_nfs_access, ("/etc/exports",)),
    ("U-41", u41_automount, ()),
    ("U-42", u42_rpc, _INETD),
    ("U-43", u43_nis, ()),
    ("U-44", u44_tftp_talk, _INETD),
    ("U-45", u45_mail_version, ()),
    ("U-46", u46_mail_queue, _MAIL),
    ("U-47", u47_mail_relay, _MAIL),
    ("U-48", u48_expn_vrfy, _MAIL),
    ("U-49", u49_dns_version, ()),
    ("U-50", u50_zone_transfer, _NAMED),
    ("U-51", u51_dynamic_update, _NAMED),
    ("U-52", u52_telnet, _INETD),
    ("U-53", u53_ftp_banner, (*_VSFTPD, *_PROFTPD)),
    ("U-54", u54_plaintext_ftp, _INETD),
    ("U-55", u55_ftp_shell, ("/etc/passwd",)),
    ("U-56", u56_ftp_access, (*_FTPUSERS, *_VSFTPD)),
    ("U-57", u57_ftpusers_root, _FTPUSERS),
    ("U-58", u58_snmp, ()),
    ("U-59", u59_snmp_version, _SNMP),
    ("U-60", u60_snmp_community, _SNMP),
    ("U-61", u61_snmp_access, _SNMP),
    ("U-62", u62_login_banner, ()),
    ("U-63", u63_sudoers, ()),
)
