"""The patch- and log-management items of the KISA Unix chapter (U-64 to U-67), per OS family.

U-64 (patch policy) and U-66 (logging policy) turn on operational policy and up-to-date
version information, which a file-only audit cannot settle, so they are reported "needs
review" with what could be read. U-65 (time synchronisation) and U-67 (log-file permissions)
are judged from configuration and file modes.
"""

from __future__ import annotations

import os
import re
import stat as stat_module
from pathlib import Path

from webposture import confine
from webposture.i18n import tr
from webposture.osaudit.facts import Facts
from webposture.osaudit.files import SCAN_CAP, _display, _is_root, perm_over
from webposture.osaudit.model import OsFamily, OsFinding, finding, review
from webposture.serverside.model import ItemStatus


def u64_patch(facts: Facts) -> OsFinding:
    evidence = []
    osr = facts.kv("/etc/os-release")
    if osr:
        name = (osr.get("pretty_name") or osr.get("name", "")).strip('"')
        version = osr.get("version_id", "").strip('"')
        if name or version:
            evidence.append(f"OS: {name} {version}".strip())
    kernel = facts.text("/proc/sys/kernel/osrelease")
    if kernel and kernel.strip():
        evidence.append(f"kernel: {kernel.strip()}")
    return review(
        "U-64",
        tr(
            "주기적 보안 패치는 패치 정책과 OS·커널 버전의 지원 종료·최신 보안 패치 여부를 "
            "함께 확인해야 합니다.",
            "Periodic security patching is confirmed together with the patch policy and whether "
            "the OS and kernel version are end-of-life or carry the latest security patch.",
        ),
        evidence,
    )


def u65_ntp(facts: Facts) -> OsFinding:
    configured = []
    # /etc/inet/ntp.conf is the Solaris location; the others cover Linux, AIX and HP-UX.
    for path in (
        "/etc/chrony.conf",
        "/etc/chrony/chrony.conf",
        "/etc/ntp.conf",
        "/etc/inet/ntp.conf",
    ):
        text = facts.text(path)
        if text and re.search(r"(?m)^\s*(server|pool)\s+\S", text):
            configured.append(path)
    timesyncd = facts.kv("/etc/systemd/timesyncd.conf")
    if timesyncd and timesyncd.get("ntp"):
        configured.append("/etc/systemd/timesyncd.conf")
    if configured:
        return finding(
            "U-65",
            ItemStatus.PASS,
            tr(
                "시각 동기화(NTP/Chrony)가 설정돼 있습니다.",
                "Time synchronisation (NTP/Chrony) is configured.",
            ),
            configured,
        )
    if facts.family is not OsFamily.LINUX:
        # The service may run under a manager this audit cannot read (SMF, SRC), so ask.
        return review(
            "U-65",
            tr(
                "시각 동기화 설정 파일을 찾지 못했습니다. 서비스 관리자(예: SMF, lssrc)로 "
                "ntpd/xntpd가 도는지 확인하고, 없으면 시각 서버를 설정하십시오.",
                "No time-synchronisation configuration file was found. Confirm whether ntpd or "
                "xntpd runs under the service manager (SMF, lssrc), and configure a time server "
                "if not.",
            ),
        )
    return finding(
        "U-65",
        ItemStatus.FAIL,
        tr(
            "시각 동기화 설정을 찾지 못했습니다. NTP나 Chrony에 시각 서버를 설정하십시오.",
            "No time-synchronisation setting was found. Configure a time server in NTP or Chrony.",
        ),
    )


def u66_logging(facts: Facts) -> OsFinding:
    found = []
    if facts.text("/etc/rsyslog.conf") is not None:
        found.append("/etc/rsyslog.conf")
    rsyslog_d = facts.root / "etc/rsyslog.d"
    try:
        if rsyslog_d.is_dir():
            found.append("/etc/rsyslog.d/")
    except OSError:
        pass
    return review(
        "U-66",
        tr(
            "로그가 정책대로 설정돼 실제로 남는지는 로그 정책과 함께 확인해야 합니다.",
            "Whether logging is set up per policy and logs are actually written is confirmed "
            "together with the logging policy.",
        ),
        found,
    )


def _log_dirs(facts: Facts) -> list[Path]:
    """The log directories each family uses: /var/log, plus /var/adm on the others (which
    covers HP-UX's /var/adm/syslog as a subdirectory)."""
    rels = ["var/log"]
    if facts.family in (OsFamily.SOLARIS, OsFamily.AIX, OsFamily.HPUX):
        rels.append("var/adm")
    dirs: list[Path] = []
    for rel in rels:
        base = facts.root / rel
        try:
            if base.is_dir():
                dirs.append(base)
        except OSError:
            pass
    return dirs


def u67_log_perms(facts: Facts) -> OsFinding:
    dirs = _log_dirs(facts)
    if not dirs:
        return finding(
            "U-67",
            ItemStatus.PASS,
            tr("로그 디렉터리가 없습니다(해당 없음).", "No log directory is present."),
        )
    names = facts.uid_names()
    offenders = []
    examined = 0
    capped = False
    for base in dirs:
        for dirpath, _dirs, filenames in confine.walk(base, followlinks=False):
            for name in filenames:
                if examined >= SCAN_CAP:
                    capped = True
                    break
                examined += 1
                full = os.path.join(dirpath, name)
                try:
                    info = os.lstat(full)
                except OSError:
                    continue
                if not stat_module.S_ISREG(info.st_mode):
                    continue
                mode = stat_module.S_IMODE(info.st_mode)
                if not _is_root(info.st_uid, names) or perm_over(mode, 0o644):
                    owner = names.get(info.st_uid, str(info.st_uid))
                    offenders.append(f"{_display(facts, full)}: {owner} {mode:04o}")
            if capped:
                break
        if capped:
            break
    if offenders:
        return finding(
            "U-67",
            ItemStatus.FAIL,
            tr(
                "로그 파일의 소유자가 root가 아니거나 권한이 644를 넘습니다.",
                "A log file is not owned by root or is more permissive than 644.",
            ),
            offenders[:12],
        )
    if capped:
        return review(
            "U-67",
            tr(
                "로그 파일이 너무 많아 전체를 보지 못했습니다. 소유자 root·권한 ≤644인지 "
                "확인하십시오.",
                "There are too many log files to scan fully. Confirm they are owned by root and "
                "no more permissive than 644.",
            ),
        )
    return finding(
        "U-67",
        ItemStatus.PASS,
        tr(
            "로그 파일의 소유자가 root이고 권한이 644 이하입니다.",
            "The log files are owned by root and no more permissive than 644.",
        ),
    )


CHECKS = (
    ("U-64", u64_patch, ()),
    ("U-65", u65_ntp, ()),
    ("U-66", u66_logging, ()),
    ("U-67", u67_log_perms, ()),
)
