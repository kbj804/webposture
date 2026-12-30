"""The file- and directory-management items of the KISA Unix chapter (U-14 to U-33), per OS.

Most items read the owner and permission bits of a known file. A few need a filesystem scan
(no-owner files, SUID/SGID, world-writable, device files, hidden files); those are bounded
and, where the guide leaves the judgment to the operator, reported as "needs review" with the
findings listed. Permissions are compared bitwise, not by number: "644 or less" means no bit
is set beyond 644.

Nothing here changes a file, and no file's contents are needed for these items except the
PATH and umask lines and the `.rhosts`/`hosts.equiv` entries; the shadow file is judged by
its permission bits only, never its contents.
"""

from __future__ import annotations

import os
import stat as stat_module
from collections.abc import Callable

from webposture import confine
from webposture.i18n import tr
from webposture.osaudit.facts import Facts, StatInfo
from webposture.osaudit.model import OsFamily, OsFinding, finding, review
from webposture.serverside.model import ItemStatus

# Directories not descended in a whole-filesystem scan: kernel/pseudo filesystems and
# volatile trees. /dev is scanned only by U-26, which targets it directly.
SKIP_DIRS = frozenset({"proc", "sys", "dev", "run"})
DEV_TMPFS = frozenset({"shm", "mqueue", "hugepages", "pts"})
"""Directories under /dev that are tmpfs mounts and legitimately hold regular files."""
SCAN_CAP = 200000
"""At most this many entries are examined in a whole-filesystem scan; past it the item is
reported "needs review" rather than a scan of part of the tree. A busy server can hold more
files than this, in which case the full-tree items (U-15, U-25) honestly report that they
saw only part and ask for a manual `find`."""

# Shell start-up files that hold a user's environment (U-24), and the login shells that mean
# "no interactive login" (reused idea, but here we only list the dotfiles).
ENV_FILES = (
    ".profile",
    ".kshrc",
    ".cshrc",
    ".bashrc",
    ".bash_profile",
    ".login",
    ".exrc",
    ".netrc",
)

LOGIN_UID_MIN = 1000
"""Interactive user accounts start here on Linux; system accounts are below it."""


def _pass(code: str, summary: str, evidence: list[str] | None = None) -> OsFinding:
    return finding(code, ItemStatus.PASS, summary, evidence)


def _fail(code: str, summary: str, evidence: list[str] | None = None) -> OsFinding:
    return finding(code, ItemStatus.FAIL, summary, evidence)


def perm_over(mode: int, maxmode: int) -> bool:
    """True when ``mode`` sets a permission bit beyond ``maxmode`` (so "mode <= maxmode" is
    false). Compared bitwise over all twelve permission bits, so SUID/SGID/sticky count."""
    return bool(mode & ~maxmode & 0o7777)


def other_write(mode: int) -> bool:
    return bool(mode & 0o002)


def nonowner_write(mode: int) -> bool:
    """Whether anyone but the owner may write (group or other). The guide's "다른 사용자"
    and "그 외" cover group as well as other, unlike U-17's "일반 사용자(other)"."""
    return bool(mode & 0o022)


def _is_root(uid: int, names: dict[int, str]) -> bool:
    """Whether the UID is the root account: UID 0, or a UID that /etc/passwd names ``root``."""
    return uid == 0 or names.get(uid, "") == "root"


def _owner_ok(uid: int, names: dict[int, str], allowed: set[str]) -> bool:
    """Whether the owning UID is root or an account whose name is in ``allowed``."""
    if _is_root(uid, names):
        return True
    return names.get(uid, "") in allowed


_PATH_KEYWORDS = ("export", "set", "typeset", "declare", "readonly")


def _path_value(line: str) -> str | None:
    """The value assigned to the ``PATH`` variable on this line, or ``None`` if the line does
    not set ``PATH``. Matches the variable name exactly, so ``MANPATH`` / ``CLASSPATH`` /
    ``LD_LIBRARY_PATH`` and the like are not mistaken for the command search path."""
    if line.startswith("setenv "):  # csh: setenv PATH value
        parts = line.split(None, 2)
        if len(parts) >= 3 and parts[1] == "PATH":
            return parts[2].strip().strip('"').strip("'")
        return None
    if "=" not in line:
        return None
    left, _, right = line.partition("=")
    name = left.strip()
    for keyword in _PATH_KEYWORDS:
        if name.startswith(keyword + " "):
            name = name[len(keyword) :].strip()
    if name != "PATH":
        return None
    return right.strip().strip('"').strip("'")


def _display(facts: Facts, path: str) -> str:
    """A scanned path shown relative to the audit root, so evidence reads as ``/etc/...``."""
    root = str(facts.root)
    if root != "/" and path.startswith(root):
        path = path[len(root) :] or "/"
    return path


# --- the items -------------------------------------------------------------------------


def u14_root_path(facts: Facts) -> OsFinding:
    """PATH must not have '.' at the front or in the middle (the end is allowed)."""
    sources = ["/etc/profile", "/root/.profile", "/root/.bashrc", "/root/.bash_profile",
               "/root/.kshrc", "/root/.cshrc"]  # fmt: skip
    bad = []
    for name in sources:
        text = facts.text(name)
        if text is None:
            continue
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            value = _path_value(line)
            if value is None:
                continue
            parts = value.split(":")
            # '.' or an empty element (::  or a leading/trailing colon) anywhere but the end.
            for i, part in enumerate(parts):
                if part in (".", "") and i != len(parts) - 1:
                    bad.append(f"{name}: {line}")
                    break
    if bad:
        return _fail(
            "U-14",
            tr(
                "PATH의 맨 앞이나 중간에 현재 디렉터리(`.` 또는 빈 항목)가 있습니다. 끝으로 "
                "옮기거나 제거하십시오.",
                "PATH has the current directory ('.' or an empty element) at the front or "
                "middle. Move it to the end or remove it.",
            ),
            bad,
        )
    return _pass(
        "U-14",
        tr(
            "PATH의 맨 앞이나 중간에 현재 디렉터리가 없습니다.",
            "PATH does not have the current directory at the front or middle.",
        ),
    )


def u15_ownerless(facts: Facts) -> OsFinding:
    uids = set(facts.uid_names())
    gids = {e.gid for e in (facts.group() or []) if e.gid is not None}
    if not uids or not gids:
        # Without the account and group lists, every file would look ownerless; don't scan.
        return review(
            "U-15",
            tr(
                "/etc/passwd나 /etc/group을 읽지 못해 소유자 유무를 판정할 수 없습니다.",
                "/etc/passwd or /etc/group could not be read, so ownerless files cannot be judged.",
            ),
        )
    # The guide's `find / \( -nouser -o -nogroup \)` covers directories and symlinks, not
    # only regular files, so this walk looks at every entry (by lstat, not following links).
    found, capped = _ownerless(facts, uids, gids)
    if capped:
        return review(
            "U-15",
            tr(
                "파일이 너무 많아 전체를 보지 못했습니다. 소유자·그룹이 없는 파일이 있는지 "
                "`find / \\( -nouser -o -nogroup \\)`로 확인하십시오.",
                "There are too many files to scan fully. Check for files with no owner or "
                "group with `find / \\( -nouser -o -nogroup \\)`.",
            ),
        )
    if found:
        return _fail(
            "U-15",
            tr(
                "소유자나 그룹이 없는 파일·디렉터리가 있습니다. 적절한 소유자로 바꾸거나 "
                "삭제하십시오.",
                "There are files or directories with no owner or group. Reassign them to a "
                "valid owner or remove them.",
            ),
            [_display(facts, p) for p in found[:12]],
        )
    return _pass(
        "U-15",
        tr("소유자나 그룹이 없는 파일이 없습니다.", "No file is without an owner or group."),
    )


def _file_perm_item(
    facts: Facts, code: str, path: str, owners: set[str], maxmode: int
) -> OsFinding:
    """A file that must be owned by one of ``owners`` (root always allowed) and be no more
    permissive than ``maxmode``."""
    info = facts.stat(path)
    if info is None:
        if path in facts.errors:
            return review(code, tr(f"{path}을(를) 읽지 못했습니다.", f"{path} could not be read."))
        return _pass(
            code,
            tr(f"{path} 파일이 없습니다(해당 없음).", f"{path} is not present (not applicable)."),
        )
    names = facts.uid_names()
    owner_ok = _owner_ok(info.uid, names, owners)
    perm_bad = perm_over(info.mode, maxmode)
    shown = f"{path}: {_owner(info, names)} {info.mode:04o}"
    if owner_ok and not perm_bad:
        return _pass(
            code,
            tr(
                f"{path}의 소유자와 권한이 기준에 맞습니다(≤{maxmode:o}).",
                f"The owner and permissions of {path} meet the criterion (<= {maxmode:o}).",
            ),
            [shown],
        )
    return _fail(
        code,
        tr(
            f"{path}의 소유자나 권한이 기준을 벗어납니다(소유자 {', '.join(sorted(owners))}, "
            f"권한 ≤{maxmode:o}).",
            f"The owner or permissions of {path} are outside the criterion (owner "
            f"{', '.join(sorted(owners))}, mode <= {maxmode:o}).",
        ),
        [shown],
    )


def _owner(info: StatInfo, names: dict[int, str]) -> str:
    return names.get(info.uid, str(info.uid))


def u16_passwd_perm(facts: Facts) -> OsFinding:
    return _file_perm_item(facts, "U-16", "/etc/passwd", {"root"}, 0o644)


def _startup_dirs(family: OsFamily) -> list[str]:
    """Where each Unix family keeps its boot and run-level scripts (KISA U-17)."""
    levels = ("S", "0", "1", "2", "3")
    if family is OsFamily.SOLARIS:
        return ["/etc/init.d", *(f"/etc/rc{n}.d" for n in levels)]
    if family is OsFamily.AIX:
        return ["/etc/rc.d/init.d", *(f"/etc/rc.d/rc{n}.d" for n in ("2", "3", "4")), "/etc/rc.d"]
    if family is OsFamily.HPUX:
        return ["/sbin/init.d", *(f"/sbin/rc{n}.d" for n in levels)]
    return ["/etc/init.d", "/etc/rc.d", "/etc/systemd/system"]


def u17_startup_scripts(facts: Facts) -> OsFinding:
    names = facts.uid_names()
    dirs = _startup_dirs(facts.family)
    scripts: list[str] = []
    bad = []
    for d in dirs:
        # _collect yields only regular files (lstat), so an enabled-unit symlink whose mode
        # bits are the meaningless 0777 of a link is skipped, not read as world-writable.
        for path, info in _collect(facts, d, lambda p, s: True)[0]:
            rel = _display(facts, path)
            mode = stat_module.S_IMODE(info.st_mode)
            scripts.append(rel)
            if not _is_root(info.st_uid, names) or (mode & 0o002):
                owner = names.get(info.st_uid, str(info.st_uid))
                bad.append(f"{rel}: {owner} {mode:04o}")
    if not scripts:
        return review(
            "U-17",
            tr(
                "시스템 시작 스크립트를 찾지 못했습니다. 스크립트의 소유자가 root이고 일반 "
                "사용자 쓰기 권한이 없는지 확인하십시오.",
                "No system start-up scripts were found. Confirm the scripts are owned by root "
                "and not writable by others.",
            ),
        )
    if bad:
        return _fail(
            "U-17",
            tr(
                "시작 스크립트의 소유자가 root가 아니거나 일반 사용자에게 쓰기 권한이 있습니다.",
                "A start-up script is not owned by root or is writable by others.",
            ),
            bad,
        )
    return _pass(
        "U-17",
        tr(
            "시작 스크립트가 root 소유이고 일반 사용자 쓰기 권한이 없습니다.",
            "The start-up scripts are owned by root and not writable by others.",
        ),
    )


def u18_shadow_perm(facts: Facts) -> OsFinding:
    # Only the permission bits of the shadow file are read, never its contents.
    if facts.family is OsFamily.AIX:
        # AIX keeps the hashes in /etc/security/passwd, owned by root:security, mode 0600.
        return _file_perm_item(facts, "U-18", "/etc/security/passwd", {"root"}, 0o600)
    # HP-UX trusted mode keeps per-user auth under /tcb; its layout is not read here.
    if (
        facts.family is OsFamily.HPUX
        and facts.stat("/etc/shadow") is None
        and (facts.stat("/tcb/files/auth") is not None or facts.stat("/tcb") is not None)
    ):
        return review(
            "U-18",
            tr(
                "트러스트 모드로 보이며(/tcb) 섀도 파일 권한을 이 점검으로 확인하지 "
                "못했습니다. /tcb/files/auth의 권한을 운영자가 확인하십시오.",
                "The host looks like trusted mode (/tcb); the shadow-file permissions were "
                "not checked here. The operator should confirm the permissions under "
                "/tcb/files/auth.",
            ),
        )
    return _file_perm_item(facts, "U-18", "/etc/shadow", {"root"}, 0o400)


def u19_hosts_perm(facts: Facts) -> OsFinding:
    return _file_perm_item(facts, "U-19", "/etc/hosts", {"root"}, 0o644)


def u20_inetd_perm(facts: Facts) -> OsFinding:
    paths = ["/etc/inetd.conf", "/etc/xinetd.conf"]
    for path, _ in _collect(facts, "/etc/xinetd.d", lambda p, s: True)[0]:
        paths.append(_display(facts, path))
    present = [p for p in paths if facts.stat(p) is not None]
    if not present:
        return _pass(
            "U-20",
            tr(
                "inetd/xinetd 설정 파일이 없습니다(해당 없음).",
                "No inetd/xinetd configuration file is present (not applicable).",
            ),
        )
    results = [_file_perm_item(facts, "U-20", p, {"root"}, 0o600) for p in present]
    return _worst("U-20", results)


def u21_syslog_perm(facts: Facts) -> OsFinding:
    for path in ("/etc/rsyslog.conf", "/etc/syslog.conf"):
        if facts.stat(path) is not None:
            return _file_perm_item(facts, "U-21", path, {"root", "bin", "sys"}, 0o640)
    return _pass(
        "U-21",
        tr(
            "syslog 설정 파일이 없습니다(해당 없음).",
            "No syslog configuration file is present (not applicable).",
        ),
    )


def u22_services_perm(facts: Facts) -> OsFinding:
    return _file_perm_item(facts, "U-22", "/etc/services", {"root", "bin", "sys"}, 0o644)


def u23_suid_sgid(facts: Facts) -> OsFinding:
    found, capped = _collect(
        facts, "/", lambda p, s: bool(s.st_mode & (stat_module.S_ISUID | stat_module.S_ISGID))
    )
    shown = [_display(facts, p) for p, _ in found[:12]]
    note = (
        tr("(파일이 많아 일부만 봤습니다) ", "(too many files; only part was scanned) ")
        if capped
        else ""
    )
    return review(
        "U-23",
        tr(
            note + "SUID/SGID가 설정된 파일입니다. 꼭 필요한 것인지, 필요하면 특정 그룹만 "
            "쓰도록 제한(4750)했는지 운영자가 확인하십시오.",
            note + "These files have SUID/SGID set. The operator should confirm each is "
            "needed and, where it is, restricted to a group (4750).",
        ),
        shown,
    )


def u24_env_file_perm(facts: Facts) -> OsFinding:
    names = facts.uid_names()
    bad = []
    for entry in facts.passwd() or []:
        if not entry.home or entry.uid is None:
            continue
        for dotfile in ENV_FILES:
            rel = f"{entry.home.rstrip('/')}/{dotfile}"
            info = facts.stat(rel)
            if info is None:
                continue
            if (info.uid not in (0, entry.uid)) or nonowner_write(info.mode):
                bad.append(f"{rel}: {_owner(info, names)} {info.mode:04o}")
    if bad:
        return _fail(
            "U-24",
            tr(
                "환경변수 파일의 소유자가 root나 해당 계정이 아니거나 다른 사용자에게 쓰기 "
                "권한이 있습니다.",
                "An environment file is not owned by root or the account, or is writable by "
                "others.",
            ),
            bad,
        )
    return _pass(
        "U-24",
        tr(
            "환경변수 파일의 소유자와 권한이 기준에 맞습니다.",
            "The environment files' owners and permissions meet the criterion.",
        ),
    )


def u25_world_writable(facts: Facts) -> OsFinding:
    found, capped = _collect(facts, "/", lambda p, s: other_write(stat_module.S_IMODE(s.st_mode)))
    shown = [_display(facts, p) for p, _ in found[:12]]
    note = (
        tr("(파일이 많아 일부만 봤습니다) ", "(too many files; only part was scanned) ")
        if capped
        else ""
    )
    if not found and not capped:
        return _pass(
            "U-25",
            tr("누구나 쓸 수 있는 파일이 없습니다.", "No world-writable file was found."),
        )
    return review(
        "U-25",
        tr(
            note + "누구나 쓸 수 있는 파일입니다. 이유가 있는지 확인하고, 없으면 쓰기 권한을 "
            "제거하십시오.",
            note + "These files are world-writable. Confirm there is a reason, and remove the "
            "write permission where there is not.",
        ),
        shown,
    )


def u26_dev_files(facts: Facts) -> OsFinding:
    base = facts.root / "dev"
    root_dev = str(base)
    extra = []
    examined = 0
    for dirpath, dirnames, filenames in confine.walk(base, topdown=True, followlinks=False):
        if dirpath == root_dev:
            # These are tmpfs mounts that legitimately hold regular files (shared memory,
            # message queues, huge pages, the pts terminals), not stale device files.
            dirnames[:] = [d for d in dirnames if d not in DEV_TMPFS]
        for name in filenames:
            if examined >= SCAN_CAP:
                break
            examined += 1
            full = os.path.join(dirpath, name)
            try:
                info = os.lstat(full)
            except OSError:
                continue
            # A real device file is a character or block special; a regular file in /dev is
            # not a device and should not be there.
            if stat_module.S_ISREG(info.st_mode):
                extra.append(_display(facts, full))
    if extra:
        return _fail(
            "U-26",
            tr(
                "/dev에 실제 장치가 아닌 일반 파일이 있습니다. 확인 후 제거하십시오.",
                "/dev holds regular files that are not devices. Confirm and remove them.",
            ),
            extra[:12],
        )
    return _pass(
        "U-26",
        tr("/dev에 장치가 아닌 일반 파일이 없습니다.", "/dev holds no non-device regular file."),
    )


def u27_rhosts(facts: Facts) -> OsFinding:
    names = facts.uid_names()
    targets = [("/etc/hosts.equiv", 0)]
    for entry in facts.passwd() or []:
        if entry.home and entry.uid is not None:
            targets.append((f"{entry.home.rstrip('/')}/.rhosts", entry.uid))
    present = [(p, owner) for p, owner in targets if facts.stat(p) is not None]
    if not present:
        return _pass(
            "U-27",
            tr(
                "hosts.equiv와 .rhosts 파일이 없습니다(r 계열 서비스 미사용).",
                "No hosts.equiv or .rhosts file is present (r-services not used).",
            ),
        )
    bad = []
    for path, owner_uid in present:
        info = facts.stat(path)
        if info is None:
            continue
        text = facts.text(path) or ""
        has_plus = any(
            line.strip() == "+" or line.strip().startswith("+ ") for line in text.splitlines()
        )
        if info.uid not in (0, owner_uid) or perm_over(info.mode, 0o600) or has_plus:
            reason = "+" if has_plus else f"{_owner(info, names)} {info.mode:04o}"
            bad.append(f"{path}: {reason}")
    if bad:
        return _fail(
            "U-27",
            tr(
                "hosts.equiv나 .rhosts가 소유자·권한(≤600) 기준을 벗어나거나 `+` 항목을 "
                "포함합니다.",
                "hosts.equiv or .rhosts is outside the owner/permission (<= 600) criterion or "
                "contains a '+' entry.",
            ),
            bad,
        )
    return _pass(
        "U-27",
        tr(
            "hosts.equiv와 .rhosts가 소유자·권한 기준을 지키고 `+` 항목이 없습니다.",
            "hosts.equiv and .rhosts meet the owner/permission criterion and have no '+' entry.",
        ),
    )


def u28_access_control(facts: Facts) -> OsFinding:
    return review(
        "U-28",
        tr(
            "접속 허용 IP·포트 제한은 TCP Wrapper(`hosts.allow`/`hosts.deny`)나 방화벽"
            "(iptables, firewalld, ufw) 설정에 달려 있어 운영 정책과 함께 확인해야 합니다.",
            "Restricting the IPs and ports that may connect depends on TCP Wrapper "
            "(hosts.allow/deny) or the firewall (iptables, firewalld, ufw), and is confirmed "
            "with the operational policy.",
        ),
    )


def u29_hosts_lpd(facts: Facts) -> OsFinding:
    if facts.stat("/etc/hosts.lpd") is None:
        return _pass(
            "U-29",
            tr("/etc/hosts.lpd 파일이 없습니다.", "/etc/hosts.lpd is not present."),
        )
    return _file_perm_item(facts, "U-29", "/etc/hosts.lpd", {"root"}, 0o600)


def u30_umask(facts: Facts) -> OsFinding:
    value: int | None = None
    where = ""
    for name in ("/etc/profile", "/etc/login.defs", "/etc/bashrc"):
        text = facts.text(name)
        if text is None:
            continue
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            low = line.lower()
            if low.startswith("umask") or low.startswith("umask="):
                token = line.replace("=", " ").split()
                if len(token) >= 2:
                    parsed = _octal(token[1])
                    if parsed is not None:
                        value, where = parsed, name
    if value is None:
        return review(
            "U-30",
            tr(
                "UMASK 설정을 찾지 못했습니다. /etc/profile이나 login.defs에 UMASK 022 이상이 "
                "설정됐는지 확인하십시오.",
                "No UMASK setting was found. Confirm UMASK is 022 or more in /etc/profile or "
                "login.defs.",
            ),
        )
    if value & 0o022 == 0o022:
        return _pass(
            "U-30",
            tr(f"UMASK가 {value:03o}로 022 이상입니다.", f"UMASK is {value:03o}, 022 or more."),
            [f"{where}: umask {value:03o}"],
        )
    return _fail(
        "U-30",
        tr(
            f"UMASK가 {value:03o}로 그룹·기타 사용자 쓰기를 충분히 막지 않습니다. 022 이상으로 "
            "설정하십시오.",
            f"UMASK is {value:03o}, which does not mask group/other write. Set it to 022 or more.",
        ),
        [f"{where}: umask {value:03o}"],
    )


def u31_home_perm(facts: Facts) -> OsFinding:
    names = facts.uid_names()
    bad = []
    for entry in facts.passwd() or []:
        if (
            entry.uid is None
            or entry.uid < LOGIN_UID_MIN
            or entry.name in ("nobody", "root")
            or not entry.home
        ):
            continue
        info = facts.stat(entry.home)
        if info is None:
            continue  # absent or unreadable; U-32 judges existence, this item judges perms
        if info.uid != entry.uid or nonowner_write(info.mode):
            bad.append(f"{entry.home}: {_owner(info, names)} {info.mode:04o}")
    if bad:
        return _fail(
            "U-31",
            tr(
                "사용자 홈 디렉터리의 소유자가 그 계정이 아니거나 다른 사용자에게 쓰기 권한이 "
                "있습니다.",
                "A user's home directory is not owned by that account, or is writable by others.",
            ),
            bad,
        )
    return _pass(
        "U-31",
        tr(
            "사용자 홈 디렉터리의 소유자와 권한이 기준에 맞습니다.",
            "The user home directories' owners and permissions meet the criterion.",
        ),
    )


def u32_home_exists(facts: Facts) -> OsFinding:
    missing = []
    for entry in facts.passwd() or []:
        if (
            entry.uid is None
            or entry.uid < LOGIN_UID_MIN
            or entry.name in ("nobody", "root")
            or not entry.home
        ):
            continue
        # stat is None for a missing path and for one that exists but could not be read; only
        # a genuinely absent home (no recorded read error) counts as missing here.
        if facts.stat(entry.home) is None and entry.home not in facts.errors:
            missing.append(f"{entry.name}: {entry.home}")
    if missing:
        return _fail(
            "U-32",
            tr(
                "홈 디렉터리가 실제로 없는 사용자 계정이 있습니다. 홈을 만들거나 계정을 "
                "정리하십시오.",
                "A user account's home directory does not exist. Create the home or clean up "
                "the account.",
            ),
            missing,
        )
    return _pass(
        "U-32",
        tr(
            "사용자 계정의 홈 디렉터리가 모두 존재합니다.",
            "Every user account's home directory exists.",
        ),
    )


def u33_hidden(facts: Facts) -> OsFinding:
    return review(
        "U-33",
        tr(
            "숨김 파일·디렉터리가 불필요하거나 의심스러운지는 사람이 판단해야 합니다. "
            "`find / -name '.*'`로 검토하십시오.",
            "Whether a hidden file or directory is unnecessary or suspicious is a judgment for "
            "the operator. Review them with `find / -name '.*'`.",
        ),
    )


# --- helpers ---------------------------------------------------------------------------


def _collect(
    facts: Facts, subpath: str, want: Callable[[str, os.stat_result], bool]
) -> tuple[list[tuple[str, os.stat_result]], bool]:
    """Every regular file under ``subpath`` for which ``want(path, lstat)`` is true, bounded
    by SCAN_CAP. Returns the matches and whether the cap stopped the scan."""
    base = facts.root / subpath.lstrip("/")
    root_str = str(base)
    matches: list[tuple[str, os.stat_result]] = []
    examined = 0
    capped = False
    for dirpath, dirnames, filenames in confine.walk(base, topdown=True, followlinks=False):
        # Prune the pseudo/volatile trees only where they sit at the scan root, so a project
        # directory named "run" or "proc" deeper in the tree is not skipped.
        if dirpath == root_str:
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in filenames:
            if examined >= SCAN_CAP:
                capped = True
                return matches, capped
            examined += 1
            full = os.path.join(dirpath, name)
            try:
                info = os.lstat(full)
            except OSError:
                continue
            if stat_module.S_ISREG(info.st_mode) and want(full, info):
                matches.append((full, info))
    return matches, capped


def _ownerless(facts: Facts, uids: set[int], gids: set[int]) -> tuple[list[str], bool]:
    """Every entry under the root — file, directory or symlink — whose owner UID is not an
    account or whose group GID is not a group, bounded by SCAN_CAP. Pseudo/volatile trees are
    pruned at the root only. Entries are read with lstat, so a symlink's own owner is used."""
    base = facts.root
    root_str = str(base)
    matches: list[str] = []
    examined = 0
    for dirpath, dirnames, filenames in confine.walk(base, topdown=True, followlinks=False):
        if dirpath == root_str:
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for name in (*dirnames, *filenames):
            if examined >= SCAN_CAP:
                return matches, True
            examined += 1
            full = os.path.join(dirpath, name)
            try:
                info = os.lstat(full)
            except OSError:
                continue
            if info.st_uid not in uids or info.st_gid not in gids:
                matches.append(full)
    return matches, False


def _worst(code: str, results: list[OsFinding]) -> OsFinding:
    """The worst of several findings for one code (fail < review < pass), keeping evidence."""
    order = {ItemStatus.FAIL: 0, ItemStatus.REVIEW: 1, ItemStatus.UNKNOWN: 2, ItemStatus.PASS: 3}
    worst = min(results, key=lambda f: order.get(f.status, 4))
    evidence = [line for f in results for line in f.evidence]
    return finding(code, worst.status, worst.summary, evidence)


def _octal(value: str) -> int | None:
    try:
        return int(value, 8)
    except ValueError:
        return None


CHECKS = (
    ("U-14", u14_root_path, ("/etc/profile", "/root/.profile", "/root/.bashrc")),
    ("U-15", u15_ownerless, ()),
    ("U-16", u16_passwd_perm, ("/etc/passwd",)),
    ("U-17", u17_startup_scripts, ()),
    ("U-18", u18_shadow_perm, ("/etc/shadow", "/etc/security/passwd")),
    ("U-19", u19_hosts_perm, ("/etc/hosts",)),
    ("U-20", u20_inetd_perm, ()),
    ("U-21", u21_syslog_perm, ()),
    ("U-22", u22_services_perm, ("/etc/services",)),
    ("U-23", u23_suid_sgid, ()),
    ("U-24", u24_env_file_perm, ("/etc/passwd",)),
    ("U-25", u25_world_writable, ()),
    ("U-26", u26_dev_files, ()),
    ("U-27", u27_rhosts, ("/etc/passwd",)),
    ("U-28", u28_access_control, ()),
    ("U-29", u29_hosts_lpd, ()),
    ("U-30", u30_umask, ("/etc/profile", "/etc/login.defs")),
    ("U-31", u31_home_perm, ("/etc/passwd",)),
    ("U-32", u32_home_exists, ("/etc/passwd",)),
    ("U-33", u33_hidden, ()),
)
