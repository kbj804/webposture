"""Run the Unix audit on this host and render the result.

The guide treats Solaris, Linux, AIX and HP-UX as the same chapter with per-OS files and
commands. On each of them all five categories are judged (account U-01 to U-13, file and
directory U-14 to U-33, service U-34 to U-63, patch U-64, log U-65 to U-67), reading that
operating system's own files. On any other operating system every item is left
"could not check".

A copied tree of settings (``--root``) is not this host. Its operating system is read from
the copy where the copy says it, a pass that rests on a file every host has but the copy
lacks is held back, and a note says how a copy is judged.
"""

from __future__ import annotations

import os
import platform
import socket
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

from webposture import __version__
from webposture.i18n import get_language, tr
from webposture.osaudit import accounts, files, logs, services
from webposture.osaudit.facts import Facts, load
from webposture.osaudit.model import (
    AUDITED_CODES,
    OS_ITEMS,
    TOTAL_GUIDE_ITEMS,
    Category,
    OsAudit,
    OsFamily,
    OsFinding,
    category_label,
    family_label,
    finding,
    os_family,
    os_hold_back,
    os_hold_back_copy,
)
from webposture.serverside.model import ItemStatus

Check = Callable[[Facts], OsFinding]

# Categories judged on the Unix families other than Linux, as they are ported one by one.
# Linux judges every category; the others judge these, and leave the rest "could not check".
_ALL = {Category.ACCOUNT, Category.FILE, Category.SERVICE, Category.PATCH, Category.LOG}
PORTED_BY_FAMILY: dict[OsFamily, set[Category]] = {
    OsFamily.SOLARIS: _ALL,
    OsFamily.AIX: _ALL,
    OsFamily.HPUX: _ALL,
}


# Files every host of a family has. A copied tree that lacks one of them holds only part of
# the settings, so a pass that rests on the absent file is held back. HP-UX keeps the hashes
# in /etc/passwd, under /tcb or in /etc/shadow, so no shadow file is named for it.
CORE_FILES: dict[OsFamily, tuple[str, ...]] = {
    OsFamily.LINUX: ("/etc/passwd", "/etc/group", "/etc/shadow"),
    OsFamily.SOLARIS: ("/etc/passwd", "/etc/group", "/etc/shadow"),
    OsFamily.AIX: ("/etc/passwd", "/etc/group", "/etc/security/passwd"),
    OsFamily.HPUX: ("/etc/passwd", "/etc/group"),
}

# The ``platform.system()`` name of the families a copy can name in /etc/os-release.
_SYSTEM_NAME = {OsFamily.LINUX: "Linux", OsFamily.SOLARIS: "SunOS"}

# ID values of /etc/os-release that are not Linux. Solaris can ship the file too and is
# named apart; these are systems this audit does not judge.
_NOT_LINUX_IDS = frozenset(
    {"freebsd", "netbsd", "openbsd", "dragonfly", "illumos", "omnios", "openindiana", "smartos"}
)


def is_copy(root: Path | str) -> bool:
    """Whether ``root`` names a copied tree and not the root of this host."""
    resolved = Path(root).resolve()
    return resolved != Path(resolved.anchor)


def copy_family(root: Path | str) -> OsFamily | None:
    """The family a copied tree names in its ``/etc/os-release``, or ``None`` when the file
    is absent, unreadable, has no ``ID`` or names a system this audit does not judge."""
    values = load(root).kv("/etc/os-release")
    if not values:
        return None
    os_id = values.get("id", "").strip("\"'").lower()
    if not os_id or os_id in _NOT_LINUX_IDS:
        return None
    return OsFamily.SOLARIS if os_id == "solaris" else OsFamily.LINUX


def _guarded(code: str, check: Check, facts: Facts) -> OsFinding:
    """One finding. Any error while judging the item costs that item only, not the run."""
    try:
        return check(facts)
    except Exception as exc:
        return finding(
            code,
            ItemStatus.UNKNOWN,
            tr(
                f"점검 중 오류가 나 판정하지 못했습니다: {exc}",
                f"The check could not be run: {exc}",
            ),
        )


def run_audit(root: Path | str = "/", *, os_name: str | None = None, copy: bool = False) -> OsAudit:
    """Audit the host rooted at ``root``. ``os_name`` overrides the detected OS (for tests).

    ``copy`` says that ``root`` is a copied tree of settings, not a host. The copy is then
    judged by the operating system its ``/etc/os-release`` names, where it names one and this
    host can read owners and permission bits (a POSIX host). Otherwise the operating system
    of this host decides, as it does for the host itself.
    """
    name = os_name or platform.system()
    family = os_family(name)
    notes: list[str] = []
    findings: list[OsFinding] = []
    if copy and os.name == "posix":
        named = copy_family(root)
        if named is not None and named is not family:
            notes.append(
                tr(
                    f"이 컴퓨터의 운영체제({name})가 아니라 사본의 /etc/os-release에 따라 "
                    f"{family_label(named)} 기준으로 판정했습니다.",
                    f"The copy was judged as {family_label(named)}, following its "
                    f"/etc/os-release, not as the operating system of this computer ({name}).",
                )
            )
            family = named
            name = _SYSTEM_NAME[named]
    if family is OsFamily.OTHER:
        notes.append(
            tr(
                f"이 점검은 Unix 계열(Linux·Solaris·AIX·HP-UX)만 판정합니다. 현재 OS({name})의 "
                "항목은 점검 불가로 둡니다.",
                f"This audit judges the Unix family only (Linux, Solaris, AIX, HP-UX). On the "
                f"current OS ({name}) the items are left 'could not check'.",
            )
        )
        if copy:
            notes.append(
                tr(
                    "사본의 운영체제도 확인하지 못했습니다. 사본에 Linux 또는 Solaris를 "
                    "나타내는 /etc/os-release가 없거나, 이 컴퓨터에서는 파일의 소유자와 권한을 "
                    "읽을 수 없습니다.",
                    "The operating system of the copy could not be told either: the copy has "
                    "no /etc/os-release that names Linux or Solaris, or this computer cannot "
                    "read the owner and permissions of a file.",
                )
            )
        for code in AUDITED_CODES:
            findings.append(
                finding(
                    code,
                    ItemStatus.UNKNOWN,
                    tr(
                        "Unix 계열이 아니어서 점검하지 않았습니다.",
                        "Not judged: the host is not a supported Unix family.",
                    ),
                )
            )
    else:
        facts = load(root, family=family)
        ported = PORTED_BY_FAMILY.get(family)  # None means Linux: every category
        all_checks = (*accounts.CHECKS, *files.CHECKS, *services.CHECKS, *logs.CHECKS)
        by_code = {code: (check, needed) for code, check, needed in all_checks}
        for code in AUDITED_CODES:
            if ported is not None and OS_ITEMS[code].category not in ported:
                findings.append(
                    finding(
                        code,
                        ItemStatus.UNKNOWN,
                        tr(
                            f"이 분야는 아직 {family_label(family)}에서 판정하지 않습니다.",
                            f"This category is not judged on {family_label(family)} yet.",
                        ),
                    )
                )
                continue
            check, needed = by_code[code]
            result = _guarded(code, check, facts)
            findings.append(os_hold_back(result, facts.unreadable(*needed)))
        if copy:
            # Looked up after the checks, so the look itself cannot change what they read.
            absent = {
                path
                for path in CORE_FILES.get(family, ())
                if facts.stat(path) is None and path not in facts.errors
            }
            findings = [
                os_hold_back_copy(found, [p for p in by_code[found.code][1] if p in absent])
                if found.code in by_code
                else found
                for found in findings
            ]
            notes.append(
                tr(
                    "설정 사본을 점검했습니다. 사본에 없는 파일은 호스트에 없는 것으로 "
                    "판정하므로, 일부 파일만 담은 사본에서는 양호가 실제보다 많을 수 있습니다. "
                    "소유자를 보는 항목은 사본에 보이는 소유자를 사용하므로, 복사하면서 "
                    "소유자가 바뀐 사본에서는 그 항목의 판정이 호스트와 다를 수 있습니다.",
                    "A copied tree of settings was audited. A file that is not in the copy "
                    "is judged as absent from the host, so a copy that holds only some "
                    "files can show more passes than the host would. The items on the owner "
                    "of a file use the owner the copy shows, so where copying changed the "
                    "owner their verdicts can differ from the host.",
                )
            )
        judged_categories = [
            c
            for c in Category
            if (ported is None or c in ported)
            and any(OS_ITEMS[k].category == c for k in AUDITED_CODES)
        ]
        missing = [c for c in Category if c not in judged_categories]
        done = sum(1 for k in AUDITED_CODES if OS_ITEMS[k].category in judged_categories)
        # category_label follows the active language, so one pair of labels fits every arm.
        covered_label = ", ".join(category_label(c) for c in judged_categories)
        missing_label = ", ".join(category_label(c) for c in missing)
        if missing:
            notes.append(
                tr(
                    f"{family_label(family)}에서 {covered_label} 분야 {done}개 항목을 "
                    f"점검했습니다. Unix 장 전체 {TOTAL_GUIDE_ITEMS}개 중 나머지 "
                    f"분야({missing_label})는 아직 이 OS에서 판정하지 않습니다.",
                    f"On {family_label(family)}, judged {done} items in: {covered_label}. Of "
                    f"the {TOTAL_GUIDE_ITEMS} Unix items, the other categories ({missing_label}) "
                    "are not judged on this OS yet.",
                )
            )
        else:
            notes.append(
                tr(
                    f"{family_label(family)}에서 Unix 서버 장 전체 {done}개 항목을 점검했습니다.",
                    f"On {family_label(family)}, judged all {done} items of the Unix server "
                    "chapter.",
                )
            )

    order = list(AUDITED_CODES)
    findings.sort(key=lambda f: order.index(f.code))
    return OsAudit(
        tool_version=__version__,
        audited_at=datetime.now(UTC),
        language=get_language(),
        # A copied tree is not this computer, so its result does not carry this computer's name.
        hostname="" if copy else socket.gethostname(),
        os_name=name,
        findings=tuple(findings),
        notes=tuple(notes),
    )


def render_audit(audit: OsAudit) -> str:
    """The audit as the JSON document ``webposture audit`` writes."""
    return audit.model_dump_json(indent=2) + "\n"
