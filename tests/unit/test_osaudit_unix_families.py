"""The Unix audit on Solaris, AIX and HP-UX: the account category is judged per OS.

Each host is a temporary tree of the per-OS files the KISA guide names, so the judging
logic is exercised without a real Solaris, AIX or HP-UX machine. The other categories are
left "could not check" on these families until they are ported, and that is asserted too.
"""

from __future__ import annotations

import os
from pathlib import Path

from webposture.osaudit.facts import Facts
from webposture.osaudit.model import OsFamily
from webposture.osaudit.run import run_audit
from webposture.serverside.model import ItemStatus

PASS = ItemStatus.PASS
FAIL = ItemStatus.FAIL
REVIEW = ItemStatus.REVIEW
UNKNOWN = ItemStatus.UNKNOWN


def write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def audit(
    tmp_path: Path, os_name: str, files: dict[str, str], modes: dict[str, int] | None = None
) -> dict[str, ItemStatus]:
    for rel, text in files.items():
        write(tmp_path / rel, text)
    for rel, mode in (modes or {}).items():
        (tmp_path / rel).chmod(mode)
    result = run_audit(tmp_path, os_name=os_name)
    return {f.code: f.status for f in result.findings}


# The fixture files are created by the running user, so map root to that uid/gid: the
# permission checks then see the files as owned by "root" whether or not CI runs as root.
ME = os.getuid()
MYGID = os.getgid()
CLEAN_PASSWD = f"root:x:{ME}:{MYGID}:Super-User:/root:/bin/sh\n"
CLEAN_GROUP = "root::0:\n"


# --- Solaris (SunOS) ---------------------------------------------------------------------

SOLARIS_SECURE = {
    "etc/passwd": CLEAN_PASSWD,
    "etc/group": CLEAN_GROUP,
    "etc/default/login": "CONSOLE=/dev/console\nRETRIES=5\n",
    "etc/default/passwd": "PASSLENGTH=8\nMAXWEEKS=12\nMINWEEKS=1\n",
    "etc/security/policy.conf": "CRYPT_DEFAULT=6\n",
    "etc/profile": "TMOUT=600\n",
}


def test_solaris_hardened_host_passes_account_items(tmp_path: Path) -> None:
    found = audit(tmp_path, "SunOS", SOLARIS_SECURE)
    for code in ("U-01", "U-02", "U-03", "U-05", "U-12", "U-13"):
        assert found[code] is PASS, (code, found[code])


def test_solaris_short_passlength_fails(tmp_path: Path) -> None:
    files = {**SOLARIS_SECURE, "etc/default/passwd": "PASSLENGTH=6\nMAXWEEKS=12\n"}
    assert audit(tmp_path, "SunOS", files)["U-02"] is FAIL


def test_solaris_too_many_retries_fails(tmp_path: Path) -> None:
    files = {**SOLARIS_SECURE, "etc/default/login": "CONSOLE=/dev/console\nRETRIES=20\n"}
    assert audit(tmp_path, "SunOS", files)["U-03"] is FAIL


def test_solaris_weak_crypt_fails(tmp_path: Path) -> None:
    files = {**SOLARIS_SECURE, "etc/security/policy.conf": "CRYPT_DEFAULT=__unix__\n"}
    assert audit(tmp_path, "SunOS", files)["U-13"] is FAIL


def test_solaris_ssh_permit_root_login_yes_fails(tmp_path: Path) -> None:
    files = {**SOLARIS_SECURE, "etc/ssh/sshd_config": "PermitRootLogin yes\n"}
    assert audit(tmp_path, "SunOS", files)["U-01"] is FAIL


# --- AIX ---------------------------------------------------------------------------------

AIX_SECURE = {
    "etc/passwd": f"root:!:{ME}:{MYGID}::/:/usr/bin/ksh\n",
    "etc/group": "system:!:0:root\n",
    "etc/security/user": (
        "default:\n"
        "\trlogin = true\n"
        "\tminlen = 8\n"
        "\tmaxage = 12\n"
        "\tloginretries = 5\n"
        "root:\n"
        "\trlogin = false\n"
    ),
    "etc/security/login.cfg": "usw:\n\tpwd_algorithm = ssha512\n",
    "etc/profile": "TMOUT=600\n",
}


def test_aix_hardened_host_passes_account_items(tmp_path: Path) -> None:
    found = audit(tmp_path, "AIX", AIX_SECURE)
    for code in ("U-01", "U-02", "U-03", "U-13"):
        assert found[code] is PASS, (code, found[code])


def test_aix_root_rlogin_true_does_not_pass(tmp_path: Path) -> None:
    user = "default:\n\trlogin = true\nroot:\n\trlogin = true\n"
    files = {**AIX_SECURE, "etc/security/user": user}
    assert audit(tmp_path, "AIX", files)["U-01"] is FAIL


def test_aix_loginretries_zero_fails(tmp_path: Path) -> None:
    user = (
        "default:\n\trlogin = true\n\tminlen = 8\n\tmaxage = 12\n\tloginretries = 0\n"
        "root:\n\trlogin = false\n"
    )
    files = {**AIX_SECURE, "etc/security/user": user}
    assert audit(tmp_path, "AIX", files)["U-03"] is FAIL


def test_aix_stanza_parser_reads_the_named_stanza(tmp_path: Path) -> None:
    write(tmp_path / "etc/security/user", AIX_SECURE["etc/security/user"])
    facts = Facts(root=tmp_path, family=OsFamily.AIX)
    default = facts.stanza("/etc/security/user", "default")
    assert default == {"rlogin": "true", "minlen": "8", "maxage": "12", "loginretries": "5"}
    assert facts.stanza("/etc/security/user", "root") == {"rlogin": "false"}
    assert facts.stanza("/etc/security/user", "nobody") == {}


# --- HP-UX -------------------------------------------------------------------------------

HPUX_SECURE = {
    "etc/passwd": CLEAN_PASSWD,
    "etc/group": CLEAN_GROUP,
    "etc/securetty": "console\n",
    "etc/default/security": (
        "MIN_PASSWORD_LENGTH=8\nPASSWORD_MAXDAYS=90\nPASSWORD_MINDAYS=1\n"
        "AUTH_MAXTRIES=5\nCRYPT_DEFAULT=6\n"
    ),
    "etc/profile": "TMOUT=600\n",
}


def test_hpux_hardened_host_passes_account_items(tmp_path: Path) -> None:
    found = audit(tmp_path, "HP-UX", HPUX_SECURE)
    for code in ("U-01", "U-02", "U-03", "U-13"):
        assert found[code] is PASS, (code, found[code])


def test_hpux_remote_tty_in_securetty_fails(tmp_path: Path) -> None:
    files = {**HPUX_SECURE, "etc/securetty": "console\npts/0\n"}
    assert audit(tmp_path, "HP-UX", files)["U-01"] is FAIL


def test_hpux_long_max_age_fails(tmp_path: Path) -> None:
    files = {
        **HPUX_SECURE,
        "etc/default/security": "MIN_PASSWORD_LENGTH=8\nPASSWORD_MAXDAYS=180\nAUTH_MAXTRIES=5\n",
    }
    assert audit(tmp_path, "HP-UX", files)["U-02"] is FAIL


# --- portable items and category gating --------------------------------------------------


def test_second_uid_zero_fails_on_each_family(tmp_path: Path) -> None:
    passwd = "root:x:0:0::/root:/bin/sh\nbackdoor:x:0:0::/:/bin/sh\n"
    for os_name, secure in (("SunOS", SOLARIS_SECURE), ("AIX", AIX_SECURE), ("HP-UX", HPUX_SECURE)):
        files = {**secure, "etc/passwd": passwd}
        assert audit(tmp_path / os_name, os_name, files)["U-05"] is FAIL, os_name


# --- file category: per-OS shadow path and startup dirs ----------------------------------


def test_aix_shadow_permissions_are_read_from_security_passwd(tmp_path: Path) -> None:
    files = {**AIX_SECURE, "etc/security/passwd": "root:\n\tpassword = *\n"}
    assert audit(tmp_path / "ok", "AIX", files, {"etc/security/passwd": 0o600})["U-18"] is PASS
    assert audit(tmp_path / "bad", "AIX", files, {"etc/security/passwd": 0o644})["U-18"] is FAIL


def test_hpux_trusted_mode_shadow_needs_review(tmp_path: Path) -> None:
    files = {**HPUX_SECURE, "tcb/files/auth/r/root": "root:u_name=root:\n"}
    assert audit(tmp_path, "HP-UX", files)["U-18"] is REVIEW


def test_solaris_startup_script_world_writable_fails(tmp_path: Path) -> None:
    files = {**SOLARIS_SECURE, "etc/init.d/webd": "#!/bin/sh\n"}
    assert audit(tmp_path / "ok", "SunOS", files, {"etc/init.d/webd": 0o755})["U-17"] is PASS
    assert audit(tmp_path / "bad", "SunOS", files, {"etc/init.d/webd": 0o757})["U-17"] is FAIL


def test_portable_file_permission_item_runs_on_each_family(tmp_path: Path) -> None:
    for os_name, secure in (("SunOS", SOLARIS_SECURE), ("AIX", AIX_SECURE), ("HP-UX", HPUX_SECURE)):
        root = tmp_path / os_name
        ok = audit(root, os_name, secure, {"etc/passwd": 0o644})
        assert ok["U-16"] is PASS, os_name
        bad = audit(tmp_path / (os_name + "b"), os_name, secure, {"etc/passwd": 0o666})
        assert bad["U-16"] is FAIL, os_name


# --- service category: inetd.conf is readable; SMF/lssrc/rc.config.d are not --------------

FAMILIES = (("SunOS", SOLARIS_SECURE), ("AIX", AIX_SECURE), ("HP-UX", HPUX_SECURE))


def test_service_enabled_in_inetd_fails_on_each_family(tmp_path: Path) -> None:
    line = "telnet stream tcp nowait root /usr/sbin/in.telnetd telnetd\n"
    for os_name, secure in FAMILIES:
        files = {**secure, "etc/inetd.conf": line}
        assert audit(tmp_path / os_name, os_name, files)["U-52"] is FAIL, os_name


def test_service_absent_from_inetd_needs_review_on_non_linux(tmp_path: Path) -> None:
    # finger is not in inetd.conf; Linux would pass, but SMF/lssrc/rc.config.d are not readable,
    # so a file-only audit must ask rather than certify the service off.
    for os_name, secure in FAMILIES:
        files = {**secure, "etc/inetd.conf": "# nothing enabled here\n"}
        assert audit(tmp_path / os_name, os_name, files)["U-34"] is REVIEW, os_name


# --- patch and log category --------------------------------------------------------------


def test_solaris_ntp_in_inet_path_passes(tmp_path: Path) -> None:
    files = {**SOLARIS_SECURE, "etc/inet/ntp.conf": "server time.example.com\n"}
    assert audit(tmp_path, "SunOS", files)["U-65"] is PASS


def test_ntp_absent_needs_review_on_non_linux(tmp_path: Path) -> None:
    for os_name, secure in FAMILIES:
        assert audit(tmp_path / os_name, os_name, secure)["U-65"] is REVIEW, os_name


def test_log_perm_scan_covers_var_adm_on_these_families(tmp_path: Path) -> None:
    for os_name, secure in FAMILIES:
        files = {**secure, "var/adm/messages": "boot\n"}
        ok = audit(tmp_path / (os_name + "o"), os_name, files, {"var/adm/messages": 0o644})
        assert ok["U-67"] is PASS, os_name
        bad = audit(tmp_path / (os_name + "b"), os_name, files, {"var/adm/messages": 0o666})
        assert bad["U-67"] is FAIL, os_name


def test_an_unsupported_os_judges_nothing(tmp_path: Path) -> None:
    found = audit(tmp_path, "Darwin", SOLARIS_SECURE)
    assert set(found.values()) == {UNKNOWN}
