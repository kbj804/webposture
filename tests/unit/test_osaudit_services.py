"""``webposture audit`` on Linux: the service-management items (U-34 to U-63).

Most items read service configuration, so they are UID-independent. The two that read an
owner (U-37 cron commands, U-63 sudoers) use the same trick as the file/directory tests: the
running user is named ``root`` in the test `/etc/passwd`, so a file it owns resolves to root.
SNMP tests also assert the community string never appears in the evidence.
"""

from __future__ import annotations

import itertools
import os
from pathlib import Path

from webposture.osaudit.model import ItemStatus, OsFinding
from webposture.osaudit.run import run_audit

FAIL, PASS, REVIEW, UNKNOWN = (
    ItemStatus.FAIL,
    ItemStatus.PASS,
    ItemStatus.REVIEW,
    ItemStatus.UNKNOWN,
)

ME = os.getuid()
_counter = itertools.count()


def passwd_root(extra: str = "") -> str:
    return f"root:x:{ME}:{ME}:root:/root:/bin/sh\n" + extra


def build(tmp_path: Path, files: dict[str, str], modes: dict[str, int] | None = None) -> Path:
    modes = modes or {}
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        p.chmod(modes.get(rel, 0o644))
    return tmp_path


def findings_of(root: Path) -> dict[str, OsFinding]:
    return {f.code: f for f in run_audit(root, os_name="Linux").findings}


def audit(
    tmp_path: Path, files: dict[str, str], modes: dict[str, int] | None = None
) -> dict[str, OsFinding]:
    # A fresh subdirectory each call, so files from one call never linger into the next.
    root = tmp_path / f"r{next(_counter)}"
    root.mkdir()
    base = {"etc/passwd": passwd_root(), "etc/group": f"root:x:{ME}:\n"}
    base.update(files)
    return findings_of(build(root, base, modes))


# --- service enable-state ----------------------------------------------------------------


def test_disabled_services_pass_on_a_clean_host(tmp_path: Path) -> None:
    found = audit(tmp_path, {})
    off = ("U-34", "U-36", "U-38", "U-39", "U-41", "U-42", "U-43", "U-44", "U-52", "U-54", "U-58")
    for code in off:
        assert found[code].status is PASS, code


def test_u52_telnet_enabled_by_xinetd_fails(tmp_path: Path) -> None:
    files = {"etc/xinetd.d/telnet": "service telnet\n{\n  disable = no\n}\n"}
    assert audit(tmp_path, files)["U-52"].status is FAIL


def test_u34_finger_enabled_by_inetd_fails(tmp_path: Path) -> None:
    files = {"etc/inetd.conf": "finger stream tcp nowait nobody /usr/sbin/in.fingerd\n"}
    assert audit(tmp_path, files)["U-34"].status is FAIL


def test_a_commented_inetd_line_is_off(tmp_path: Path) -> None:
    files = {"etc/inetd.conf": "#finger stream tcp nowait nobody /usr/sbin/in.fingerd\n"}
    assert audit(tmp_path, files)["U-34"].status is PASS


def test_xinetd_disable_yes_is_off(tmp_path: Path) -> None:
    files = {"etc/xinetd.d/telnet": "service telnet\n{\n  disable = yes\n}\n"}
    assert audit(tmp_path, files)["U-52"].status is PASS


def test_u58_snmp_enabled_by_systemd_wants_symlink_fails(tmp_path: Path) -> None:
    files = {"etc/systemd/system/multi-user.target.wants/snmpd.service": "unit\n"}
    assert audit(tmp_path, files)["U-58"].status is FAIL


# --- configuration items -----------------------------------------------------------------


def test_u35_ftp_account_opens_anonymous_access(tmp_path: Path) -> None:
    files = {"etc/passwd": passwd_root("ftp:x:14:50::/var/ftp:/sbin/nologin\n")}
    assert audit(tmp_path, files)["U-35"].status is FAIL


def test_u37_suid_crontab_fails_and_plain_passes(tmp_path: Path) -> None:
    ok = audit(tmp_path, {"usr/bin/crontab": "x\n"}, {"usr/bin/crontab": 0o750})
    assert ok["U-37"].status is PASS
    suid = audit(tmp_path, {"usr/bin/crontab": "x\n"}, {"usr/bin/crontab": 0o4750})
    assert suid["U-37"].status is FAIL


def test_u40_world_open_nfs_export_fails(tmp_path: Path) -> None:
    assert audit(tmp_path, {"etc/exports": "/data *(rw)\n"})["U-40"].status is FAIL
    assert audit(tmp_path, {"etc/exports": "/data 10.0.0.1(ro)\n"})["U-40"].status is PASS


def test_u50_zone_transfer_any_fails(tmp_path: Path) -> None:
    assert (
        audit(tmp_path, {"etc/named.conf": "options { allow-transfer { any; }; };\n"})[
            "U-50"
        ].status
        is FAIL
    )
    ok = "options { allow-transfer { 10.0.0.2; }; };\n"
    assert audit(tmp_path, {"etc/named.conf": ok})["U-50"].status is PASS


def test_u51_dynamic_update_any_fails(tmp_path: Path) -> None:
    assert (
        audit(tmp_path, {"etc/named.conf": "zone x { allow-update { any; }; };\n"})["U-51"].status
        is FAIL
    )
    ok = "zone x { allow-update { none; }; };\n"
    assert audit(tmp_path, {"etc/named.conf": ok})["U-51"].status is PASS


def test_u55_ftp_login_shell_fails(tmp_path: Path) -> None:
    login = {"etc/passwd": passwd_root("ftp:x:14:50::/var/ftp:/bin/bash\n")}
    assert audit(tmp_path, login)["U-55"].status is FAIL
    nolo = {"etc/passwd": passwd_root("ftp:x:14:50::/var/ftp:/sbin/nologin\n")}
    assert audit(tmp_path, nolo)["U-55"].status is PASS


def test_u57_ftpusers_blocks_root(tmp_path: Path) -> None:
    assert audit(tmp_path, {"etc/ftpusers": "root\nbin\n"})["U-57"].status is PASS
    assert audit(tmp_path, {"etc/ftpusers": "bin\ndaemon\n"})["U-57"].status is FAIL


def test_u63_sudoers_permissions(tmp_path: Path) -> None:
    assert (
        audit(tmp_path, {"etc/sudoers": "Defaults\n"}, {"etc/sudoers": 0o440})["U-63"].status
        is PASS
    )
    assert (
        audit(tmp_path, {"etc/sudoers": "Defaults\n"}, {"etc/sudoers": 0o644})["U-63"].status
        is FAIL
    )


def test_version_items_are_reviews(tmp_path: Path) -> None:
    found = audit(tmp_path, {})
    assert found["U-45"].status is REVIEW
    assert found["U-49"].status is REVIEW


# --- SNMP, with secret safety ------------------------------------------------------------


def test_u59_v1_community_fails_and_v3_passes(tmp_path: Path) -> None:
    assert (
        audit(tmp_path, {"etc/snmp/snmpd.conf": "rocommunity public default\n"})["U-59"].status
        is FAIL
    )
    v3 = "rouser myuser authpriv\ncreateUser myuser SHA mypass AES\n"
    assert audit(tmp_path, {"etc/snmp/snmpd.conf": v3})["U-59"].status is PASS


def test_u60_weak_community_fails_and_strong_passes_without_leaking_it(tmp_path: Path) -> None:
    weak = audit(tmp_path, {"etc/snmp/snmpd.conf": "rocommunity public 10.0.0.0/24\n"})["U-60"]
    assert weak.status is FAIL
    secret = "Str0ng-Community-9x"
    strong = run_audit(
        build(
            tmp_path,
            {
                "etc/passwd": passwd_root(),
                "etc/snmp/snmpd.conf": f"rocommunity {secret} 10.0.0.0/24\n",
            },
        ),
        os_name="Linux",
    )
    by_code = {f.code: f for f in strong.findings}
    assert by_code["U-60"].status is PASS
    blob = " ".join(line for f in strong.findings for line in (f.summary, *f.evidence))
    assert secret not in blob  # the community string is a secret and must not reach evidence


def test_u61_default_snmp_source_fails(tmp_path: Path) -> None:
    assert (
        audit(tmp_path, {"etc/snmp/snmpd.conf": "rocommunity s3cretValue99 default\n"})[
            "U-61"
        ].status
        is FAIL
    )
    ok = "rocommunity s3cretValue99 10.0.0.0/24\n"
    assert audit(tmp_path, {"etc/snmp/snmpd.conf": ok})["U-61"].status is PASS


def test_u62_banner_present_passes(tmp_path: Path) -> None:
    assert audit(tmp_path, {"etc/issue": "Authorized use only.\n"})["U-62"].status is PASS
    assert audit(tmp_path, {})["U-62"].status is REVIEW


# --- regressions from the independent review ---------------------------------------------


def test_u42_rpc_over_inetd_is_detected(tmp_path: Path) -> None:
    # The inetd first field is service/rpc-version; the service name must still match.
    conf = "rstatd/1-3 dgram rpc/udp wait root /usr/sbin/rpc.rstatd rstatd\n"
    assert audit(tmp_path, {"etc/inetd.conf": conf})["U-42"].status is FAIL


def test_u48_only_one_of_expn_vrfy_blocked_fails(tmp_path: Path) -> None:
    only_vrfy = {"etc/mail/sendmail.cf": "O PrivacyOptions=authwarnings,novrfy\n"}
    assert audit(tmp_path, only_vrfy)["U-48"].status is FAIL
    both = {"etc/mail/sendmail.cf": "O PrivacyOptions=authwarnings,noexpn,novrfy\n"}
    assert audit(tmp_path, both)["U-48"].status is PASS


def test_u50_a_later_zone_with_any_still_fails(tmp_path: Path) -> None:
    conf = "zone a { allow-transfer { 10.0.0.1; }; };\nzone b { allow-transfer { any; }; };\n"
    assert audit(tmp_path, {"etc/named.conf": conf})["U-50"].status is FAIL


def test_u57_root_listed_in_a_second_ftpusers_file_passes(tmp_path: Path) -> None:
    files = {"etc/ftpusers": "bin\n", "etc/ftpd/ftpusers": "root\n"}
    assert audit(tmp_path, files)["U-57"].status is PASS


def test_an_unreadable_snmp_config_is_not_a_pass(tmp_path: Path) -> None:
    # A config that exists but cannot be read must hold back to "could not check", not pass as
    # "no SNMP". A directory at the path makes the read fail for any user (IsADirectoryError).
    root = tmp_path / "unreadable"
    (root / "etc/snmp/snmpd.conf").mkdir(parents=True)
    (root / "etc/passwd").write_text(passwd_root(), encoding="utf-8")
    found = findings_of(root)
    assert found["U-59"].status is UNKNOWN
    assert found["U-60"].status is UNKNOWN
    assert found["U-61"].status is UNKNOWN
