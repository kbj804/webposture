"""``webposture audit`` on Linux: the file- and directory-management items (U-14 to U-33).

These items read file owners and permission bits. The tests must pass whatever UID runs them
(root locally, an ordinary user in CI), and an ordinary user cannot ``chown`` a file to
another account. So the tree is owned by the running user, and `/etc/passwd` is written so
that running user is the one named ``root`` — that is how the audit resolves "owned by root".
Permission fails are made with ``chmod`` (always allowed on one's own files), and owner
mismatches with a UID that is deliberately not the running user. The one case that truly
needs a foreign owner — a file with no account at all — is skipped unless the tests run as
root. The shadow file carries a token to prove its contents never reach the evidence.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from webposture.osaudit.model import ItemStatus, OsFinding
from webposture.osaudit.run import run_audit

FAIL, PASS, REVIEW = ItemStatus.FAIL, ItemStatus.PASS, ItemStatus.REVIEW
UNKNOWN = ItemStatus.UNKNOWN

ME = os.getuid()
MYGID = os.getgid()
SHADOW_TOKEN = "SHADOWHASHdoNOTleak"
OTHER_UID = 31000  # a UID that is never the running user, for owner-mismatch cases


def secure_passwd(extra: str = "") -> str:
    # The running user is named root, so files it owns resolve to root.
    return (
        f"root:x:{ME}:{MYGID}:root:/root:/bin/bash\n"
        "daemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n" + extra
    )


def secure_group(extra: str = "") -> str:
    return f"root:x:{MYGID}:\ndaemon:x:1:\n" + extra


def fsecure(**overrides: str) -> dict[str, str]:
    files = {
        "etc/passwd": secure_passwd(),
        "etc/group": secure_group(),
        "etc/shadow": f"root:!:19000:0:99999:7:::\nalice:{SHADOW_TOKEN}:19000:0:99999:7:::\n",
        "etc/hosts": "127.0.0.1 localhost\n",
        "etc/services": "ssh 22/tcp\n",
        "etc/rsyslog.conf": "*.* /var/log/messages\n",
        "etc/init.d/webd": "#!/bin/sh\necho hi\n",
        "etc/profile": "PATH=/usr/bin:/bin\numask 022\n",
    }
    files.update(overrides)
    return files


MODES: dict[str, int] = {
    "etc/shadow": 0o400,
    "etc/rsyslog.conf": 0o640,
    "etc/init.d/webd": 0o755,
}


def build(
    tmp_path: Path,
    files: dict[str, str] | None = None,
    modes: dict[str, int] | None = None,
    dirs: list[str] | None = None,
) -> Path:
    files = fsecure() if files is None else files
    modes = MODES if modes is None else modes
    for rel in dirs or []:
        (tmp_path / rel).mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        p.chmod(modes.get(rel, 0o644))
    return tmp_path


def findings_of(root: Path) -> dict[str, OsFinding]:
    return {f.code: f for f in run_audit(root, os_name="Linux").findings}


def audit(tmp_path: Path, **overrides: str) -> dict[str, OsFinding]:
    return findings_of(build(tmp_path, fsecure(**overrides)))


# --- the whole run -----------------------------------------------------------------------


def test_a_hardened_host_passes_what_can_be_passed(tmp_path: Path) -> None:
    found = findings_of(build(tmp_path))
    for code in ("U-14", "U-15", "U-16", "U-17", "U-18", "U-19", "U-20", "U-21", "U-22",
                 "U-24", "U-25", "U-26", "U-27", "U-29", "U-30", "U-31", "U-32"):  # fmt: skip
        assert found[code].status is PASS, (code, found[code].summary)
    # SUID/SGID, IP/port restriction and hidden files are left to the operator's judgment.
    for code in ("U-23", "U-28", "U-33"):
        assert found[code].status is REVIEW, code


def test_the_shadow_contents_never_reach_the_evidence(tmp_path: Path) -> None:
    result = run_audit(build(tmp_path), os_name="Linux")
    blob = " ".join(line for f in result.findings for line in (f.summary, *f.evidence))
    assert SHADOW_TOKEN not in blob


# --- individual items --------------------------------------------------------------------


def test_u14_dot_in_path_fails(tmp_path: Path) -> None:
    assert audit(tmp_path, **{"etc/profile": "PATH=.:/usr/bin:/bin\n"})["U-14"].status is FAIL


def test_u14_dot_at_end_passes(tmp_path: Path) -> None:
    assert audit(tmp_path, **{"etc/profile": "PATH=/usr/bin:/bin:.\n"})["U-14"].status is PASS


def test_u14_other_path_variables_are_not_mistaken_for_path(tmp_path: Path) -> None:
    # MANPATH / CLASSPATH and the like are not the command search path.
    profile = "MANPATH=.:/usr/share/man\nCLASSPATH=.:/opt/lib\nPATH=/usr/bin:/bin\n"
    assert audit(tmp_path, **{"etc/profile": profile})["U-14"].status is PASS


def test_u14_setenv_form_is_read(tmp_path: Path) -> None:
    assert audit(tmp_path, **{"etc/profile": "setenv PATH .:/usr/bin\n"})["U-14"].status is FAIL


@pytest.mark.skipif(ME != 0, reason="creating a file with no owning account needs root")
def test_u15_ownerless_entry_fails(tmp_path: Path) -> None:
    # The guide's find covers directories too, not only regular files.
    root = build(tmp_path)
    orphan = root / "etc/orphandir"
    orphan.mkdir()
    os.chown(orphan, OTHER_UID, OTHER_UID)  # a uid/gid with no account or group
    found = findings_of(root)["U-15"]
    assert found.status is FAIL
    assert "orphandir" in " ".join(found.evidence)


def test_u15_without_passwd_cannot_be_judged(tmp_path: Path) -> None:
    files = fsecure()
    del files["etc/passwd"]
    assert findings_of(build(tmp_path, files))["U-15"].status is REVIEW


def test_u16_group_writable_passwd_fails(tmp_path: Path) -> None:
    root = build(tmp_path)
    (root / "etc/passwd").chmod(0o664)  # group write is beyond 644
    assert findings_of(root)["U-16"].status is FAIL


def test_u17_world_writable_startup_script_fails(tmp_path: Path) -> None:
    root = build(tmp_path)
    (root / "etc/init.d/webd").chmod(0o757)
    found = findings_of(root)["U-17"]
    assert found.status is FAIL
    assert "webd" in " ".join(found.evidence)


def test_u18_group_readable_shadow_fails(tmp_path: Path) -> None:
    root = build(tmp_path)
    (root / "etc/shadow").chmod(0o440)  # 440 is beyond 400
    assert findings_of(root)["U-18"].status is FAIL


def test_u19_permissive_hosts_fails(tmp_path: Path) -> None:
    root = build(tmp_path)
    (root / "etc/hosts").chmod(0o666)
    assert findings_of(root)["U-19"].status is FAIL


def test_u20_present_inetd_conf_must_be_600(tmp_path: Path) -> None:
    files = fsecure(**{"etc/xinetd.conf": "defaults {}\n"})
    root = build(tmp_path, files, {**MODES, "etc/xinetd.conf": 0o644})
    assert findings_of(root)["U-20"].status is FAIL


def test_u21_permissive_syslog_fails(tmp_path: Path) -> None:
    root = build(tmp_path)
    (root / "etc/rsyslog.conf").chmod(0o666)
    assert findings_of(root)["U-21"].status is FAIL


def test_u23_is_always_a_review(tmp_path: Path) -> None:
    assert findings_of(build(tmp_path))["U-23"].status is REVIEW


def test_u24_group_writable_env_file_fails(tmp_path: Path) -> None:
    root = build(tmp_path)
    bashrc = root / "root/.bashrc"
    bashrc.parent.mkdir(parents=True, exist_ok=True)
    bashrc.write_text("export X=1\n", encoding="utf-8")
    bashrc.chmod(0o664)  # group may write
    assert findings_of(root)["U-24"].status is FAIL


def test_u25_world_writable_file_needs_review(tmp_path: Path) -> None:
    root = build(tmp_path)
    loose = root / "etc/loose"
    loose.write_text("x", encoding="utf-8")
    loose.chmod(0o666)
    assert findings_of(root)["U-25"].status is REVIEW


def test_u26_regular_file_in_dev_fails(tmp_path: Path) -> None:
    root = build(tmp_path)
    dev = root / "dev"
    dev.mkdir(parents=True, exist_ok=True)
    (dev / "notadevice").write_text("x", encoding="utf-8")
    found = findings_of(root)["U-26"]
    assert found.status is FAIL
    assert "notadevice" in " ".join(found.evidence)


def test_u26_ignores_tmpfs_mounts_under_dev(tmp_path: Path) -> None:
    # /dev/shm and the like legitimately hold regular files; they are not stale devices.
    root = build(tmp_path)
    shm = root / "dev/shm"
    shm.mkdir(parents=True, exist_ok=True)
    (shm / "sem.app").write_text("x", encoding="utf-8")
    assert findings_of(root)["U-26"].status is PASS


def test_u27_rhosts_with_plus_fails(tmp_path: Path) -> None:
    root = build(tmp_path)
    equiv = root / "etc/hosts.equiv"
    equiv.write_text("+\n", encoding="utf-8")
    equiv.chmod(0o600)
    assert findings_of(root)["U-27"].status is FAIL


def test_u29_permissive_hosts_lpd_fails(tmp_path: Path) -> None:
    root = build(tmp_path)
    lpd = root / "etc/hosts.lpd"
    lpd.write_text("host\n", encoding="utf-8")
    lpd.chmod(0o666)
    assert findings_of(root)["U-29"].status is FAIL


def test_u30_loose_umask_fails(tmp_path: Path) -> None:
    files = fsecure(**{"etc/profile": "PATH=/usr/bin\numask 000\n"})
    assert findings_of(build(tmp_path, files))["U-30"].status is FAIL


def test_u31_home_owned_by_someone_else_fails(tmp_path: Path) -> None:
    # A login account (UID >= 1000) whose home is owned by a different account.
    passwd = secure_passwd(f"alice:x:{OTHER_UID}:{OTHER_UID}::/home/alice:/bin/bash\n")
    root = build(tmp_path, fsecure(**{"etc/passwd": passwd}), dirs=["home/alice"])
    assert findings_of(root)["U-31"].status is FAIL


def test_u32_missing_home_fails(tmp_path: Path) -> None:
    # A login account whose home directory does not exist.
    passwd = secure_passwd(f"alice:x:{OTHER_UID}:{OTHER_UID}::/home/alice:/bin/bash\n")
    root = build(tmp_path, fsecure(**{"etc/passwd": passwd}))  # no home/alice directory
    found = findings_of(root)["U-32"]
    assert found.status is FAIL
    assert "alice" in " ".join(found.evidence)
