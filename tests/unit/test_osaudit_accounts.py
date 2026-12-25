"""``webposture audit`` on Linux: the account-management items (U-01 to U-13)."""

from __future__ import annotations

from pathlib import Path

from serverside_helpers import write

from webposture.osaudit.model import AUDITED_CODES, ItemStatus, OsFinding, os_hold_back
from webposture.osaudit.run import run_audit

FAIL, PASS, REVIEW = ItemStatus.FAIL, ItemStatus.PASS, ItemStatus.REVIEW
UNKNOWN = ItemStatus.UNKNOWN

SECURE = {
    "etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "alice:x:1000:1000::/home/alice:/bin/bash\n"
    ),
    "etc/group": "root:x:0:\ndaemon:x:1:\nwheel:x:10:alice\n",
    "etc/ssh/sshd_config": "PermitRootLogin no\n",
    "etc/login.defs": "PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\nENCRYPT_METHOD SHA512\n",
    "etc/security/pwquality.conf": (
        "minlen = 8\ndcredit = -1\nucredit = -1\nlcredit = -1\nocredit = -1\n"
    ),
    "etc/security/faillock.conf": "deny = 5\nunlock_time = 120\n",
    "etc/pam.d/su": "auth required pam_wheel.so use_uid\n",
    "etc/profile": "TMOUT=600\nexport TMOUT\n",
}


def build(tmp_path: Path, files: dict[str, str]) -> Path:
    for rel, text in files.items():
        write(tmp_path / rel, text)
    return tmp_path


def audit(tmp_path: Path, files: dict[str, str]) -> dict[str, OsFinding]:
    root = build(tmp_path, files)
    result = run_audit(root, os_name="Linux")
    return {f.code: f for f in result.findings}


def secure(**changes: str) -> dict[str, str]:
    files = dict(SECURE)
    files.update(changes)
    return files


# --- the whole run -----------------------------------------------------------------------


def test_a_hardened_host_passes_what_can_be_passed(tmp_path: Path) -> None:
    found = audit(tmp_path, SECURE)
    assert set(found) == set(AUDITED_CODES)
    for code in ("U-01", "U-02", "U-03", "U-04", "U-05", "U-06", "U-10", "U-11", "U-12", "U-13"):
        assert found[code].status is PASS, code
    # Policy-dependent items always need a person's judgment.
    for code in ("U-07", "U-08", "U-09"):
        assert found[code].status is REVIEW, code


def test_a_non_linux_host_is_not_judged(tmp_path: Path) -> None:
    result = run_audit(build(tmp_path, SECURE), os_name="Darwin")
    assert result.os_name == "Darwin"
    assert all(f.status is UNKNOWN for f in result.findings)


# --- individual items --------------------------------------------------------------------


def test_u01_permit_root_login_yes_fails(tmp_path: Path) -> None:
    assert (
        audit(tmp_path, secure(**{"etc/ssh/sshd_config": "PermitRootLogin yes\n"}))["U-01"].status
        is FAIL
    )


def test_u01_default_needs_review(tmp_path: Path) -> None:
    files = secure()
    del files["etc/ssh/sshd_config"]
    assert audit(tmp_path, files)["U-01"].status is REVIEW


def test_u01_securetty_with_pts_fails_when_pam_securetty_is_enforced(tmp_path: Path) -> None:
    files = secure(
        **{
            "etc/securetty": "console\npts/0\n",
            "etc/pam.d/login": "auth required pam_securetty.so\n",
        }
    )
    assert audit(tmp_path, files)["U-01"].status is FAIL


def test_u01_securetty_pts_without_pam_securetty_needs_review(tmp_path: Path) -> None:
    # Without pam_securetty enforcing it, the securetty file is inert: do not fail on it.
    assert audit(tmp_path, secure(**{"etc/securetty": "console\npts/0\n"}))["U-01"].status is REVIEW


def test_u02_long_max_age_fails(tmp_path: Path) -> None:
    files = secure(
        **{"etc/login.defs": "PASS_MAX_DAYS 99999\nPASS_MIN_DAYS 0\nENCRYPT_METHOD SHA512\n"}
    )
    assert audit(tmp_path, files)["U-02"].status is FAIL


def test_u02_short_minlen_fails(tmp_path: Path) -> None:
    files = secure(**{"etc/security/pwquality.conf": "minlen = 6\n"})
    assert audit(tmp_path, files)["U-02"].status is FAIL


def test_u02_without_complexity_needs_review(tmp_path: Path) -> None:
    # Length and ageing are fine, but complexity is not set, so it is not an automatic pass.
    files = secure(**{"etc/security/pwquality.conf": "minlen = 8\n"})
    assert audit(tmp_path, files)["U-02"].status is REVIEW


def test_u03_lockout_disabled_fails(tmp_path: Path) -> None:
    # deny=0 turns locking off; it must not pass as "10 or fewer".
    assert (
        audit(tmp_path, secure(**{"etc/security/faillock.conf": "deny = 0\n"}))["U-03"].status
        is FAIL
    )


def test_u03_missing_needs_review(tmp_path: Path) -> None:
    files = secure()
    del files["etc/security/faillock.conf"]
    del files["etc/pam.d/su"]  # keep unrelated
    assert audit(tmp_path, files)["U-03"].status is REVIEW


def test_u04_password_in_passwd_fails_without_leaking_the_hash(tmp_path: Path) -> None:
    files = secure(
        **{
            "etc/passwd": (
                "root:x:0:0::/root:/bin/bash\nbob:$6$salt$HASH:1000:1000::/home/bob:/bin/bash\n"
            )
        }
    )
    found = audit(tmp_path, files)["U-04"]
    assert found.status is FAIL
    assert "HASH" not in " ".join(found.evidence)  # the hash is never copied into evidence


def test_u05_second_uid_zero_fails(tmp_path: Path) -> None:
    files = secure(
        **{"etc/passwd": "root:x:0:0::/root:/bin/bash\nbackdoor:x:0:0::/root:/bin/bash\n"}
    )
    found = audit(tmp_path, files)["U-05"]
    assert found.status is FAIL
    assert "backdoor" in " ".join(found.evidence)


def test_u06_without_pam_wheel_needs_review(tmp_path: Path) -> None:
    files = secure()
    del files["etc/pam.d/su"]
    assert audit(tmp_path, files)["U-06"].status is REVIEW


def test_u10_duplicate_uid_fails(tmp_path: Path) -> None:
    files = secure(
        **{
            "etc/passwd": (
                "root:x:0:0::/root:/bin/bash\n"
                "a:x:1000:1000::/home/a:/bin/bash\n"
                "b:x:1000:1000::/home/b:/bin/bash\n"
            )
        }
    )
    assert audit(tmp_path, files)["U-10"].status is FAIL


def test_u11_system_account_with_login_shell_fails(tmp_path: Path) -> None:
    files = secure(
        **{"etc/passwd": "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/bin/bash\n"}
    )
    assert audit(tmp_path, files)["U-11"].status is FAIL


def test_u11_blank_shell_on_system_account_fails(tmp_path: Path) -> None:
    # A blank seventh field falls back to an interactive /bin/sh, so it is not "no login".
    files = secure(**{"etc/passwd": "root:x:0:0::/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:\n"})
    assert audit(tmp_path, files)["U-11"].status is FAIL


def test_u12_no_timeout_fails(tmp_path: Path) -> None:
    files = secure()
    del files["etc/profile"]
    assert audit(tmp_path, files)["U-12"].status is FAIL


def test_u12_readonly_form_passes_and_over_limit_fails(tmp_path: Path) -> None:
    assert audit(tmp_path, secure(**{"etc/profile": "readonly TMOUT=300\n"}))["U-12"].status is PASS
    assert (
        audit(tmp_path, secure(**{"etc/profile": "TMOUT=1800\nexport TMOUT\n"}))["U-12"].status
        is FAIL
    )


def test_u13_md5_fails_and_strong_passes(tmp_path: Path) -> None:
    weak = secure(**{"etc/login.defs": "ENCRYPT_METHOD MD5\n"})
    assert audit(tmp_path, weak)["U-13"].status is FAIL
    strong = secure(**{"etc/login.defs": "ENCRYPT_METHOD YESCRYPT\n"})
    assert audit(tmp_path, strong)["U-13"].status is PASS


# --- a file that exists but cannot be read holds a pass back -----------------------------


def test_os_hold_back_turns_a_pass_into_could_not_check() -> None:
    passed = OsFinding(code="U-13", status=PASS, summary="ok")
    held = os_hold_back(passed, ["/etc/login.defs: Permission denied"])
    assert held.status is UNKNOWN
    # A fail is not held back: what was read is enough to fail.
    failed = OsFinding(code="U-13", status=FAIL, summary="weak")
    assert os_hold_back(failed, ["/etc/login.defs: Permission denied"]).status is FAIL
