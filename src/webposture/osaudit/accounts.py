"""The account-management items of the KISA Unix chapter (U-01 to U-13), judged per OS family.

Each check reads from :class:`~webposture.osaudit.facts.Facts` and returns one finding.
A pass that rests on a file that existed but could not be read is held back to "could not
check" by :func:`~webposture.osaudit.model.os_hold_back` in the runner. The shadow file's
contents are never read; U-13 judges the hash algorithm from configuration, not from the
stored hashes.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Callable

from webposture import confine
from webposture.i18n import tr
from webposture.osaudit.facts import Facts
from webposture.osaudit.model import OsFamily, OsFinding, finding, review
from webposture.serverside.model import ItemStatus

# Accounts the guide gives as examples of ones that should not have a login shell.
NON_LOGIN_ACCOUNTS = frozenset(
    {"daemon", "bin", "sys", "adm", "listen", "nobody", "nobody4", "noaccess", "diag",
     "operator", "games", "gopher", "lp", "uucp", "nuucp", "smmsp"}
)  # fmt: skip
# Shells that mean "no interactive login". A blank field is NOT here: an empty seventh
# field of /etc/passwd makes login fall back to an interactive /bin/sh.
NO_LOGIN_SHELLS = frozenset({"/bin/false", "/sbin/nologin", "/usr/sbin/nologin", "/usr/bin/false"})

# PAM files that hold the password and auth stack on the mainstream distributions.
PAM_PASSWORD = ("/etc/pam.d/system-auth", "/etc/pam.d/password-auth", "/etc/pam.d/common-password")
PAM_AUTH = ("/etc/pam.d/system-auth", "/etc/pam.d/password-auth", "/etc/pam.d/common-auth")


def _pass(code: str, summary: str, evidence: list[str] | None = None) -> OsFinding:
    return finding(code, ItemStatus.PASS, summary, evidence)


def _fail(code: str, summary: str, evidence: list[str] | None = None) -> OsFinding:
    return finding(code, ItemStatus.FAIL, summary, evidence)


def _directive(text: str | None, key: str) -> str | None:
    """The first value of a ``Key value`` directive (sshd_config style), case-insensitive."""
    if text is None:
        return None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if parts and parts[0].lower() == key.lower() and len(parts) == 2:
            return parts[1].strip()
    return None


def _pam_option(facts: Facts, files: tuple[str, ...], module: str, option: str) -> str | None:
    """The value of ``option=value`` on an uncommented line that loads ``module`` in any of
    the PAM files, or ``""`` when the option is present with no value, or ``None``."""
    pattern = re.compile(rf"\b{re.escape(option)}(?:=(\S+))?")
    for name in files:
        text = facts.text(name)
        if text is None:
            continue
        for raw in text.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or module not in line:
                continue
            match = pattern.search(line)
            if match:
                return match.group(1) if match.group(1) is not None else ""
    return None


def _pam_loads(facts: Facts, files: tuple[str, ...], *modules: str) -> bool:
    """Whether any PAM file has an uncommented line loading one of the modules."""
    for name in files:
        text = facts.text(name)
        if text is None:
            continue
        for raw in text.splitlines():
            line = raw.strip()
            if line and not line.startswith("#") and any(m in line for m in modules):
                return True
    return False


# --- U-01 .. U-13 ------------------------------------------------------------------------


def _ssh_permit(facts: Facts, *paths: str) -> str | None:
    """``PermitRootLogin`` from the first sshd_config that sets it, lower-cased."""
    for path in paths or ("/etc/ssh/sshd_config",):
        text = facts.text(path)
        if text is None:
            continue
        value = _directive(text, "PermitRootLogin")
        if value is not None:
            return value.lower()
    return None


def u01_root_remote_login(facts: Facts) -> OsFinding:
    if facts.family is OsFamily.SOLARIS:
        return _u01_solaris(facts)
    if facts.family is OsFamily.AIX:
        return _u01_aix(facts)
    if facts.family is OsFamily.HPUX:
        return _u01_hpux(facts)
    return _u01_linux(facts)


def _u01_solaris(facts: Facts) -> OsFinding:
    console = (facts.kv("/etc/default/login") or {}).get("console")
    permit = _ssh_permit(facts)
    if permit == "yes":
        return _fail(
            "U-01",
            tr(
                "SSH에서 root 직접 로그인이 허용되어 있습니다(PermitRootLogin yes). "
                "no로 바꾸십시오.",
                "Direct root login over SSH is allowed (PermitRootLogin yes). Set it to no.",
            ),
            ["sshd_config: PermitRootLogin yes"],
        )
    if console == "/dev/console":
        return _pass(
            "U-01",
            tr(
                "root 로그인이 콘솔로 제한되어 있습니다"
                "(/etc/default/login의 CONSOLE=/dev/console).",
                "Root login is restricted to the console (CONSOLE=/dev/console in "
                "/etc/default/login).",
            ),
            ["/etc/default/login: CONSOLE=/dev/console"],
        )
    return review(
        "U-01",
        tr(
            "root 원격 로그인 제한을 확인하지 못했습니다. /etc/default/login의 CONSOLE과 "
            "sshd_config의 PermitRootLogin을 확인하십시오.",
            "Root remote-login restriction could not be confirmed. Check CONSOLE in "
            "/etc/default/login and PermitRootLogin in sshd_config.",
        ),
    )


def _u01_aix(facts: Facts) -> OsFinding:
    root = facts.stanza("/etc/security/user", "root") or {}
    rlogin = root.get("rlogin")
    permit = _ssh_permit(facts)
    if rlogin == "false":
        return _pass(
            "U-01",
            tr(
                "root 원격 로그인이 막혀 있습니다(/etc/security/user의 root rlogin=false).",
                "Root remote login is blocked (rlogin=false in the root stanza of "
                "/etc/security/user).",
            ),
            ["/etc/security/user: root rlogin = false"],
        )
    if permit == "yes" or rlogin == "true":
        return _fail(
            "U-01",
            tr(
                "root가 원격에서 바로 로그인할 수 있습니다. /etc/security/user의 root rlogin을 "
                "false로, sshd_config의 PermitRootLogin을 no로 설정하십시오.",
                "Root can log in directly from remote. Set rlogin=false in the root stanza of "
                "/etc/security/user and PermitRootLogin no in sshd_config.",
            ),
            [
                f"/etc/security/user: root rlogin = {rlogin}"
                if rlogin
                else "sshd_config: PermitRootLogin yes"
            ],
        )
    return review(
        "U-01",
        tr(
            "root 원격 로그인 제한을 확인하지 못했습니다. /etc/security/user의 root rlogin과 "
            "sshd_config의 PermitRootLogin을 확인하십시오.",
            "Root remote-login restriction could not be confirmed. Check rlogin in the root "
            "stanza of /etc/security/user and PermitRootLogin in sshd_config.",
        ),
    )


def _u01_hpux(facts: Facts) -> OsFinding:
    permit = _ssh_permit(facts, "/opt/ssh/etc/sshd_config", "/etc/ssh/sshd_config")
    if permit == "yes":
        return _fail(
            "U-01",
            tr(
                "SSH에서 root 직접 로그인이 허용되어 있습니다(PermitRootLogin yes). "
                "no로 바꾸십시오.",
                "Direct root login over SSH is allowed (PermitRootLogin yes). Set it to no.",
            ),
            ["sshd_config: PermitRootLogin yes"],
        )
    lines = facts.lines("/etc/securetty")
    if lines is not None:
        ttys = [line.strip() for line in lines if line.strip() and not line.strip().startswith("#")]
        remote = [t for t in ttys if t.startswith(("pts", "ttyp"))]
        if remote:
            return _fail(
                "U-01",
                tr(
                    "/etc/securetty에 원격 터미널이 있어 root가 원격에서 로그인할 수 있습니다. "
                    "해당 줄을 제거하십시오.",
                    "/etc/securetty lists a remote terminal, so root can log in from remote. "
                    "Remove those lines.",
                ),
                [f"/etc/securetty: {t}" for t in remote],
            )
        if ttys and all(t == "console" for t in ttys):
            return _pass(
                "U-01",
                tr(
                    "root 로그인이 콘솔로 제한되어 있습니다(/etc/securetty에 console만).",
                    "Root login is restricted to the console (only console in /etc/securetty).",
                ),
                ["/etc/securetty: console"],
            )
    return review(
        "U-01",
        tr(
            "root 원격 로그인 제한을 확인하지 못했습니다. /etc/securetty와 "
            "/opt/ssh/etc/sshd_config의 PermitRootLogin을 확인하십시오.",
            "Root remote-login restriction could not be confirmed. Check /etc/securetty and "
            "PermitRootLogin in /opt/ssh/etc/sshd_config.",
        ),
    )


def _u01_linux(facts: Facts) -> OsFinding:
    sshd = facts.text("/etc/ssh/sshd_config")
    permit = _directive(sshd, "PermitRootLogin")
    # securetty only governs console/telnet root login where pam_securetty is loaded in
    # /etc/pam.d/login (it never affects SSH). A pts entry is a finding only when
    # pam_securetty is actually enforced; otherwise the file is inert and it needs review.
    securetty = facts.lines("/etc/securetty")
    pts = [line for line in (securetty or []) if line.strip().startswith("pts")]
    if pts and _pam_loads(facts, ("/etc/pam.d/login",), "pam_securetty.so"):
        return _fail(
            "U-01",
            tr(
                "/etc/securetty에 pts 항목이 있고 pam_securetty가 적용되어 있어, 원격 터미널에서 "
                "root로 바로 로그인할 수 있습니다. 해당 줄을 제거하십시오.",
                "/etc/securetty lists a pts device and pam_securetty is enforced, so root can "
                "log in directly from a remote terminal. Remove those lines.",
            ),
            [f"/etc/securetty: {line}" for line in pts],
        )
    if pts:
        return review(
            "U-01",
            tr(
                "/etc/securetty에 pts 항목이 있습니다. pam_securetty가 적용되어 있으면 원격 "
                "터미널 root 로그인이 가능하니, 적용 여부와 Telnet 사용 여부를 확인하십시오.",
                "/etc/securetty lists a pts device. If pam_securetty is enforced, remote "
                "terminal root login is possible; confirm whether it is enforced and whether "
                "Telnet is used.",
            ),
            [f"/etc/securetty: {line}" for line in pts],
        )
    if permit is not None and permit.lower() == "no":
        return _pass(
            "U-01",
            tr(
                "SSH에서 root 직접 로그인이 막혀 있습니다(PermitRootLogin no).",
                "Direct root login over SSH is blocked (PermitRootLogin no).",
            ),
            ["sshd_config: PermitRootLogin no"],
        )
    if permit is not None and permit.lower() == "yes":
        return _fail(
            "U-01",
            tr(
                "SSH에서 root 직접 로그인이 허용되어 있습니다(PermitRootLogin yes). no로 "
                "바꾸십시오.",
                "Direct root login over SSH is allowed (PermitRootLogin yes). Set it to no.",
            ),
            ["sshd_config: PermitRootLogin yes"],
        )
    shown = f"PermitRootLogin {permit}" if permit else tr("설정 없음(기본값)", "not set (default)")
    return review(
        "U-01",
        tr(
            f"SSH의 root 로그인 설정이 'no'가 아닙니다({shown}). 키 기반 root 로그인이 가능할 수 "
            "있으니 운영자가 확인하십시오.",
            f"The SSH root-login setting is not 'no' ({shown}). Key-based root login may be "
            "possible; the operator should confirm.",
        ),
        [f"sshd_config: {shown}"],
    )


def u02_password_policy(facts: Facts) -> OsFinding:
    if facts.family is OsFamily.SOLARIS:
        return _u02_solaris(facts)
    if facts.family is OsFamily.AIX:
        return _u02_aix(facts)
    if facts.family is OsFamily.HPUX:
        return _u02_hpux(facts)
    return _u02_linux(facts)


def _u02_from_days(code: str, minlen: int | None, max_days: int | None, where: str) -> OsFinding:
    """Shared verdict once a family has produced a min length and a max age in days."""
    evidence = [e for e in (f"{where}: minlen {minlen}" if minlen is not None else "",
                            f"{where}: max age {max_days} days" if max_days is not None else "")
                if e]  # fmt: skip
    if max_days is not None and max_days > 90:
        return _fail(
            code,
            tr(
                f"비밀번호 최대 사용 기간이 {max_days}일로 권고값 90일을 넘습니다.",
                f"The maximum password age is {max_days} days, over the recommended 90.",
            ),
            evidence,
        )
    if minlen is not None and minlen < 8:
        return _fail(
            code,
            tr(
                f"비밀번호 최소 길이가 {minlen}자로 권고값 8자에 못 미칩니다.",
                f"The minimum password length is {minlen}, under the recommended 8.",
            ),
            evidence,
        )
    if minlen is not None and minlen >= 8 and max_days is not None and 0 < max_days <= 90:
        return _pass(
            code,
            tr(
                "비밀번호 길이와 사용 기간 정책이 권고 수준으로 설정되어 있습니다.",
                "The password length and ageing policy are set at the recommended level.",
            ),
            evidence,
        )
    return review(
        code,
        tr(
            f"비밀번호 정책을 모두 확인하지 못했습니다({where}). 길이 8자 이상, 최대 90일, "
            "복잡도가 설정됐는지 운영자가 확인하십시오.",
            f"Not every password-policy value was confirmed ({where}). The operator should "
            "confirm length >= 8, max 90 days and complexity are set.",
        ),
        evidence,
    )


def _u02_solaris(facts: Facts) -> OsFinding:
    values = facts.kv("/etc/default/passwd") or {}
    minlen = _int(values.get("passlength"))
    weeks = _int(values.get("maxweeks"))
    return _u02_from_days("U-02", minlen, weeks * 7 if weeks is not None else None,
                          "/etc/default/passwd")  # fmt: skip


def _u02_aix(facts: Facts) -> OsFinding:
    default = facts.stanza("/etc/security/user", "default") or {}
    minlen = _int(default.get("minlen"))
    maxage = _int(default.get("maxage"))  # in weeks
    return _u02_from_days("U-02", minlen, maxage * 7 if maxage is not None else None,
                          "/etc/security/user")  # fmt: skip


def _u02_hpux(facts: Facts) -> OsFinding:
    values = facts.kv("/etc/default/security") or {}
    minlen = _int(values.get("min_password_length"))
    max_days = _int(values.get("password_maxdays"))
    return _u02_from_days("U-02", minlen, max_days, "/etc/default/security")


def _u02_linux(facts: Facts) -> OsFinding:
    login_defs = facts.kv("/etc/login.defs") or {}
    pwquality = facts.kv("/etc/security/pwquality.conf") or {}
    max_days = _int(login_defs.get("pass_max_days"))
    min_days = _int(login_defs.get("pass_min_days"))
    minlen = _int(pwquality.get("minlen"))
    if minlen is None:
        minlen = _int(_pam_option(facts, PAM_PASSWORD, "pam_pwquality", "minlen") or "")
    if minlen is None:
        minlen = _int(_pam_option(facts, PAM_PASSWORD, "pam_cracklib", "minlen") or "")
    # The guide's recommended complexity is three character classes. In pwquality that is
    # three or more credit classes required (a negative value), or minclass >= 3.
    credits = [_int(pwquality.get(k)) for k in ("dcredit", "ucredit", "lcredit", "ocredit")]
    negatives = sum(1 for c in credits if c is not None and c < 0)
    minclass = _int(pwquality.get("minclass"))
    complexity_ok = negatives >= 3 or (minclass is not None and minclass >= 3)
    evidence = []
    if max_days is not None:
        evidence.append(f"login.defs: PASS_MAX_DAYS {max_days}")
    if min_days is not None:
        evidence.append(f"login.defs: PASS_MIN_DAYS {min_days}")
    if minlen is not None:
        evidence.append(f"minlen {minlen}")
    if complexity_ok:
        evidence.append(f"complexity: {negatives} credit classes, minclass {minclass}")
    # Clear weaknesses fail outright.
    if max_days is not None and max_days > 90:
        return _fail(
            "U-02",
            tr(
                f"비밀번호 최대 사용 기간이 {max_days}일로 권고값 90일을 넘습니다.",
                f"The maximum password age is {max_days} days, over the recommended 90.",
            ),
            evidence,
        )
    if minlen is not None and minlen < 8:
        return _fail(
            "U-02",
            tr(
                f"비밀번호 최소 길이가 {minlen}자로 권고값 8자에 못 미칩니다.",
                f"The minimum password length is {minlen}, under the recommended 8.",
            ),
            evidence,
        )
    length_ok = minlen is not None and minlen >= 8
    aging_ok = max_days is not None and max_days <= 90 and min_days is not None and min_days >= 1
    if length_ok and aging_ok and complexity_ok:
        return _pass(
            "U-02",
            tr(
                "비밀번호 길이·복잡도·사용 기간 정책이 권고 수준으로 설정되어 있습니다.",
                "The password length, complexity and ageing policy are set at the "
                "recommended level.",
            ),
            evidence,
        )
    return review(
        "U-02",
        tr(
            "비밀번호 정책이 권고값을 모두 만족하는지 확인하지 못했습니다. 길이(8자 이상)·"
            "복잡도(영문·숫자·특수문자)·최대 90일·최소 1일이 모두 설정됐는지 운영자가 "
            "확인하십시오.",
            "Not every recommended password-policy value was confirmed. The operator should "
            "confirm length (>= 8), complexity (letters, digits, symbols), max 90 days and "
            "min 1 day are all set.",
        ),
        evidence,
    )


def u03_lockout(facts: Facts) -> OsFinding:
    if facts.family is OsFamily.SOLARIS:
        values = facts.kv("/etc/default/login") or {}
        return _u03_from_count(_int(values.get("retries")), "/etc/default/login: RETRIES")
    if facts.family is OsFamily.AIX:
        default = facts.stanza("/etc/security/user", "default") or {}
        return _u03_from_count(
            _int(default.get("loginretries")), "/etc/security/user: loginretries"
        )
    if facts.family is OsFamily.HPUX:
        values = facts.kv("/etc/default/security") or {}
        return _u03_from_count(
            _int(values.get("auth_maxtries")), "/etc/default/security: AUTH_MAXTRIES"
        )
    return _u03_linux(facts)


def _u03_from_count(deny: int | None, where: str) -> OsFinding:
    """Shared lockout verdict from a threshold: 1 to 10 passes, 0 or over 10 fails."""
    if deny is None:
        return review(
            "U-03",
            tr(
                f"계정 잠금 임계값을 찾지 못했습니다({where}). 10회 이하로 설정하십시오.",
                f"No account-lockout threshold was found ({where}). Set it to 10 or fewer.",
            ),
        )
    if deny == 0:
        return _fail(
            "U-03",
            tr(
                f"계정 잠금이 꺼져 있습니다({where}=0). 실패 10회 이하에서 잠기도록 하십시오.",
                f"Account lockout is off ({where}=0). Set it to lock after 10 or fewer failures.",
            ),
            [f"{where}={deny}"],
        )
    if deny > 10:
        return _fail(
            "U-03",
            tr(
                f"계정 잠금 임계값이 {deny}회로 10회를 넘습니다.",
                f"The lockout threshold is {deny}, over 10.",
            ),
            [f"{where}={deny}"],
        )
    return _pass(
        "U-03",
        tr(
            f"실패 {deny}회에서 계정이 잠깁니다(10회 이하).",
            f"An account locks after {deny} failed attempts (10 or fewer).",
        ),
        [f"{where}={deny}"],
    )


def _u03_linux(facts: Facts) -> OsFinding:
    faillock = facts.kv("/etc/security/faillock.conf") or {}
    deny = _int(faillock.get("deny"))
    if deny is None:
        value = _pam_option(facts, PAM_AUTH, "pam_faillock", "deny")
        if value is None:
            value = _pam_option(facts, PAM_AUTH, "pam_tally", "deny")
        deny = _int(value or "")
    if deny is None:
        return review(
            "U-03",
            tr(
                "계정 잠금 임계값(pam_faillock의 deny)을 찾지 못했습니다. 10회 이하로 "
                "설정하십시오.",
                "No account-lockout threshold (pam_faillock deny) was found. Set it to 10 "
                "or fewer.",
            ),
        )
    if deny == 0:
        return _fail(
            "U-03",
            tr(
                "계정 잠금이 꺼져 있습니다(deny=0). 실패 10회 이하에서 잠기도록 설정하십시오.",
                "Account lockout is off (deny=0). Set it to lock after 10 or fewer failures.",
            ),
            [f"deny={deny}"],
        )
    if deny > 10:
        return _fail(
            "U-03",
            tr(
                f"계정 잠금 임계값이 {deny}회로 10회를 넘습니다.",
                f"The lockout threshold is {deny}, over 10.",
            ),
            [f"deny={deny}"],
        )
    return _pass(
        "U-03",
        tr(
            f"실패 {deny}회에서 계정이 잠깁니다(10회 이하).",
            f"An account locks after {deny} failed attempts (10 or fewer).",
        ),
        [f"deny={deny}"],
    )


def u04_password_file(facts: Facts) -> OsFinding:
    entries = facts.passwd()
    if entries is None:
        return review(
            "U-04", tr("/etc/passwd를 읽지 못했습니다.", "/etc/passwd could not be read.")
        )
    exposed = [
        e.name
        for e in entries
        if len(e.password) > 1
        and e.password not in {"*", "!", "!!"}
        and not e.password.startswith("!")
    ]
    if exposed:
        return _fail(
            "U-04",
            tr(
                "일부 계정의 비밀번호가 /etc/passwd에 직접 저장되어 있습니다. 섀도 비밀번호를 "
                "쓰도록 pwconv로 옮기십시오.",
                "Some accounts store a password directly in /etc/passwd. Move them to the "
                "shadow file with pwconv.",
            ),
            [
                tr(
                    f"{name}: /etc/passwd에 비밀번호 필드가 'x'가 아님",
                    f"{name}: password field in /etc/passwd is not 'x'",
                )
                for name in exposed
            ],
        )
    return _pass(
        "U-04",
        tr(
            "비밀번호가 /etc/passwd에 직접 저장되어 있지 않습니다(섀도 사용).",
            "No password is stored directly in /etc/passwd (shadow is used).",
        ),
    )


def u05_uid_zero(facts: Facts) -> OsFinding:
    entries = facts.passwd()
    if entries is None:
        return review(
            "U-05", tr("/etc/passwd를 읽지 못했습니다.", "/etc/passwd could not be read.")
        )
    others = [e.name for e in entries if e.uid == 0 and e.name != "root"]
    if others:
        return _fail(
            "U-05",
            tr(
                "root 외에 UID가 0인 계정이 있습니다. 해당 계정의 UID를 바꾸거나 삭제하십시오.",
                "An account other than root has UID 0. Change its UID or remove it.",
            ),
            [f"{name}: UID 0" for name in others],
        )
    return _pass(
        "U-05",
        tr("root 외에 UID가 0인 계정이 없습니다.", "No account other than root has UID 0."),
    )


def u06_su_restriction(facts: Facts) -> OsFinding:
    if facts.family is OsFamily.LINUX and _pam_loads(facts, ("/etc/pam.d/su",), "pam_wheel.so"):
        return _pass(
            "U-06",
            tr(
                "PAM에서 wheel 그룹만 su를 쓰도록 제한되어 있습니다(pam_wheel).",
                "PAM restricts su to the wheel group (pam_wheel).",
            ),
            ["/etc/pam.d/su: pam_wheel.so"],
        )
    su = facts.stat("/usr/bin/su") or facts.stat("/bin/su")
    if su is not None and not su.mode & 0o001 and su.gid != 0:
        return _pass(
            "U-06",
            tr(
                "su 실행 파일이 특정 그룹으로 제한되어 있습니다.",
                "The su binary is restricted to a group.",
            ),
            [f"su: mode {su.mode:04o}, gid {su.gid}"],
        )
    how = (
        tr("pam_wheel로", "with pam_wheel")
        if facts.family is OsFamily.LINUX
        else tr(
            "su 실행 파일을 특정 그룹 전용으로 설정해", "by restricting the su binary to a group"
        )
    )
    return review(
        "U-06",
        tr(
            f"su 사용이 특정 그룹으로 제한되어 있지 않습니다. 일반 계정을 쓰는 서버라면 {how} "
            "제한하십시오(root만 쓰는 서버는 제한이 필요 없을 수 있음).",
            f"su is not restricted to a group. If the server has ordinary accounts, restrict "
            f"it {how} (a server used only as root may not need it).",
        ),
    )


def u07_unnecessary_accounts(facts: Facts) -> OsFinding:
    entries = facts.passwd()
    if entries is None:
        return review(
            "U-07", tr("/etc/passwd를 읽지 못했습니다.", "/etc/passwd could not be read.")
        )
    logins = [e.name for e in entries if e.uid is not None and e.uid >= 1000 and e.name != "nobody"]
    return review(
        "U-07",
        tr(
            "쓰지 않는 계정이 있는지는 운영 정책에 따라 사람이 판단해야 합니다. 로그인 계정을 "
            "검토하십시오.",
            "Whether an account is unused is a judgment for the operator, by policy. Review "
            "the login accounts.",
        ),
        [
            tr(
                f"로그인 계정: {', '.join(logins) or '없음'}",
                f"login accounts: {', '.join(logins) or 'none'}",
            )
        ],
    )


def u08_admin_group(facts: Facts) -> OsFinding:
    groups = facts.group()
    if groups is None:
        return review("U-08", tr("/etc/group을 읽지 못했습니다.", "/etc/group could not be read."))
    root_group = next((g for g in groups if g.gid == 0), None)
    members = root_group.members if root_group else []
    return review(
        "U-08",
        tr(
            "관리자 그룹(root)에 꼭 필요한 계정만 있는지 운영자가 확인하십시오.",
            "The operator should confirm the admin group (root) holds only the needed accounts.",
        ),
        [
            tr(
                f"root 그룹 구성원: {', '.join(members) or '없음'}",
                f"root group members: {', '.join(members) or 'none'}",
            )
        ],
    )


def u09_group_without_account(facts: Facts) -> OsFinding:
    return review(
        "U-09",
        tr(
            "쓰지 않는 그룹이 정리됐는지는 사람이 판단해야 합니다(나중에 쓰려고 만든 빈 그룹일 "
            "수 있음). /etc/group을 /etc/passwd와 비교해 검토하십시오.",
            "Whether a group is unused is a judgment for the operator (an empty group may be "
            "kept for later). Review /etc/group against /etc/passwd.",
        ),
    )


def u10_duplicate_uid(facts: Facts) -> OsFinding:
    entries = facts.passwd()
    if entries is None:
        return review(
            "U-10", tr("/etc/passwd를 읽지 못했습니다.", "/etc/passwd could not be read.")
        )
    counts = Counter(e.uid for e in entries if e.uid is not None)
    dupes = [uid for uid, n in counts.items() if n > 1]
    if dupes:
        shown = [
            f"UID {uid}: {', '.join(e.name for e in entries if e.uid == uid)}"
            for uid in sorted(dupes)
        ]
        return _fail(
            "U-10",
            tr(
                "같은 UID를 나눠 쓰는 계정이 있습니다. 계정마다 UID를 다르게 지정하십시오.",
                "Accounts share a UID. Give each account its own UID.",
            ),
            shown,
        )
    return _pass(
        "U-10",
        tr("같은 UID를 쓰는 계정이 없습니다.", "No two accounts share a UID."),
    )


def u11_shells(facts: Facts) -> OsFinding:
    entries = facts.passwd()
    if entries is None:
        return review(
            "U-11", tr("/etc/passwd를 읽지 못했습니다.", "/etc/passwd could not be read.")
        )
    bad = [e for e in entries if e.name in NON_LOGIN_ACCOUNTS and e.shell not in NO_LOGIN_SHELLS]
    if bad:
        return _fail(
            "U-11",
            tr(
                "로그인할 필요가 없는 시스템 계정에 로그인 셸이 지정되어 있습니다. "
                "/sbin/nologin이나 /bin/false로 바꾸십시오.",
                "A system account that does not need a login has a login shell. Change it to "
                "/sbin/nologin or /bin/false.",
            ),
            [f"{e.name}: {e.shell}" for e in bad],
        )
    return _pass(
        "U-11",
        tr(
            "로그인할 필요가 없는 시스템 계정에 로그인 셸이 없습니다.",
            "The system accounts that do not need a login have no login shell.",
        ),
    )


def u12_session_timeout(facts: Facts) -> OsFinding:
    sources = ["/etc/profile", *(f"/etc/profile.d/{n}" for n in _profile_d(facts))]
    value: int | None = None
    where = ""
    # A shell reads these in order and the last assignment wins, so keep the last TMOUT seen.
    # Allow the common prefixes: export, readonly, declare/typeset with flags.
    pattern = re.compile(
        r"(?m)^\s*(?:export\s+|readonly\s+|(?:declare|typeset)\s+-\S+\s+)?TMOUT\s*=\s*(\d+)"
    )
    for name in sources:
        text = facts.text(name)
        if text is None:
            continue
        for match in pattern.finditer(text):
            value = int(match.group(1))
            where = name
    if value is None:
        return _fail(
            "U-12",
            tr(
                "세션 종료 시간(TMOUT)이 설정되어 있지 않습니다. /etc/profile에 TMOUT=600을 "
                "설정하십시오.",
                "No session timeout (TMOUT) is set. Set TMOUT=600 in /etc/profile.",
            ),
        )
    if value == 0 or value > 600:
        return _fail(
            "U-12",
            tr(
                f"세션 종료 시간이 {value}초로 600초 기준을 벗어납니다.",
                f"The session timeout is {value} seconds, outside the 600-second limit.",
            ),
            [f"{where}: TMOUT={value}"],
        )
    return _pass(
        "U-12",
        tr(
            f"입력이 없으면 {value}초 이내에 세션이 끊깁니다.",
            f"An idle session ends within {value} seconds.",
        ),
        [f"{where}: TMOUT={value}"],
    )


def u13_hash_algorithm(facts: Facts) -> OsFinding:
    if facts.family is OsFamily.SOLARIS:
        value = (facts.kv("/etc/security/policy.conf") or {}).get("crypt_default")
        return _u13_from_value(value, "/etc/security/policy.conf: CRYPT_DEFAULT",
                               {"5", "6"}, {"__unix__", "1"})  # fmt: skip
    if facts.family is OsFamily.HPUX:
        value = (facts.kv("/etc/default/security") or {}).get("crypt_default")
        return _u13_from_value(value, "/etc/default/security: CRYPT_DEFAULT",
                               {"5", "6"}, {"__unix__", "1"})  # fmt: skip
    if facts.family is OsFamily.AIX:
        value = (facts.stanza("/etc/security/login.cfg", "usw") or {}).get("pwd_algorithm")
        return _u13_from_value(value, "/etc/security/login.cfg: pwd_algorithm",
                               {"ssha256", "ssha512", "sha256", "sha512"}, {"crypt"})  # fmt: skip
    return _u13_linux(facts)


def _u13_from_value(value: str | None, where: str, strong: set[str], weak: set[str]) -> OsFinding:
    """Shared hash-algorithm verdict from a single configured value."""
    token = (value or "").strip().lower()
    if token in strong:
        return _pass(
            "U-13",
            tr(
                f"비밀번호 해시 알고리즘이 강한 설정입니다({value}).",
                f"The password hash algorithm is a strong setting ({value}).",
            ),
            [f"{where} {value}"],
        )
    if token in weak:
        return _fail(
            "U-13",
            tr(
                f"비밀번호 해시 알고리즘이 약합니다({value}). SHA-256 이상으로 바꾸십시오.",
                f"The password hash algorithm is weak ({value}). Change it to SHA-256 or stronger.",
            ),
            [f"{where} {value}"],
        )
    return review(
        "U-13",
        tr(
            f"비밀번호 해시 알고리즘 설정을 확인하지 못했습니다. {where}가 SHA-256 이상인지 "
            "확인하십시오(섀도 파일 내용은 읽지 않습니다).",
            f"The password hash algorithm could not be confirmed. Check that {where} is "
            "SHA-256 or stronger (the shadow file's contents are not read).",
        ),
    )


def _u13_linux(facts: Facts) -> OsFinding:
    login_defs = facts.kv("/etc/login.defs") or {}
    method = (login_defs.get("encrypt_method") or "").upper()
    strong = {"SHA256", "SHA512", "YESCRYPT"}
    weak = {"MD5", "DES", "BIGCRYPT"}
    if method in strong:
        return _pass(
            "U-13",
            tr(
                f"비밀번호 해시 알고리즘이 {method}입니다(SHA-2 이상).",
                f"The password hash algorithm is {method} (SHA-2 or stronger).",
            ),
            [f"login.defs: ENCRYPT_METHOD {method}"],
        )
    if method in weak:
        return _fail(
            "U-13",
            tr(
                f"비밀번호 해시 알고리즘이 {method}로 약합니다. SHA-512 등으로 바꾸십시오.",
                f"The password hash algorithm is {method}, which is weak. Change it to SHA-512.",
            ),
            [f"login.defs: ENCRYPT_METHOD {method}"],
        )
    if (
        _pam_option(facts, PAM_PASSWORD, "pam_unix", "sha512") is not None
        or _pam_option(facts, PAM_PASSWORD, "pam_unix", "yescrypt") is not None
    ):
        return _pass(
            "U-13",
            tr(
                "PAM(pam_unix)에서 강한 해시 알고리즘을 사용합니다.",
                "PAM (pam_unix) uses a strong hash algorithm.",
            ),
            ["pam_unix: sha512/yescrypt"],
        )
    return review(
        "U-13",
        tr(
            "비밀번호 해시 알고리즘 설정을 찾지 못했습니다. login.defs의 ENCRYPT_METHOD나 "
            "pam_unix 옵션이 SHA-512 등인지 확인하십시오(섀도 파일 내용은 읽지 않습니다).",
            "No password hash algorithm setting was found. Confirm ENCRYPT_METHOD in "
            "login.defs or the pam_unix option is SHA-512 or similar (the shadow file's "
            "contents are not read).",
        ),
    )


def _profile_d(facts: Facts) -> list[str]:
    directory = facts.root / "etc/profile.d"
    try:
        confine.check(directory)
        return sorted(p.name for p in directory.iterdir() if p.suffix == ".sh")
    except OSError:
        return []


def _int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value.split()[0])
    except (ValueError, IndexError):
        return None


# code -> (check, the files a pass rests on so a read failure holds it back)
CHECKS: tuple[tuple[str, Callable[[Facts], OsFinding], tuple[str, ...]], ...] = (
    (
        "U-01",
        u01_root_remote_login,
        (
            "/etc/ssh/sshd_config",
            "/etc/securetty",
            "/etc/default/login",
            "/etc/security/user",
            "/opt/ssh/etc/sshd_config",
        ),
    ),
    (
        "U-02",
        u02_password_policy,
        (
            "/etc/login.defs",
            "/etc/security/pwquality.conf",
            "/etc/default/passwd",
            "/etc/security/user",
            "/etc/default/security",
        ),
    ),
    (
        "U-03",
        u03_lockout,
        (
            "/etc/security/faillock.conf",
            "/etc/default/login",
            "/etc/security/user",
            "/etc/default/security",
        ),
    ),
    ("U-04", u04_password_file, ("/etc/passwd",)),
    ("U-05", u05_uid_zero, ("/etc/passwd",)),
    (
        "U-06",
        u06_su_restriction,
        (),
    ),  # passes from pam.d/su OR the su binary; neither alone is required
    ("U-07", u07_unnecessary_accounts, ("/etc/passwd",)),
    ("U-08", u08_admin_group, ("/etc/group",)),
    ("U-09", u09_group_without_account, ("/etc/group", "/etc/passwd")),
    ("U-10", u10_duplicate_uid, ("/etc/passwd",)),
    ("U-11", u11_shells, ("/etc/passwd",)),
    ("U-12", u12_session_timeout, ("/etc/profile",)),
    (
        "U-13",
        u13_hash_algorithm,
        (
            "/etc/login.defs",
            "/etc/security/policy.conf",
            "/etc/default/security",
            "/etc/security/login.cfg",
        ),
    ),
)
